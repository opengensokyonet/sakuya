//! Address discovery between two connections over in-memory links.
#![recursion_limit = "1024"]

#[path = "../../sakuya_connection/tests/common/mod.rs"]
mod common;
#[path = "../../sakuya_connection/tests/common/handshake_native.rs"]
mod fixtures;
#[path = "../../sakuya_connection_keep_alive/tests/idle_timeout/pair.rs"]
mod pair;
include!("../../sakuya_connection/tests/common/choices.rs");
#[path = "../../sakuya_connection/tests/common/protected_one_rtt.rs"]
mod protected_one_rtt;

use std::{cell::RefCell, marker::PhantomData, net::SocketAddr, rc::Rc, task::Poll};

use bytes::Bytes;
use common::{TestAdmission, TestClock, TestLink, TestLinkId, TestReceiver, ms};
use fixtures::{ClientConfiguration, SERVER_CID, ServerConfiguration, link_to, poll_now, ready};
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{driver::ViewField, structure::KeyAddress};
use nitori_io::calls::WriteAllHostExt as _;
use sakuya_connection::{
    clock::ConnectionChoices,
    prelude::*,
    v1::{
        self, close::LocalCloseCause, keys::OneRttKeys, migration::SwitchTiming,
        retry::ContinueOnRetry,
    },
};
use sakuya_connection_address_discovery::{
    self as address_discovery, AddressDiscoveryConnectionArgs, PeerSocketAddress,
    ReadObservedAddresses, WatchObservedAddresses as _,
};
use sakuya_stream_v1::connection::{CloseReason, ImmediateClose};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire::parts::{List, uninject};
use sakuya_wire_address_discovery::{
    AddressDiscovery, ObservedAddressFrame, codec::write_observed_address_frame,
};
use sakuya_wire_v1::{
    frame::{FrameRun, set::Frames},
    role::Role,
    transport_error::TransportErrorCode,
};

use pair::{CLIENT_AT, Pair, SERVER_AT, at};

impl PeerSocketAddress for common::NoAddress {
    fn socket_address(&self) -> Option<SocketAddr> {
        None
    }
}

choices!(
    pub ClientChoices,
    v1::Client<ClientConfiguration, common::TestTokenSink, ContinueOnRetry>,
    common::events::RecordingEvents
);
choices!(
    pub ServerChoices,
    v1::Server<ServerConfiguration, common::TestNewTokenIssuer>,
    common::events::RecordingEvents
);

pub(crate) type ExtensionArgs = AddressDiscoveryConnectionArgs;

fn connection_args<A>(
    base: A,
    extension: ExtensionArgs,
) -> sakuya_wire::parts::List![A, ExtensionArgs] {
    sakuya_wire::parts::list![base, extension]
}

pub(crate) struct ClientHost;
sakuya_connection::composition!(impl for ClientHost: client ClientChoices, [v1::Part, address_discovery::Part]);
pub(crate) struct ServerHost;
sakuya_connection::composition!(impl for ServerHost: server ServerChoices, [v1::Part, address_discovery::Part]);

const PARTICIPATIONS: [Option<AddressDiscovery>; 4] = [
    None,
    Some(AddressDiscovery::Provides),
    Some(AddressDiscovery::Receives),
    Some(AddressDiscovery::ProvidesAndReceives),
];

/// Where the server sees the client after it moved.
const CLIENT_MOVED_TO: &str = "[2001:db8::7]:50002";

/// Where the server sees the client for a while, and its datagrams do not
/// arrive.
const CLIENT_UNREACHABLE_AT: &str = "203.0.113.9:50003";

/// Where the server sees a datagram that somebody else sent on for the
/// client.
const FORGED_AT: &str = "203.0.113.66:50004";

fn pair(client: Option<AddressDiscovery>, server: Option<AddressDiscovery>) -> Pair {
    let args = |participation| AddressDiscoveryConnectionArgs { participation };
    Pair::new(args(client), args(server))
}

/// A pair of which only the client learns its address.
fn client_learns() -> Pair {
    pair(
        Some(AddressDiscovery::Receives),
        Some(AddressDiscovery::Provides),
    )
}

fn read(watch: &mut impl ReadObservedAddresses<TestLink>) -> Vec<SocketAddr> {
    let mut addresses = Vec::new();
    assert!(
        watch
            .read(|observed| addresses.push(observed.address))
            .is_ok(),
        "the connection is open"
    );
    addresses
}

/// Whether a read of `watch` tells that the connection closed, and reads
/// nothing.
fn read_tells_the_close(watch: &mut impl ReadObservedAddresses<TestLink>) -> bool {
    let mut read = 0;
    watch.read(|_| read += 1).is_err() && read == 0
}

/// The packet numbers of the packets in which `role` sent an
/// OBSERVED_ADDRESS frame.
fn reports_sent(role: Role) -> Vec<u64> {
    common::events::sent_details(role)
        .into_iter()
        .filter(|(_, _, _, payload)| {
            payload
                .windows(4)
                .any(|bytes| matches!(bytes, [0x80, 0x9f, 0x81, 0xa6 | 0xa7]))
        })
        .map(|(_, number, _, _)| number)
        .collect()
}

/// Have a side send `$data` on a new stream, for its peer to acknowledge.
/// It gives the stream, whose end would take the data back.
macro_rules! write_on_a_stream {
    ($side:expr, $data:expr) => {{
        let Poll::Ready(Ok(layer)) = poll_now($side.established()) else {
            panic!("the handshake completed");
        };
        let (mut writer, reader) = layer.try_open_bi().expect("the peer grants streams");
        ready(writer.write_all_unpin(Bytes::from($data), ())).expect("the data is written");
        (writer, reader)
    }};
}

/// The frames of the packets that the sides exchange.
type Frames1Rtt = List![sakuya_wire_v1::Part, sakuya_wire_address_discovery::Part];

/// The addresses that the packet with `payload` reports.
fn reported(payload: &[u8]) -> Vec<SocketAddr> {
    Frames::new(payload, PhantomData::<Frames1Rtt>)
        .map(|run| run.expect("a frame that was sent is read"))
        .filter_map(|run| {
            let frame: Option<ObservedAddressFrame> = uninject(run).ok();
            frame.map(|frame| frame.address())
        })
        .collect()
}

/// Whether the packet with `payload` has a PATH_CHALLENGE frame.
fn challenges(payload: &[u8]) -> bool {
    Frames::new(payload, PhantomData::<Frames1Rtt>)
        .map(|run| run.expect("a frame that was sent is read"))
        .any(|run| {
            let frame: Option<FrameRun<&[u8]>> = uninject(run).ok();
            matches!(frame, Some(FrameRun::PathChallenge(_)))
        })
}

/// What the server sends from now on, by link.
struct ServerSends {
    packets_before: usize,
    links: Rc<RefCell<Vec<TestLinkId>>>,
}

impl ServerSends {
    /// Watch `pair`, whose network loses what `loses` says of the server's
    /// datagrams: how many went before on the same link, and the link.
    fn watch(pair: &mut Pair, mut loses: impl FnMut(usize, &TestLinkId) -> bool + 'static) -> Self {
        let links = Rc::new(RefCell::new(Vec::new()));
        let sent = Rc::clone(&links);
        pair.loses = Box::new(move |from, _, link| {
            if from == Role::Client {
                return false;
            }
            let mut sent = sent.borrow_mut();
            let before = sent.iter().filter(|other| *other == link).count();
            sent.push(link.clone());
            loses(before, link)
        });
        Self {
            packets_before: common::events::sent_details(Role::Server).len(),
            links,
        }
    }

    /// The link and the payload of each packet.
    fn packets(&self) -> Vec<(TestLinkId, Vec<u8>)> {
        let packets = common::events::sent_details(Role::Server).split_off(self.packets_before);
        let links = self.links.borrow();
        assert_eq!(packets.len(), links.len(), "one packet in each datagram");
        let payloads = packets.iter().map(|(_, _, _, payload)| payload.to_vec());
        links.iter().cloned().zip(payloads).collect()
    }

    /// The link of each packet, and the addresses it reports.
    fn reports(&self) -> Vec<(TestLinkId, Vec<SocketAddr>)> {
        self.packets()
            .into_iter()
            .map(|(link, payload)| (link, reported(&payload)))
            .collect()
    }
}

/// Each side reads the address its peer sees if it asked for it and the
/// peer provides, and is sent nothing otherwise.
#[test]
fn a_side_that_receives_learns_its_address_from_a_peer_that_provides() {
    for client in PARTICIPATIONS {
        for server in PARTICIPATIONS {
            let mut pair = pair(client, server);
            let mut client_watch = pair.client.watch_observed_addresses();
            let mut server_watch = pair.server.watch_observed_addresses();
            pair.run_for(ms(300));

            let provides = |side: Option<AddressDiscovery>| side.is_some_and(|it| it.provides());
            let receives = |side: Option<AddressDiscovery>| side.is_some_and(|it| it.receives());
            let to_client = provides(server) && receives(client);
            let to_server = provides(client) && receives(server);
            let context = format!("client {client:?}, server {server:?}");
            let expected =
                |sent: bool, address| sent.then(|| at(address)).into_iter().collect::<Vec<_>>();
            assert_eq!(
                read(&mut client_watch),
                expected(to_client, CLIENT_AT),
                "{context}"
            );
            assert_eq!(
                read(&mut server_watch),
                expected(to_server, SERVER_AT),
                "{context}"
            );
            assert_eq!(
                reports_sent(Role::Server).len(),
                usize::from(to_client),
                "{context}"
            );
            assert_eq!(
                reports_sent(Role::Client).len(),
                usize::from(to_server),
                "{context}"
            );
            assert!(!pair.client_ended && !pair.server_ended, "{context}");
            assert!(poll_now(pair.client.closed()).is_pending(), "{context}");
            assert!(poll_now(pair.server.closed()).is_pending(), "{context}");
        }
    }
}

#[test]
fn an_observed_address_is_told_with_the_link_it_was_seen_on() {
    let mut pair = client_learns();
    let mut watch = pair.client.watch_observed_addresses();
    pair.run_for(ms(300));
    let mut observed = 0;
    let read = watch.read(|address| {
        observed += 1;
        assert_eq!(*address.observer, common::address(at(SERVER_AT)));
        assert_eq!(address.address, at(CLIENT_AT));
    });
    assert!(read.is_ok());
    assert_eq!(observed, 1);
}

/// An OBSERVED_ADDRESS frame is a protocol violation at a side that did not
/// ask for observations (§4.1).
#[test]
fn a_report_that_was_not_requested_closes_the_connection() {
    for server in [None, Some(AddressDiscovery::Provides)] {
        let mut pair = pair(Some(AddressDiscovery::Provides), server);
        pair.run_for(ms(300));
        assert_eq!(reports_sent(Role::Client), []);

        let frame = ObservedAddressFrame::new(
            VarIntField::shortest(VarInt::from_u32(0)),
            at(SERVER_AT).ip(),
            at(SERVER_AT).port(),
        );
        let mut payload = Vec::new();
        write_observed_address_frame(&mut payload, frame);
        let packet = pair
            .server_root
            .borrow_mut()
            .operate(&KeyAddress::here(), |view| {
                let keys = ViewField::<OneRttKeys<AwsLcBackend, std::time::Duration>>::field(&view);
                protected_one_rtt::seal(keys, &SERVER_CID, 100, &payload)
            })
            .unwrap()
            .unwrap();
        pair.server_routing.deliver(packet, &pair.server_link);
        pair.exchange();

        let Poll::Ready(CloseReason::Local(cause)) = poll_now(pair.server.closed()) else {
            panic!("the server closes for what it received");
        };
        let LocalCloseCause::Connection(error) = &*cause else {
            panic!("closed for {cause:?}");
        };
        assert!(
            format!("{error:?}").contains("NotRequested"),
            "closed for {error:?}"
        );
        let Poll::Ready(CloseReason::Peer(ImmediateClose::Transport(close))) =
            poll_now(pair.client.closed())
        else {
            panic!("the server's close reaches the client");
        };
        assert_eq!(close.code, TransportErrorCode::PROTOCOL_VIOLATION);
        assert_eq!(close.frame_type, Some(VarInt::from_u32(0x9f_81a6)));
    }
}

/// Whichever single datagram the network loses, the client learns its
/// address; at least one of them carried the report, which went again.
#[test]
fn a_lost_report_is_sent_again() {
    let mut sent_again = 0;
    for lost in 0..8 {
        let mut pair = client_learns();
        pair.loses = Box::new(move |from, before, _| from == Role::Server && before == lost);
        let mut watch = pair.client.watch_observed_addresses();
        assert!(
            pair.run_until(ms(3_000), |_| read(&mut watch) == [at(CLIENT_AT)]),
            "with the server's datagram {lost} lost",
        );
        sent_again += usize::from(reports_sent(Role::Server).len() > 1);
    }
    assert!(sent_again > 0, "no lost datagram had the report");
}

/// The server sees the client at a new address, before or after it
/// validated the address, and reports it; also when the first datagrams it
/// sends there are lost.
#[test]
fn a_client_that_moves_learns_its_new_address() {
    for timing in [SwitchTiming::Now, SwitchTiming::AfterValidation] {
        for lost in 0..3 {
            let mut pair = client_learns();
            common::set_migration(TestAdmission::Accept, timing);
            let mut watch = pair.client.watch_observed_addresses();
            pair.run_for(ms(300));
            assert_eq!(read(&mut watch), [at(CLIENT_AT)]);
            let before = reports_sent(Role::Server).len();

            pair.server_link = link_to(at(CLIENT_MOVED_TO));
            let _stream = write_on_a_stream!(pair.server, "where are you");
            // The first datagram is the stream's, sent to the old address.
            let mut since_move = 0;
            pair.loses = Box::new(move |from, _, _| {
                if from == Role::Client {
                    return false;
                }
                since_move += 1;
                (2..2 + lost).contains(&since_move)
            });
            let limit = common::now() + ms(3_000);
            assert!(
                pair.run_until(limit, |_| read(&mut watch) == [at(CLIENT_MOVED_TO)]),
                "{timing:?}, {lost} lost: {:?}",
                read(&mut watch),
            );
            assert!(reports_sent(Role::Server).len() > before);
            pair.run_for(ms(1_000));
            assert_eq!(read(&mut watch), [at(CLIENT_MOVED_TO)]);
            assert!(!pair.client_ended && !pair.server_ended);
        }
    }
}

/// Every report is about the link path it travels on while two candidates
/// have one to send: both at once, or the second one while the first one is
/// held to its anti-amplification limit with a report still due. The
/// datagrams to the first one are lost, so the client never reads what is
/// reported there.
#[test]
fn a_report_travels_only_on_its_link_path() {
    let both_at_once = None;
    // The client needs time to answer from the first address.
    let one_after_the_other = (250..3_000).step_by(250).map(Some);
    for between in std::iter::once(both_at_once).chain(one_after_the_other) {
        let mut pair = client_learns();
        common::set_migration(TestAdmission::Accept, SwitchTiming::AfterValidation);
        let mut watch = pair.client.watch_observed_addresses();
        pair.run_for(ms(300));
        assert_eq!(read(&mut watch), [at(CLIENT_AT)]);

        let unreachable = link_to(at(CLIENT_UNREACHABLE_AT));
        let moved = link_to(at(CLIENT_MOVED_TO));
        let lost = unreachable.clone();
        let sends = ServerSends::watch(&mut pair, move |_, link| *link == lost);
        // Both streams stay open to the end of the round.
        let _streams = match between {
            None => {
                pair.next_server_links = [unreachable, moved.clone()].into();
                pair.server_link = moved;
                let data = vec![0; 2_000];
                (Some(write_on_a_stream!(pair.client, data)), None)
            }
            Some(between) => {
                pair.server_link = unreachable;
                let first = write_on_a_stream!(pair.server, "where are you");
                pair.run_for(ms(between));
                pair.server_link = moved;
                let second = write_on_a_stream!(pair.server, "and now");
                (None, Some((first, second)))
            }
        };
        let limit = common::now() + ms(3_000);
        pair.run_until(limit, |_| {
            assert_ne!(read(&mut watch), [at(CLIENT_UNREACHABLE_AT)], "{between:?}");
            false
        });
        assert_eq!(read(&mut watch), [at(CLIENT_MOVED_TO)], "{between:?}");

        let mut reported_at = Vec::new();
        for (packet, (link, addresses)) in sends.reports().into_iter().enumerate() {
            for address in addresses {
                assert_eq!(
                    link.peer,
                    common::address(address),
                    "{between:?}, packet {packet}"
                );
                reported_at.push(address);
            }
        }
        for address in [CLIENT_UNREACHABLE_AT, CLIENT_MOVED_TO] {
            assert!(reported_at.contains(&at(address)), "{between:?}, {address}");
        }
    }
}

/// A candidate has no loss detection: its report goes with each
/// PATH_CHALLENGE until it is known to have arrived.
#[test]
fn a_candidates_report_goes_again_with_the_next_challenge() {
    let mut pair = client_learns();
    common::set_migration(TestAdmission::Accept, SwitchTiming::AfterValidation);
    let mut watch = pair.client.watch_observed_addresses();
    pair.run_for(ms(300));

    let moved = link_to(at(CLIENT_MOVED_TO));
    let on_moved = moved.clone();
    let sends = ServerSends::watch(&mut pair, move |before, link| {
        *link == on_moved && before == 0
    });
    pair.server_link = moved.clone();
    let _stream = write_on_a_stream!(pair.client, "here I am");
    pair.run_for(ms(3_000));

    let on_moved: Vec<_> = sends
        .reports()
        .into_iter()
        .filter_map(|(link, addresses)| (link == moved).then_some(addresses))
        .collect();
    assert_eq!(
        on_moved[..2],
        [[at(CLIENT_MOVED_TO)], [at(CLIENT_MOVED_TO)]]
    );
    assert_eq!(read(&mut watch), [at(CLIENT_MOVED_TO)]);
}

/// Somebody sends one datagram of the client's on from another address, and
/// what the server sends there on to the client. The address is validated,
/// but the server does not stay there: it moves to it only for the newest
/// datagram, and back once the client answers from its own address. The
/// client does not go on believing that it is there. A report never goes to
/// that address without a PATH_CHALLENGE.
#[test]
fn a_forged_address_does_not_keep_the_client_from_its_own() {
    for (timing, is_late) in [
        (SwitchTiming::Now, true),
        (SwitchTiming::Now, false),
        (SwitchTiming::AfterValidation, true),
        (SwitchTiming::AfterValidation, false),
    ] {
        let context = format!("{timing:?}, late: {is_late}");
        let mut pair = client_learns();
        common::set_migration(TestAdmission::Accept, timing);
        let mut watch = pair.client.watch_observed_addresses();
        pair.run_for(ms(300));
        let mut stream = write_on_a_stream!(pair.client, "one");
        pair.run_for(ms(100));
        assert_eq!(read(&mut watch), [at(CLIENT_AT)], "{context}");

        let forged = link_to(at(FORGED_AT));
        let mut late = None;
        if is_late {
            pair.loses = Box::new(|from, _, _| from == Role::Client);
            ready(stream.0.write_all_unpin(Bytes::from("two"), ())).expect("written");
            pair.exchange();
            late = Some(pair.last_lost.take().expect("the client sent it"));
        } else {
            pair.next_server_links = [forged.clone()].into();
        }
        let sends = ServerSends::watch(&mut pair, |_, _| false);
        ready(stream.0.write_all_unpin(Bytes::from("three"), ())).expect("written");
        pair.exchange();
        if let Some(late) = late {
            pair.server_routing.deliver(late, &forged);
        }
        pair.run_for(ms(1_000));
        ready(stream.0.write_all_unpin(Bytes::from("four"), ())).expect("written");
        pair.run_for(ms(1_000));

        let reports = sends.reports();
        assert!(
            reports.contains(&(forged.clone(), vec![at(FORGED_AT)])),
            "{context}: {reports:?}"
        );
        for (link, payload) in sends.packets() {
            assert!(
                link != forged || reported(&payload).is_empty() || challenges(&payload),
                "{context}: {payload:02x?}"
            );
        }
        let (last, _) = reports.last().expect("the server acknowledged the data");
        assert_eq!(last.peer, common::address(at(CLIENT_AT)), "{context}");
        assert_eq!(read(&mut watch), [at(CLIENT_AT)], "{context}");
    }
}

/// A PATH_CHALLENGE from another address is answered there, with the report
/// in the same datagram. The address in use is reported again after it, though
/// nothing tells the server whether the first report arrived.
#[test]
fn a_challenge_from_elsewhere_is_answered_with_the_report() {
    let mut pair = client_learns();
    pair.run_for(ms(300));

    // The client did not send the challenge, so it must not see it
    // acknowledged.
    let sends = ServerSends::watch(&mut pair, |_, _| true);
    let elsewhere = link_to(at(CLIENT_MOVED_TO));
    let challenge = [&[0x1a][..], &[7; 8], &[0; 20]].concat();
    let packet = pair
        .server_root
        .borrow_mut()
        .operate(&KeyAddress::here(), |view| {
            let keys = ViewField::<OneRttKeys<AwsLcBackend, std::time::Duration>>::field(&view);
            protected_one_rtt::seal(keys, &SERVER_CID, 100, &challenge)
        })
        .unwrap()
        .unwrap();
    pair.server_routing.deliver(packet, &elsewhere);
    pair.exchange();

    let mut reports = sends.reports();
    let index = reports
        .iter()
        .position(|(link, _)| *link == elsewhere)
        .expect("the challenge is answered");
    assert_eq!(reports.remove(index).1, [at(CLIENT_MOVED_TO)]);
    assert!(reports.iter().all(|(link, _)| *link != elsewhere));
    let last = reports
        .into_iter()
        .flat_map(|(_, addresses)| addresses)
        .last();
    assert_eq!(last, Some(at(CLIENT_AT)));
}

/// The report on a link goes with the link, and the client, which did not
/// see the server move, does not report on the new one.
#[test]
fn a_server_that_follows_the_client_forgets_what_was_reported_on_the_old_link() {
    let mut pair = pair(
        Some(AddressDiscovery::Provides),
        Some(AddressDiscovery::Receives),
    );
    let mut watch = pair.server.watch_observed_addresses();
    pair.run_for(ms(300));
    assert_eq!(read(&mut watch), [at(SERVER_AT)]);

    pair.server_link = link_to(at(CLIENT_MOVED_TO));
    let _stream = write_on_a_stream!(pair.client, "here I am");
    let limit = common::now() + ms(10_000);
    assert!(pair.run_until(limit, |_| poll_now(watch.changed()).is_ready()));
    assert_eq!(read(&mut watch), []);
    assert_eq!(reports_sent(Role::Client).len(), 1);
}

#[test]
fn a_watch_waits_for_the_change_after_its_last_read() {
    let mut pair = client_learns();
    let mut watch = pair.client.watch_observed_addresses();
    assert!(poll_now(watch.changed()).is_pending());
    pair.run_for(ms(300));

    // Waiting is not reading, and a clone has read what its original had.
    let mut unread = watch.clone();
    assert!(matches!(poll_now(watch.changed()), Poll::Ready(Ok(()))));
    assert!(matches!(poll_now(watch.changed()), Poll::Ready(Ok(()))));
    assert_eq!(read(&mut watch), [at(CLIENT_AT)]);
    assert!(poll_now(watch.changed()).is_pending());
    assert!(matches!(poll_now(unread.changed()), Poll::Ready(Ok(()))));
    assert_eq!(read(&mut unread), [at(CLIENT_AT)]);

    // One made now has seen what there is.
    let late = pair.client.watch_observed_addresses();
    assert!(poll_now(late.changed()).is_pending());
}

#[test]
fn a_watch_ends_with_the_connection() {
    let mut pair = client_learns();
    let mut watch = pair.client.watch_observed_addresses();
    pair.run_for(ms(300));

    // A change that was not read does not hide the close.
    pair.client.close(common::AppClose(7));
    assert!(matches!(poll_now(watch.changed()), Poll::Ready(Err(_))));
    assert!(pair.run_until(common::now() + ms(3_000), |pair| pair.client_ended));
    assert!(matches!(poll_now(watch.changed()), Poll::Ready(Err(_))));
    assert!(read_tells_the_close(&mut watch));
}

/// A wait ends when the connection starts to close, not only once it is
/// gone, and so does each read from then on.
#[test]
fn a_close_ends_a_watch_at_once() {
    for closing in [Role::Client, Role::Server] {
        let mut pair = client_learns();
        let mut watch = pair.client.watch_observed_addresses();
        pair.run_for(ms(300));
        assert_eq!(read(&mut watch), [at(CLIENT_AT)]);
        let waiting = common::Outer::new();
        let mut wait = Box::pin(watch.changed());
        assert!(waiting.poll(&mut wait).is_pending());
        let wakes = waiting.wakes();

        match closing {
            Role::Client => pair.client.close(common::AppClose(7)),
            Role::Server => pair.server.close(common::AppClose(7)),
        }
        pair.exchange();
        assert!(!pair.client_ended, "{closing:?}");
        assert!(waiting.wakes() > wakes, "{closing:?}");
        assert!(matches!(waiting.poll(&mut wait), Poll::Ready(Err(_))));
        drop(wait);
        assert!(read_tells_the_close(&mut watch), "{closing:?}");
    }
}

#[path = "handshake/notifications.rs"]
mod notifications;
