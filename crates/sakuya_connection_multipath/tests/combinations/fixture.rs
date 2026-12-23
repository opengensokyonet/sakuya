//! A client and a server of the parts the including module declares, over
//! routed in-memory links, with a second path open and a network between
//! them that the tests cut by path and that keeps what the client sent.
//!
//! The including module (one combination of extensions) gives the fixture,
//! as items of its own: `Parts`, the choices `ClientChoices` and
//! `ServerChoices`, the compositions `ClientComp` and `ServerComp`, the
//! macro `arguments!(head, multipath, role)`, which makes the argument list
//! of the parts from the first two and the arguments of the rest, `Seen`,
//! the frames of the tests' interest, and `seen(payload)`, which reads them
//! from a packet's payload. The parts end with the external part the claims of paths need
//! ([`mock_ext`](crate::ext_fixture::mock_ext)), which stands for the host.
//!
//! It also gives the edition of the version the combination runs: the
//! `Version` of its packet protection, the `Recognizer` of the versions of
//! long headers, `routing(ids, lengths)`, which makes a routing domain that
//! matches the versions the combination may use, and `client_head(base)` and
//! `server_head(base)`, which make the first of the argument lists from the
//! arguments of version 1 (version 1 alone, [`crate::v1_edition`], gives them
//! as they are).

use core::{pin::pin, task::Poll};
use std::{cell::RefCell, rc::Rc};

use bytes::Bytes;
use nitori_driver::{driver::ViewField, need::Cap, structure::KeyAddress};
use sakuya_connection::v1::aead_usage::KeyUpdateThreshold;
use sakuya_connection::{
    connection_driver::{ConnectionComposition, ConnectionDriver},
    kind::Connection,
    v1::{
        self,
        amplification::AddressValidation,
        application_handles::{
            atomic_caps::CandidateLinkOptions, connection::ConnectionHandle, entry::ConnectionLoan,
        },
        close::CloseReasonRecord,
        confirmation::HandshakeConfirmation,
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        new_token::ServerOnlyStart,
        retry::ContinueOnRetry,
    },
};
use sakuya_connection_multipath::{
    MultipathConnectionArgs,
    application::AwaitPathValidation as _,
    paths::{
        ClaimPathCap,
        budget::{OnePathAtATime, PathBudget},
    },
};
use sakuya_datagram_routing_v1::claim::queue::DatagramDeliveryQueue as _;
use sakuya_test_support::driving::{self, SharedStart};
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::{encryption_level::EncryptionLevel, role::Role};

use super::{
    ClientChoices, ClientComp, Parts, Recognizer, Seen, ServerChoices, ServerComp, Version,
    client_head, routing, seen, server_head,
};
use crate::{
    CLIENT_CID, CLIENT_DCID, Routing, SERVER_CID, TestClock, TestLink, TestLinkId, advance_to, cid,
    common,
    ext_fixture::{RoutedIssuer, ext_args, mock_ext},
    fixtures::{
        arrived, client_capacities, client_configuration, first_local, link, server_capacities,
        server_configuration, tls_clock,
    },
    ms, native_link,
};

/// The path both ends open beside path zero.
pub(super) const PATH_ONE: PathId = PathId::new(1);

/// The connection handle of an end.
pub(super) type Handle<C> = ConnectionHandle<Rc<RefCell<ConnectionDriver<C>>>>;

/// The multipath arguments of an end that takes path IDs up to path one.
fn multipath_args() -> MultipathConnectionArgs {
    MultipathConnectionArgs {
        budget: Some(
            PathBudget::new(core::num::NonZeroU64::new(2).expect("not zero"), None)
                .expect("the budget supports the initial limit"),
        ),
        policy: OnePathAtATime,
    }
}

type DriverTask<C> = RefCell<driving::Shared<Rc<RefCell<ConnectionDriver<C>>>>>;

/// The two ends once the handshake is confirmed, with their first links.
pub(super) struct Connected {
    pub(super) client_driver: DriverTask<ClientComp>,
    pub(super) server_driver: DriverTask<ServerComp>,
    pub(super) client: Rc<RefCell<ConnectionDriver<ClientComp>>>,
    pub(super) server: Rc<RefCell<ConnectionDriver<ServerComp>>>,
    pub(super) client_routing: Routing<Recognizer>,
    pub(super) server_routing: Routing<Recognizer>,
    pub(super) client_link: TestLinkId,
    pub(super) server_link: TestLinkId,
    pub(super) client_outer: common::Outer,
    pub(super) server_outer: common::Outer,
}

macro_rules! confirmed {
    ($driver:expr, $choices:ty) => {{
        let mut driver = $driver.borrow_mut();
        driver
            .operate(
                &KeyAddress::<Connection<$choices, Parts>, _>::here(),
                |view| {
                    assert!(
                        !ViewField::<CloseReasonRecord<v1::CloseCauseOf<$choices, Parts>>>::field(
                            &view
                        )
                        .is_written()
                    );
                },
            )
            .unwrap()
            .unwrap();
        driver
            .lend::<Connection<$choices, Parts>, Cap<HandshakeConfirmation>, _>(
                &KeyAddress::here(),
                |confirmation| confirmation,
            )
            .unwrap()
            == Some(HandshakeConfirmation::Confirmed)
    }};
}

/// Run the handshake of the two ends, which negotiate multipath with room
/// for path one, and the extension as `extension` has it. The connection
/// IDs the server gives for the paths after path zero are `path_cid_length`
/// bytes long, and each end starts a key update once it sealed
/// `key_update` packets with its current keys.
pub(super) fn connect(path_cid_length: usize, key_update: KeyUpdateThreshold) -> Connected {
    common::events::reset();
    common::reset_links();
    advance_to(ms(0));

    let clock = tls_clock();
    let (client_link, server_link) = (link(), link());
    let (client_routing, client_receiver) = routing(&[cid(&CLIENT_CID)], &[8]);
    let client_issuer = RoutedIssuer::new(&client_routing, client_receiver.poster(), 0xc0);
    let client_start = <ClientComp as ConnectionComposition>::connection(
        TestClock,
        arguments!(
            client_head({
                let mut args = ext_args::<ClientChoices, Parts, Version>(
                    ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
                    AddressValidation::Validated,
                    client_capacities(),
                    FirstFlight::Datagrams(Vec::new()),
                    client_receiver,
                    &client_routing,
                    client_issuer,
                    first_local(&CLIENT_CID, 0xc1),
                );
                args.state.key_update = key_update;
                args
            }),
            multipath_args(),
            Role::Client
        ),
        PathId::ZERO,
        TestLink(client_link.clone()),
    );
    let SharedStart {
        connection: client,
        driver: mut client_driver,
    } = driving::share(client_start, client_configuration(&clock, 1), |driver| {
        Rc::new(RefCell::new(driver))
    });
    let client_outer = common::Outer::new();
    assert!(client_outer.poll(&mut client_driver).is_pending());
    let first_flight: Vec<_> = common::take_sent()
        .into_iter()
        .map(|(_, datagram)| arrived(datagram, &server_link))
        .collect();

    let (server_routing, server_receiver) = routing(
        &[cid(&CLIENT_DCID), cid(&SERVER_CID)],
        &[8, path_cid_length],
    );
    let server_issuer = RoutedIssuer::with_delivered_length(
        &server_routing,
        server_receiver.poster(),
        0x50,
        path_cid_length,
    );
    let server_start = <ServerComp as ConnectionComposition>::connection(
        TestClock,
        arguments!(
            server_head({
                let mut args = ext_args::<ServerChoices, Parts, Version>(
                    ServerOnlyStart::new(common::TestNewTokenIssuer),
                    AddressValidation::NotValidated,
                    server_capacities(),
                    FirstFlight::Datagrams(first_flight),
                    server_receiver,
                    &server_routing,
                    server_issuer,
                    first_local(&SERVER_CID, 0x5e),
                );
                args.state.key_update = key_update;
                args
            }),
            multipath_args(),
            Role::Server
        ),
        PathId::ZERO,
        TestLink(server_link.clone()),
    );
    let SharedStart {
        connection: server,
        driver: mut server_driver,
    } = driving::share(server_start, server_configuration(&clock), |driver| {
        Rc::new(RefCell::new(driver))
    });
    let server_outer = common::Outer::new();

    for tick in 0..3000 {
        advance_to(ms(tick));
        native_link::poll_and_deliver(
            &server_outer,
            &mut server_driver,
            &client_routing,
            &client_link,
        );
        native_link::poll_and_deliver(
            &client_outer,
            &mut client_driver,
            &server_routing,
            &server_link,
        );
        if confirmed!(client, ClientChoices) && confirmed!(server, ServerChoices) {
            common::take_sent();
            common::take_sent_markings();
            return Connected {
                client_driver: RefCell::new(client_driver),
                server_driver: RefCell::new(server_driver),
                client,
                server,
                client_routing,
                server_routing,
                client_link,
                server_link,
                client_outer,
                server_outer,
            };
        }
    }
    panic!("the handshake did not confirm by 3s");
}

/// A datagram an end sent, and where the network takes it.
pub(super) struct Sent {
    pub(super) datagram: Bytes,
    pub(super) target: TestLinkId,
    pub(super) on_path_one: bool,
}

/// The two ends with path one open and validated over links of its own.
pub(super) struct Net {
    pub(super) pair: Connected,
    pub(super) client: Handle<ClientComp>,
    pub(super) server: Handle<ServerComp>,
    /// Path one's links, at the client and at the server.
    pub(super) one: (TestLinkId, TestLinkId),
}

impl Net {
    /// The connection with path one open at both ends.
    pub(super) fn open(path_cid_length: usize) -> Self {
        Self::open_updating(path_cid_length, KeyUpdateThreshold::default())
    }

    /// As [`Net::open`], with each end starting a key update once it sealed
    /// the packets `key_update` says.
    pub(super) fn open_updating(path_cid_length: usize, key_update: KeyUpdateThreshold) -> Self {
        let pair = connect(path_cid_length, key_update);
        let client: Handle<ClientComp> = ConnectionHandle::new(Rc::clone(&pair.client));
        let server: Handle<ServerComp> = ConnectionHandle::new(Rc::clone(&pair.server));
        let (client_one, server_one) = (link(), link());
        let mut net = Self {
            pair,
            client,
            server,
            one: (client_one.clone(), server_one.clone()),
        };
        // Both ends prepare path one and disclose its connection IDs.
        net.run_plain(230);
        let options = |peer_address_may_change| CandidateLinkOptions {
            amplification_prepayment: 2400,
            validation: Some(AddressValidation::NotValidated),
            peer_address_may_change,
            peer_switched_local_id: false,
            activate_on_validation: true,
        };
        let claimed = net
            .client
            .lend_connection::<Cap<ClaimPathCap<ClientChoices, Parts>>, (), _>(|loan| match loan {
                ConnectionLoan::Live(guard) => guard.claim_next_and_add::<mock_ext::Part>(
                    mock_ext::MockAuth,
                    TestLink(client_one),
                    options(true),
                ),
                ConnectionLoan::Ended(_) => panic!("the client is live"),
            });
        assert!(matches!(claimed, Ok(PATH_ONE)), "{claimed:?}");
        let claimed = net
            .server
            .lend_connection::<Cap<ClaimPathCap<ServerChoices, Parts>>, (), _>(|loan| match loan {
                ConnectionLoan::Live(guard) => guard.claim_and_add::<mock_ext::Part>(
                    mock_ext::MockAuth,
                    PATH_ONE,
                    TestLink(server_one),
                    options(false),
                ),
                ConnectionLoan::Ended(_) => panic!("the server is live"),
            });
        assert!(matches!(claimed, Ok(())), "{claimed:?}");
        assert!(
            net.until_validated(),
            "path one was not validated at both ends"
        );
        net.run_plain(20);
        net
    }

    /// Run until both ends validated path one; false if it takes more than
    /// 200 milliseconds.
    fn until_validated(&self) -> bool {
        let probe = common::Outer::new();
        let mut at_client = pin!(self.client.path_validated(PATH_ONE));
        let mut at_server = pin!(self.server.path_validated(PATH_ONE));
        for _ in 0..200 {
            self.step_plain();
            let client_done = probe.poll(&mut at_client);
            let server_done = probe.poll(&mut at_server);
            if matches!(client_done, Poll::Ready(Ok(())))
                && matches!(server_done, Poll::Ready(Ok(())))
            {
                return true;
            }
        }
        false
    }

    /// The datagrams the client sent in its last poll.
    pub(super) fn poll_client(&self) -> Vec<Sent> {
        assert!(
            self.pair
                .client_outer
                .poll(&mut *self.pair.client_driver.borrow_mut())
                .is_pending()
        );
        collect(|link| {
            if link == self.one.0 {
                (self.one.1.clone(), true)
            } else {
                (self.pair.server_link.clone(), false)
            }
        })
    }

    /// The datagrams the server sent in its last poll.
    pub(super) fn poll_server(&self) -> Vec<Sent> {
        assert!(
            self.pair
                .server_outer
                .poll(&mut *self.pair.server_driver.borrow_mut())
                .is_pending()
        );
        collect(|link| {
            if link == self.one.1 {
                (self.one.0.clone(), true)
            } else {
                (self.pair.client_link.clone(), false)
            }
        })
    }

    /// One millisecond with nothing lost.
    fn step_plain(&self) {
        advance_to(common::now() + ms(1));
        for sent in self.poll_client() {
            self.pair
                .server_routing
                .deliver(sent.datagram, &sent.target);
        }
        for sent in self.poll_server() {
            self.pair
                .client_routing
                .deliver(sent.datagram, &sent.target);
        }
    }

    fn run_plain(&mut self, milliseconds: u32) {
        for _ in 0..milliseconds {
            self.step_plain();
        }
    }
}

/// The datagrams the last poll sent, each with where `route` says it goes:
/// the link of the peer, and whether it went over one of path one's links.
fn collect(route: impl Fn(TestLinkId) -> (TestLinkId, bool)) -> Vec<Sent> {
    let sent = common::take_sent();
    let markings = common::take_sent_markings();
    sent.into_iter()
        .zip(markings)
        .map(|((_, datagram), (link, _))| {
            let (target, on_path_one) = route(link);
            Sent {
                datagram,
                target,
                on_path_one,
            }
        })
        .collect()
}

/// One datagram an end sent.
#[derive(Debug)]
pub(super) struct Flight {
    pub(super) on_path_one: bool,
    /// Whether the network took it to the peer.
    pub(super) delivered: bool,
    /// The Key Phase bit of its packet, if the packet is a 1-RTT packet.
    #[allow(dead_code, reason = "only the combinations of versions look at it")]
    pub(super) key_phase: Option<bool>,
    /// The frames of interest in its packet.
    pub(super) seen: Vec<Seen>,
}

/// The network between the two ends: what it drops on path one, in each
/// direction, and what each end sent.
pub(super) struct Wire {
    pub(super) net: Net,
    /// Path one drops what the client sends.
    pub(super) cut_to_server: bool,
    /// Path one drops what the server sends.
    pub(super) cut_to_client: bool,
    /// What the client sent.
    pub(super) log: Vec<Flight>,
    /// What the server sent.
    pub(super) server_log: Vec<Flight>,
}

impl Wire {
    /// The connection with path one open and nothing sent yet, the
    /// connection IDs the server gave for path one `path_cid_length` bytes
    /// long.
    pub(super) fn open(path_cid_length: usize) -> Self {
        Self::of(Net::open(path_cid_length))
    }

    /// As [`Wire::open`], with each end starting a key update once it sealed
    /// the packets `key_update` says.
    #[allow(dead_code, reason = "only the combinations of versions update keys")]
    pub(super) fn open_updating(path_cid_length: usize, key_update: KeyUpdateThreshold) -> Self {
        Self::of(Net::open_updating(path_cid_length, key_update))
    }

    fn of(net: Net) -> Self {
        Self {
            net,
            cut_to_server: false,
            cut_to_client: false,
            log: Vec::new(),
            server_log: Vec::new(),
        }
    }

    /// One millisecond: each end handles what it received and sends what it
    /// has, and the network delivers what the cuts spare.
    pub(super) fn step(&mut self) {
        advance_to(common::now() + ms(1));
        let before = common::events::sent_details(Role::Client).len();
        let sent = self.net.poll_client();
        let taken = flights(Role::Client, before, &sent, self.cut_to_server);
        for (sent, flight) in sent.into_iter().zip(taken) {
            if flight.delivered {
                self.net
                    .pair
                    .server_routing
                    .deliver(sent.datagram, &sent.target);
            }
            self.log.push(flight);
        }
        let before = common::events::sent_details(Role::Server).len();
        let sent = self.net.poll_server();
        let taken = flights(Role::Server, before, &sent, self.cut_to_client);
        for (sent, flight) in sent.into_iter().zip(taken) {
            if flight.delivered {
                self.net
                    .pair
                    .client_routing
                    .deliver(sent.datagram, &sent.target);
            }
            self.server_log.push(flight);
        }
    }

    pub(super) fn run(&mut self, milliseconds: u64) {
        for _ in 0..milliseconds {
            self.step();
        }
    }
}

/// The flights of the datagrams `sent`, which `role` sent in its last poll
/// and whose packets are the records of `role` from the `before`th on: each
/// is taken by the network unless it is on path one and `cut` is set.
fn flights(role: Role, before: usize, sent: &[Sent], cut: bool) -> Vec<Flight> {
    let details = common::events::sent_details(role);
    let headers = common::events::sent_headers(role);
    assert_eq!(details.len() - before, sent.len(), "a packet a datagram");
    sent.iter()
        .zip(&details[before..])
        .zip(&headers[before..])
        .map(|((sent, detail), header)| {
            let one_rtt = detail.0 == EncryptionLevel::OneRtt;
            Flight {
                on_path_one: sent.on_path_one,
                delivered: !(sent.on_path_one && cut),
                key_phase: one_rtt.then(|| header[0] & 0x04 != 0),
                seen: if one_rtt { seen(&detail.3) } else { Vec::new() },
            }
        })
        .collect()
}
