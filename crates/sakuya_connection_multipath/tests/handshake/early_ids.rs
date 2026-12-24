//! A peer may disclose IDs before increasing its own path limit.

use super::*;
use bytes::Bytes;
use sakuya_connection::{
    connection_id::DestinationConnectionIdStrategy,
    protocol::{OneRttKeyOf, VersionOf},
    v1::{
        close::{LocalCloseCause, TransportClose},
        connection_ids::PathDestinationConnectionIdsOf,
        keys::{OneRttKeys, OneRttProtection},
    },
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_var_int::VarIntField;
use sakuya_wire_multipath::frame::{
    path_abandon::{PathAbandonFrame, codec::write_path_abandon_frame},
    path_connection_id::{PathNewConnectionIdFrame, codec::write_path_new_connection_id_frame},
    path_limits::{MaxPathIdFrame, codec::write_max_path_id_frame},
};
use sakuya_wire_v1::{
    connection_id::{ConnectionId, NonEmptyCid, StatelessResetToken},
    packet_number::PacketNumber,
    stream_id::StreamId,
    transport_error::TransportErrorCode,
};
use std::time::Duration;

type Root = Connection<ClientChoices, Parts>;
type Entry = PathEntry<ClientChoices, Parts>;
type Side = SendSide<ClientChoices, Parts>;
type Path = LogicalPath<ClientChoices, Parts>;
type Kept = Retention<ClientChoices, Parts>;
type Answer = LocalAbandon<ClientChoices, Parts>;
type Keys = OneRttKeys<AwsLcBackend, Duration, VersionOf<Parts>, OneRttKeyOf<AwsLcBackend, Parts>>;

fn pair() -> Connected {
    let mut pair = connect(multipath_args(Some(ADDITIONAL_PATH)), initially_limited());
    assert_eq!(offers(&mut pair, ADDITIONAL_PATH), None);
    assert!(!prepared(&mut pair));
    pair
}

fn prepared(pair: &mut Connected) -> bool {
    pair.client
        .operate(&Path::at(ADDITIONAL_PATH), |_| ())
        .unwrap()
        .is_some()
}

fn offers(pair: &mut Connected, path: PathId) -> Option<Vec<(u64, ConnectionId)>> {
    pair.client
        .operate(&Side::at(path), |view| {
            let ids = ViewField::<PathDestinationConnectionIdsOf<ClientChoices>>::field(&view);
            DestinationConnectionIdStrategy::<
                TestLinkId,
                Duration,
                common::TestResetTokenRegistrar,
            >::offer(ids.destination(), &pair.client_link)
            .map(|offer| (offer.sequence, offer.id))
            .collect()
        })
        .unwrap()
}

fn target() -> VarIntField<PathId> {
    VarIntField::shortest(ADDITIONAL_PATH)
}

fn disclose(payload: &mut Vec<u8>, sequence: u8, byte: u8) {
    disclose_retiring_before(payload, sequence, byte, 0);
}

fn disclose_retiring_before(payload: &mut Vec<u8>, sequence: u8, byte: u8, floor: u8) {
    write_path_new_connection_id_frame(
        payload,
        PathNewConnectionIdFrame::new(
            target(),
            VarIntField::shortest(VarInt::from(sequence)),
            VarIntField::shortest(VarInt::from(floor)),
            NonEmptyCid::new(cid(&[byte; 8])).unwrap(),
            StatelessResetToken::new([byte; 16]),
        )
        .unwrap(),
    );
}

// Supply exactly one server packet on path zero via the in-memory router.
// These tests control frame order independently of the server's send plan.
fn deliver(pair: &mut Connected, number: u32, payload: &[u8]) {
    let packet = server_packet(&mut pair.server, number, payload);
    pair.client_routing.deliver(packet, &pair.client_link);
    assert!(pair.client_outer.poll(&mut pair.client).is_pending());
}

// Seal one server packet on path zero to the client's ID.
fn server_packet(
    server: &mut ConnectionDriver<ServerDriver>,
    number: u32,
    payload: &[u8],
) -> Bytes {
    type Server = Connection<ServerChoices, Parts>;
    server
        .operate(&KeyAddress::<Server, _>::here(), |view| {
            seal_packet(
                ViewField::<Keys>::field(&view),
                PathId::ZERO,
                cid(&CLIENT_CID),
                number,
                payload,
            )
        })
        .unwrap()
        .unwrap()
}

fn seal_packet(
    keys: &Keys,
    path: PathId,
    destination: ConnectionId,
    number: u32,
    payload: &[u8],
) -> Bytes {
    use sakuya_wire_v1::{
        header::{ShortPacketHeader, codec::write_short_packet_header},
        packet_number::PacketNumberLength,
    };
    let keys = keys.send().unwrap();
    let mut packet = Vec::new();
    write_short_packet_header(
        &mut packet,
        ShortPacketHeader::new(
            false,
            keys.key_phase(),
            PacketNumberLength::Four,
            destination,
        ),
    );
    let offset = packet.len();
    packet.extend_from_slice(&number.to_be_bytes());
    let header_len = packet.len();
    packet.extend_from_slice(payload);
    packet.resize(packet.len() + 16, 0);
    keys.packet()
        .seal(
            &path,
            PacketNumber::new(u64::from(number)).unwrap(),
            &mut packet,
            header_len,
        )
        .unwrap();
    keys.header().apply(&mut packet, offset).unwrap();
    Bytes::from(packet)
}

fn check_limit(pair: &mut Connected, expected: PathId) {
    pair.client
        .operate(
            &sakuya_connection::kind::Open::<ClientChoices, Parts>::at(),
            |view| {
                let paths = ViewField::<PathTableOf<ClientChoices>>::field(&view)
                    .paths()
                    .expect("multipath was negotiated");
                assert_ne!(
                    paths.target(expected),
                    sakuya_connection_multipath::paths::PathIdStatus::Unused
                );
                let next = PathId::new(u32::from(expected) + 1);
                assert_eq!(
                    paths.target(next),
                    sakuya_connection_multipath::paths::PathIdStatus::Unused
                );
            },
        )
        .unwrap()
        .unwrap();
}

fn acknowledge_zero(payload: &mut Vec<u8>) -> VarInt {
    use sakuya_wire_multipath::frame::path_ack::{PathAckFrame, codec::write_path_ack_frame};

    let ack = PathAckFrame::from_packet_ranges(
        target(),
        [PacketNumber::ZERO..=PacketNumber::ZERO],
        VarIntField::shortest(VarInt::ZERO),
        None,
    )
    .unwrap();
    let ack_type = ack.type_value();
    write_path_ack_frame(payload, ack);
    ack_type
}

fn assert_frame_error(pair: &mut Connected, code: TransportErrorCode, frame_type: VarInt) {
    pair.client
        .operate(&KeyAddress::<Root, _>::here(), |view| {
            let close =
                ViewField::<CloseReasonRecord<v1::CloseCauseOf<ClientChoices, Parts>>>::field(
                    &view,
                );
            let Some(CloseReason::Local(cause)) = close.reason() else {
                panic!("{:?}", close.reason())
            };
            let LocalCloseCause::Connection(error) = cause.as_ref() else {
                panic!("{cause:?}")
            };
            assert_eq!(error.code(), code);
            assert_eq!(error.frame_type(), Some(frame_type));
        })
        .unwrap()
        .unwrap();
}

fn assert_open(pair: &mut Connected) {
    assert_client_open(&mut pair.client);
}

fn assert_client_open(client: &mut ConnectionDriver<client::ClientDriver>) {
    client
        .operate(&KeyAddress::<Root, _>::here(), |view| {
            let close =
                ViewField::<CloseReasonRecord<v1::CloseCauseOf<ClientChoices, Parts>>>::field(
                    &view,
                );
            assert!(close.reason().is_none(), "{:?}", close.reason());
        })
        .unwrap()
        .unwrap();
}

fn abandon(payload: &mut Vec<u8>) {
    write_path_abandon_frame(
        payload,
        PathAbandonFrame::new(
            target(),
            VarIntField::shortest(TransportErrorCode::NO_ERROR),
        ),
    );
}

// Deliver the real handshake up to the server's confirmation. Replace only
// that poll's outgoing flight so the client receives both frames in one packet.
fn before_handshake_done(client_max: PathId, server_max: PathId) -> Connected {
    let mut pair = start_with_offer(
        multipath_args(Some(client_max)),
        multipath_args(Some(server_max)),
        None,
    );
    for tick in 0..3000 {
        advance_to(ms(tick));
        assert!(pair.server_outer.poll(&mut pair.server).is_pending());
        let flight = common::take_sent();
        let server = &mut pair.server;
        if confirmed!(server, ServerChoices, Role::Server) {
            let client = &mut pair.client;
            assert!(!confirmed!(client, ClientChoices, Role::Client));
            check_limit(&mut pair, PathId::ZERO);
            assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (false, false, false));
            return pair;
        }
        for (_, datagram) in flight {
            pair.client_routing.deliver(datagram, &pair.client_link);
        }
        native_link::poll_and_deliver(
            &pair.client_outer,
            &mut pair.client,
            &pair.server_routing,
            &pair.server_link,
        );
    }
    panic!("server did not confirm the handshake by 3s");
}

fn deliver_with_handshake_done(pair: &mut Connected, append: impl FnOnce(&mut Vec<u8>)) {
    use sakuya_wire_v1::frame::handshake_done::{
        HandshakeDoneFrame, codec::write_handshake_done_frame,
    };

    let mut payload = Vec::new();
    write_handshake_done_frame(&mut payload, HandshakeDoneFrame);
    append(&mut payload);
    deliver(pair, 1000, &payload);
}

fn deliver_handshake_done(pair: &mut Connected, append: impl FnOnce(&mut Vec<u8>)) {
    deliver_with_handshake_done(pair, append);
    let client = &mut pair.client;
    assert!(confirmed!(client, ClientChoices, Role::Client));
}

#[test]
fn max_path_id_after_handshake_done_in_one_packet_prepares_the_new_path() {
    let mut pair = before_handshake_done(ADDITIONAL_PATH, PathId::ZERO);
    deliver_handshake_done(&mut pair, |payload| {
        write_max_path_id_frame(payload, MaxPathIdFrame::new(target()));
    });
    check_limit(&mut pair, ADDITIONAL_PATH);
    assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (true, true, true));
}

#[test]
fn path_abandon_after_handshake_done_in_one_packet_skips_to_the_next_path() {
    let next = PathId::new(2);
    let mut pair = before_handshake_done(next, next);
    assert_eq!(nodes(&mut pair, next), (false, false, false));
    deliver_handshake_done(&mut pair, abandon);
    check_limit(&mut pair, next);
    // Only the entry for the client's PATH_ABANDON response remains.
    assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (true, false, false));
    assert!(answer(&mut pair, ADDITIONAL_PATH).is_some());
    assert_eq!(nodes(&mut pair, next), (true, true, true));
}

#[test]
fn connection_close_after_handshake_done_in_one_packet_prepares_no_path() {
    use sakuya_var_int::VarIntWidth;
    use sakuya_wire_v1::frame::connection_close::{
        CloseErrorCode, ConnectionCloseFrame, codec::write_connection_close_frame,
    };

    let mut pair = before_handshake_done(ADDITIONAL_PATH, ADDITIONAL_PATH);
    LAST_PREPARATION.set(None);
    deliver_with_handshake_done(&mut pair, |payload| {
        write_connection_close_frame(
            payload,
            ConnectionCloseFrame::new(
                CloseErrorCode::Application {
                    code: VarIntField::shortest(VarInt::from_u32(7).into()),
                },
                VarIntWidth::One,
                &b"bye"[..],
            )
            .unwrap(),
        );
    });
    assert_eq!(LAST_PREPARATION.take(), None);
    let open = sakuya_connection::kind::Open::<ClientChoices, Parts>::at();
    assert_eq!(pair.client.operate(&open, |_| ()), Ok(None));
    assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (false, false, false));
    pair.client
        .operate(&KeyAddress::<Root, _>::here(), |view| {
            let close =
                ViewField::<CloseReasonRecord<v1::CloseCauseOf<ClientChoices, Parts>>>::field(
                    &view,
                );
            assert!(matches!(close.reason(), Some(CloseReason::Peer(_))));
        })
        .unwrap()
        .unwrap();
}

fn with_reservation() -> Connected {
    let mut pair = pair();
    let mut payload = Vec::new();
    disclose(&mut payload, 0, 0x51);
    deliver(&mut pair, 1000, &payload);
    assert_eq!(
        offers(&mut pair, ADDITIONAL_PATH).unwrap(),
        [(0, cid(&[0x51; 8]))]
    );
    assert!(!prepared(&mut pair));
    pair
}

// Whether the entry, its send side, and its logical path exist.
fn nodes(pair: &mut Connected, path: PathId) -> (bool, bool, bool) {
    let entry = KeyAddress::<Root, Root>::child::<Entry, _>(path);
    (
        pair.client.operate(&entry, |_| ()).unwrap().is_some(),
        pair.client
            .operate(&Side::at(path), |_| ())
            .unwrap()
            .is_some(),
        pair.client
            .operate(&Path::at(path), |_| ())
            .unwrap()
            .is_some(),
    )
}

// Whether the logical path has a retention.
fn retained(pair: &mut Connected, path: PathId) -> bool {
    pair.client
        .operate(&Kept::at(path), |_| ())
        .unwrap()
        .is_some()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answering {
    Pending,
    InFlight,
}

// The state of the client's own PATH_ABANDON for the path, if it has one.
fn answer(pair: &mut Connected, path: PathId) -> Option<Answering> {
    client_answer(&mut pair.client, path)
}

fn client_answer(
    client: &mut ConnectionDriver<client::ClientDriver>,
    path: PathId,
) -> Option<Answering> {
    use multipath::driver_declarations::LocalAbandonRecord;

    client
        .operate(&Answer::at(path), |view| {
            let frame = ViewField::<LocalAbandonRecord>::field(&view);
            assert_eq!(frame.path(), path);
            if frame.in_flight() {
                Answering::InFlight
            } else {
                assert!(frame.pending().is_some(), "acknowledged frames end at once");
                Answering::Pending
            }
        })
        .unwrap()
}

// Acknowledge every packet the client has sent on path zero.
fn acknowledge_path_zero(pair: &mut Connected, number: u32) {
    let payload = path_zero_ack(&mut pair.client);
    deliver(pair, number, &payload);
}

// A PATH_ACK for every packet the client has sent on path zero.
fn path_zero_ack(client: &mut ConnectionDriver<client::ClientDriver>) -> Vec<u8> {
    path_ack(client, PathId::ZERO)
}

// A PATH_ACK for every packet the client has sent on `path`.
fn path_ack(client: &mut ConnectionDriver<client::ClientDriver>, path: PathId) -> Vec<u8> {
    use sakuya_connection::v1::driver_declarations::PathSendJournalsOf;
    use sakuya_recovery_v1::{
        packet_number_space::PacketNumberSpaceKind::ApplicationData,
        send_journals::SendJournals as _,
    };
    use sakuya_wire_multipath::frame::path_ack::{PathAckFrame, codec::write_path_ack_frame};

    let next = client
        .operate(&Path::at(path), |view| {
            ViewField::<PathSendJournalsOf<ClientChoices, Parts>>::into_field(view)
                .journals_mut()
                .get(ApplicationData)
                .unwrap()
                .next_packet_number()
        })
        .unwrap()
        .unwrap();
    let last = next.checked_sub(1).expect("the client sent on the path");
    let mut payload = Vec::new();
    write_path_ack_frame(
        &mut payload,
        PathAckFrame::from_packet_ranges(
            VarIntField::shortest(path),
            [PacketNumber::ZERO..=last],
            VarIntField::shortest(VarInt::ZERO),
            None,
        )
        .unwrap(),
    );
    payload
}

// The client with path one prepared and sending over a link of its own,
// to one of the server's IDs 0x51 and 0x52, beside path zero. It shares its driver with a
// stream writer.
struct TwoLinks {
    client: Rc<RefCell<ConnectionDriver<client::ClientDriver>>>,
    client_driver: DriverTask<client::ClientDriver>,
    outer: Outer,
    server: Direct<ServerDriver>,
    routing: Routing,
    path_zero: TestLinkId,
    extra: TestLinkId,
}

// Push a request at the client's root.
macro_rules! request {
    ($client:expr, $request:expr) => {{
        use nitori_driver::{nitori_hetero::list_pat, request::NodeRequest};
        use sakuya_connection::kind::StartInitialPath;

        let root = KeyAddress::<Root, Root>::here();
        $client
            .lend::<_, StartInitialPath<ClientChoices, Parts>, _>(
                &root,
                |list_pat![requests, _]| {
                    requests.push(NodeRequest::new(root.clone(), $request));
                },
            )
            .unwrap()
            .unwrap();
    }};
}

impl TwoLinks {
    fn new() -> Self {
        let links = Self::prepared();
        links.add_path_one();
        links.poll();
        common::take_sent_markings();
        links
    }

    // Path one prepared, before it has a link path.
    fn prepared() -> Self {
        let mut pair = with_reservation();
        let mut payload = Vec::new();
        // A second ID for the second link.
        disclose(&mut payload, 1, 0x52);
        write_max_path_id_frame(&mut payload, MaxPathIdFrame::new(target()));
        deliver(&mut pair, 1001, &payload);
        assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (true, true, true));
        let Connected {
            client,
            server,
            client_routing,
            client_link,
            client_outer,
            ..
        } = pair;
        let SharedStart { connection, driver } = client.into_shared();
        Self {
            client: connection,
            client_driver: RefCell::new(driver),
            outer: client_outer,
            server,
            routing: client_routing,
            path_zero: client_link,
            extra: link(),
        }
    }

    // As the connection starts its first path: the link path over `extra`,
    // then its recovery layer.
    fn add_path_one(&self) {
        use nitori_driver::{nitori_hetero::list_pat, request::NodeRequest};
        use sakuya_connection::{
            kind::{
                ConnectionRequest, LinkPath, LinkPathRequest, LinkPathStart, RecoveryStart,
                StartInitialPath,
            },
            role::LinkPathInitialRole,
        };

        let extra = &self.extra;
        let mut client = self.client.borrow_mut();
        let root = KeyAddress::<Root, Root>::here();
        client
            .lend::<_, StartInitialPath<ClientChoices, Parts>, _>(
                &root,
                |list_pat![requests, link_requests]| {
                    requests.push(NodeRequest::new(
                        root.clone(),
                        ConnectionRequest::AddLinkPath {
                            path: ADDITIONAL_PATH,
                            link: extra.clone(),
                            start: LinkPathStart {
                                link: TestLink(extra.clone()),
                                role: LinkPathInitialRole::Active,
                                peer_switched_local_id: false,
                                amplification_prepayment: 0,
                                validation: None,
                                peer_address_may_change: false,
                            },
                        },
                    ));
                    link_requests.push(NodeRequest::new(
                        Path::below(
                            ADDITIONAL_PATH,
                            KeyAddress::child::<LinkPath<ClientChoices, Parts>, _>(extra.clone()),
                        ),
                        LinkPathRequest::AddRecovery(RecoveryStart::default()),
                    ));
                },
            )
            .unwrap()
            .unwrap();
    }

    // Path one prepared, and path zero's congestion window filled with
    // stream data the server never acknowledges; then path one gets its
    // link path. Path zero takes no new data, yet stays usable.
    fn path_zero_full() -> (Self, impl Sized) {
        let links = Self::prepared();
        let stream = links.queue_stream(16_000);
        links.poll();
        let sent = sent_from(0);
        assert!(sent.iter().any(|packet| packet.stream), "{sent:?}");
        links.add_path_one();
        common::take_sent_markings();
        common::take_batch_sizes();
        (links, stream)
    }

    fn poll(&self) {
        assert!(
            self.outer
                .poll(&mut *self.client_driver.borrow_mut())
                .is_pending()
        );
    }

    // Let path one send what path zero left of the first stream.
    fn drain_path_one(&self) {
        self.poll();
        common::take_sent_markings();
        common::take_batch_sizes();
    }

    // Queue `len` bytes on a new stream, to any active link path. The
    // stream keeps its data while the returned value lives.
    #[must_use]
    fn queue_stream(&self, len: usize) -> impl Sized + use<> {
        use core::task::{Context, Poll, Waker};
        use v1::application_handles::stream::StreamWrite as _;

        let handle = ConnectionHandle::new(Rc::clone(&self.client));
        let layer = ready(handle.established()).expect("the handshake completed");
        let (mut writer, reader) = layer.try_open_bi().expect("the peer grants streams");
        let data = vec![7; len];
        let mut input = &data[..];
        let written = writer.poll_write_with(
            &mut Context::from_waker(Waker::noop()),
            &mut input,
            &Default::default(),
            &sakuya_stream_v1::send_options::destination::AnyActiveLinkPath,
        );
        assert!(matches!(written, Poll::Ready(Ok(_))), "{written:?}");
        assert!(input.is_empty(), "the stream takes all {len} bytes");
        (handle, layer, writer, reader)
    }

    fn abandon_path_one(&self) {
        use sakuya_connection::kind::ConnectionRequest;
        use sakuya_wire_multipath::error::APPLICATION_ABANDON_PATH;

        request!(
            self.client.borrow_mut(),
            ConnectionRequest::AbandonPath {
                path: ADDITIONAL_PATH,
                error: APPLICATION_ABANDON_PATH,
            }
        );
    }

    // Deliver one server packet on path zero.
    fn deliver(&mut self, number: u32, payload: &[u8]) {
        let packet = server_packet(&mut self.server, number, payload);
        self.routing.deliver(packet, &self.path_zero);
        self.poll();
    }

    fn has_send_side(&self) -> bool {
        self.client
            .borrow_mut()
            .operate(&Side::at(ADDITIONAL_PATH), |_| ())
            .unwrap()
            .is_some()
    }

    // Once path zero's packets are acknowledged, for a second, path one
    // sends nothing while path zero carries the rest of the stream.
    fn check_silent_while_path_zero_sends_the_stream(&mut self) {
        let payload = path_zero_ack(&mut self.client.borrow_mut());
        let from = sent_count();
        self.deliver(2000, &payload);
        let start = common::now();
        for tick in 1..=1000 {
            advance_to(start + ms(tick));
            self.poll();
        }
        let mut client = self.client.borrow_mut();
        assert!(confirmed!(client, ClientChoices, Role::Client));
        drop(client);
        let later = sent_from(from);
        assert!(later.iter().all(|packet| !packet.on_path_one), "{later:?}");
        assert!(later.iter().any(|packet| packet.stream), "{later:?}");
        assert_eq!(self.accepted_on_extra(), 0);
    }

    // How many datagrams the extra link accepted since the last call.
    fn accepted_on_extra(&self) -> usize {
        common::take_sent_markings()
            .iter()
            .filter(|(link, _)| *link == self.extra)
            .count()
    }
}

// One 1-RTT packet the client sent, as its event records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SentPacket {
    // Whether it went on path one, to the server's ID 0x51 or 0x52.
    on_path_one: bool,
    // The error code of a PATH_ABANDON for path one in it.
    abandons: Option<TransportErrorCode>,
    // Whether it carries stream data.
    stream: bool,
}

// The client's 1-RTT packets from its `from`th sent packet on.
fn sent_from(from: usize) -> Vec<SentPacket> {
    use core::marker::PhantomData;
    use nitori_driver::nitori_hetero::sum::Sum2;
    use sakuya_wire_multipath::frame::Frame;
    use sakuya_wire_v1::{
        encryption_level::EncryptionLevel,
        frame::{FrameRun, set::Frames},
    };

    let headers = common::events::sent_headers(Role::Client);
    common::events::sent_details(Role::Client)
        .into_iter()
        .zip(headers)
        .skip(from)
        .filter(|((level, ..), _)| *level == EncryptionLevel::OneRtt)
        .map(|((_, _, _, payload), header)| {
            let mut packet = SentPacket {
                on_path_one: header[1..9] == [0x51; 8] || header[1..9] == [0x52; 8],
                abandons: None,
                stream: false,
            };
            for frame in Frames::new(&payload[..], PhantomData::<Parts>) {
                match frame.unwrap() {
                    Sum2::V1(Frame::PathAbandon(abandon))
                        if abandon.path_id().get() == ADDITIONAL_PATH =>
                    {
                        packet.abandons = Some(abandon.error_code().get());
                    }
                    Sum2::V0(FrameRun::Stream(_)) => packet.stream = true,
                    _ => {}
                }
            }
            packet
        })
        .collect()
}

// The stream data in the client's 1-RTT packets from its `from`th sent
// packet on: whether it went on path one, the stream, and the byte range.
fn stream_data_from(from: usize) -> Vec<(bool, StreamId, core::ops::Range<u64>)> {
    use core::marker::PhantomData;
    use nitori_driver::nitori_hetero::sum::Sum2;
    use sakuya_wire_v1::{
        encryption_level::EncryptionLevel,
        frame::{FrameRun, set::Frames},
    };

    let headers = common::events::sent_headers(Role::Client);
    let mut data = Vec::new();
    for ((level, _, _, payload), header) in common::events::sent_details(Role::Client)
        .into_iter()
        .zip(headers)
        .skip(from)
    {
        if level != EncryptionLevel::OneRtt {
            continue;
        }
        let on_path_one = header[1..9] == [0x51; 8] || header[1..9] == [0x52; 8];
        for frame in Frames::new(&payload[..], PhantomData::<Parts>) {
            if let Sum2::V0(FrameRun::Stream(stream)) = frame.unwrap()
                && !stream.data().is_empty()
            {
                let start = stream.data_offset().get();
                let end = start + stream.data().len() as u64;
                data.push((on_path_one, stream.stream_id().get(), start..end));
            }
        }
    }
    data
}

// How many bytes of `stream` the `data` entries on path one (`on_path_one`)
// or on path zero cover, a byte counted once.
fn covered_bytes(
    data: &[(bool, StreamId, core::ops::Range<u64>)],
    on_path_one: bool,
    stream: StreamId,
) -> u64 {
    let mut ranges: Vec<_> = data
        .iter()
        .filter(|(path_one, id, _)| *path_one == on_path_one && *id == stream)
        .map(|(_, _, range)| range.clone())
        .collect();
    ranges.sort_by_key(|range| range.start);
    let mut covered = 0;
    let mut next = 0;
    for range in ranges {
        let start = range.start.max(next);
        if range.end > start {
            covered += range.end - start;
            next = range.end;
        }
    }
    covered
}

fn on_path_one(sent: Vec<SentPacket>) -> Vec<SentPacket> {
    sent.into_iter()
        .filter(|packet| packet.on_path_one)
        .collect()
}

fn sent_count() -> usize {
    common::events::sent_details(Role::Client).len()
}

// A task that counts how often it is woken.
#[derive(Default)]
struct Woken(std::sync::atomic::AtomicUsize);

impl std::task::Wake for Woken {
    fn wake(self: std::sync::Arc<Self>) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Woken {
    fn take(&self) -> usize {
        self.0.swap(0, std::sync::atomic::Ordering::SeqCst)
    }
}

// A task that polls futures and counts how often it is woken.
struct Task {
    woken: std::sync::Arc<Woken>,
    waker: core::task::Waker,
}

impl Task {
    fn new() -> Self {
        let woken = std::sync::Arc::new(Woken::default());
        Self {
            waker: core::task::Waker::from(std::sync::Arc::clone(&woken)),
            woken,
        }
    }

    fn poll<F: Future>(&self, future: core::pin::Pin<&mut F>) -> core::task::Poll<F::Output> {
        future.poll(&mut core::task::Context::from_waker(&self.waker))
    }

    // How often it was woken since the last call.
    fn woken(&self) -> usize {
        self.woken.take()
    }
}

#[path = "abandonment.rs"]
mod abandonment;

#[path = "early_ids/abandoning.rs"]
mod abandoning;

#[path = "cross_path.rs"]
mod cross_path;

#[path = "early_ids/installation.rs"]
mod installation;

#[path = "limits.rs"]
mod limits;

#[path = "early_ids/local_abandonment.rs"]
mod local_abandonment;

#[path = "early_ids/opening.rs"]
mod opening;

#[path = "early_ids/peer_abandonment.rs"]
mod peer_abandonment;

#[path = "early_ids/resuming.rs"]
mod resuming;

#[path = "early_ids/send_buffer_limit.rs"]
mod send_buffer_limit;

#[path = "scheduling.rs"]
mod scheduling;

#[path = "early_ids/shared_link.rs"]
mod shared_link;
#[path = "early_ids/symmetric_nat.rs"]
mod symmetric_nat;

#[path = "early_ids/validating.rs"]
mod validating;
