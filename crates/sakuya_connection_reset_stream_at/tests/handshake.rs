//! Negotiate reliable stream reset over an in-memory routed link.
#![recursion_limit = "512"]

#[path = "../../sakuya_connection/tests/common/mod.rs"]
mod common;
#[path = "../../sakuya_connection/tests/common/handshake_native.rs"]
mod fixtures;
include!("../../sakuya_connection/tests/common/choices.rs");
#[path = "handshake/client.rs"]
mod client;
#[path = "handshake/extension_args.rs"]
mod extension_args;

macro_rules! native_stream_set_order {
    () => {
        native_stream_set!(
            v1_first,
            [v1::Part, reset_stream_at::Part],
            start,
            [start, ()],
            [v1, extension],
            v1,
            extension
        );
    };
}

#[path = "handshake/native_set.rs"]
mod native_set;
#[path = "handshake/resumption.rs"]
mod resumption;

use std::{cell::RefCell, num::NonZeroUsize, rc::Rc, sync::Arc, task::Poll};

use bytes::Bytes;
use kasen_handshake::clock::ManualClock;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{driver::ViewField, structure::KeyAddress};
use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::{ConnectionComposition, ConnectionDriver},
    kind::{Connection, ConnectionPriority, LinkPath, LogicalPath, Recovery},
    prelude::*,
    share::SoleLogicalPath,
    start::PartStarts,
    v1::{
        self,
        amplification::AddressValidation,
        application_handles::{
            connection::ConnectionHandle, established_layer::EstablishedLayerHandle,
        },
        close::{CloseReasonRecord, LocalCloseCause},
        first_flight::FirstFlight,
        new_token::ServerOnlyStart,
        parameters::LocalTransportParameters,
    },
};
use sakuya_connection_reset_stream_at::{
    self as reset_stream_at, PeerResetStreamAt, ResetAtError, ResetStreamAt as ResetsAt,
    ResetStreamAtChoices,
};
use sakuya_stream_reset_stream_at::send::ResetAtError as SendResetAtError;
use sakuya_stream_v1::{
    connection::{CloseReason, LayerEnd, LayerEndedError},
    receive::read::ReadError,
    send::finish::CloseError,
    waker_registration::WakerRegistration,
};
use sakuya_test_support::driving::{self, SharedStart};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::list;
use sakuya_wire_reset_stream_at::ResetStreamAt;
use sakuya_wire_v1::{application_error::ApplicationErrorCode, role::Role};

use client::{ClientChoices, ClientDriver, Parts};
use common::{Outer, TestClock, TestLink, TestReceiver, advance_to, ms};
use extension_args::extension_args;
use fixtures::{
    CLIENT_CID, CLIENT_DCID, ClientConfiguration, Routing, SERVER_CID, ServerConfiguration,
    TlsSynchronization, args, arrived, cid, client_configuration, first_local, link, poll_now,
    ready, server_capacities, server_configuration, tls_clock,
};

choices!(
    pub ServerChoices,
    v1::Server<ServerConfiguration, common::TestNewTokenIssuer>,
    common::events::RecordingEvents
);
impl ResetStreamAtChoices for ServerChoices {}

struct Mine;
sakuya_connection::composition!(impl for Mine: server ServerChoices, [v1::Part, reset_stream_at::Part]);
type ServerDriver = Mine;
type ServerRoot = Connection<ServerChoices, Parts>;
type ClientRoot = Connection<ClientChoices, Parts>;
type ClientShared = Rc<RefCell<ConnectionDriver<ClientDriver>>>;
type ServerShared = Rc<RefCell<ConnectionDriver<ServerDriver>>>;
type ClientHandle = ConnectionHandle<ClientShared>;
type ServerHandle = ConnectionHandle<ServerShared>;
type ServerLayer = EstablishedLayerHandle<ServerShared>;

fn server_args(
    first_flight: FirstFlight<ServerChoices>,
    receiver: TestReceiver,
    routing: &Routing,
) -> v1::ConnectionArgs<ServerChoices, Parts> {
    args(
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        first_flight,
        receiver,
        routing,
        first_local(&SERVER_CID, 0x5e),
    )
}

#[test]
fn the_driver_builds_reliable_reset_from_its_part_arguments() {
    for parameter in [None, Some(ResetStreamAt)] {
        let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
        let (start, v1) = server_args(FirstFlight::Datagrams(Vec::new()), receiver, &routing)
            .into_driver_inputs();
        let mut driver = sakuya_connection::kind::driver_with_phases::<ServerDriver, _, _>(
            TestClock,
            list![start, ()],
            list![v1, extension_args(parameter.is_some()), ()],
            ConnectionPriority::Normal,
        );
        let open = sakuya_connection::kind::Open::<ServerChoices, Parts>::at();
        driver
            .operate(&open, |view| {
                let local =
                    ViewField::<LocalTransportParameters<reset_stream_at::Part>>::into_field(view);
                assert_eq!(local.configured(), Some(&list![parameter]));
            })
            .unwrap()
            .unwrap();
    }
}

struct Run {
    client: ClientShared,
    server: ServerShared,
    client_handle: ClientHandle,
    server_handle: ServerHandle,
}

impl Run {
    fn assert_neither_side_is_closing(&self) {
        assert_eq!(
            self.client.borrow_mut().operate(
                &KeyAddress::<ClientRoot, ClientRoot>::here(),
                |view| {
                    ViewField::<CloseReasonRecord<v1::CloseCauseOf<ClientChoices, Parts>>>::field(
                        &view,
                    )
                    .is_written()
                },
            ),
            Ok(Some(false)),
            "the client's connection is not closing"
        );
        assert_eq!(
            self.server.borrow_mut().operate(
                &KeyAddress::<ServerRoot, ServerRoot>::here(),
                |view| {
                    ViewField::<CloseReasonRecord<v1::CloseCauseOf<ServerChoices, Parts>>>::field(
                        &view,
                    )
                    .is_written()
                },
            ),
            Ok(Some(false)),
            "the server's connection is not closing"
        );
    }
}

fn initial_recovery<T: ConnectionChoices<Link = TestLink>>(
    link: &common::TestLinkId,
) -> KeyAddress<Connection<T, Parts>, Recovery<T, Parts>>
where
    Parts: PartStarts<T, Parts>,
{
    LogicalPath::<T, Parts>::below(
        SoleLogicalPath,
        KeyAddress::below::<LinkPath<T, Parts>, _, _>(
            link.clone(),
            KeyAddress::child::<Recovery<T, Parts>, _>(()),
        ),
    )
}

#[test]
fn constructs_server_before_receiving_a_first_flight() {
    let server_link = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let args = server_args(FirstFlight::Datagrams(Vec::new()), receiver, &routing);
    let started = <Mine as ConnectionComposition>::connection(
        TestClock,
        list![args, extension_args(true)],
        SoleLogicalPath,
        TestLink(server_link.clone()),
    );
    let mut server =
        sakuya_test_support::driving::Direct::new(started, server_configuration(&tls_clock()));
    assert_eq!(
        server.operate(&initial_recovery::<ServerChoices>(&server_link), |_| ()),
        Ok(Some(()))
    );
}

/// Drive both ends for up to three seconds of the test clock.
fn run_announcing(
    server_announces: bool,
    client_announces: bool,
    clock: &Arc<ManualClock<TlsSynchronization>>,
    done: impl FnMut(&Run) -> bool,
) {
    run_with_configurations(
        (server_configuration(clock), server_announces),
        (client_configuration(clock, 1), client_announces),
        |_| (),
        done,
    );
}

/// As [`run_announcing`], each side with its TLS configuration and whether it
/// announces `reset_stream_at`; `before_server` uses the client's handle
/// after its ClientHello, before the server exists.
fn run_with_configurations(
    (server_configuration, server_announces): (ServerConfiguration, bool),
    (client_configuration, client_announces): (ClientConfiguration, bool),
    before_server: impl FnOnce(&ClientHandle),
    mut done: impl FnMut(&Run) -> bool,
) {
    common::events::reset();
    common::reset_links();
    advance_to(ms(0));
    let (client_link, server_link) = (link(), link());
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let client_start = client::start(
        client_announces,
        TestLink(client_link.clone()),
        client_receiver,
        &client_routing,
    );
    let SharedStart {
        connection: client,
        driver: mut client_driver,
    } = driving::share(client_start, client_configuration, |driver| {
        Rc::new(RefCell::new(driver))
    });
    assert_eq!(
        client
            .borrow_mut()
            .operate(&initial_recovery::<ClientChoices>(&client_link), |_| ()),
        Ok(Some(()))
    );
    let client_handle = ConnectionHandle::new(Rc::clone(&client));
    let client_outer = Outer::new();
    assert!(client_outer.poll(&mut client_driver).is_pending());
    before_server(&client_handle);
    assert!(client_outer.poll(&mut client_driver).is_pending());
    let first_flight: Vec<_> = common::take_sent()
        .into_iter()
        .map(|(_, datagram)| arrived(datagram, &server_link))
        .collect();
    assert!(!first_flight.is_empty(), "the client sent its first flight");

    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let server_start = <Mine as ConnectionComposition>::connection(
        TestClock,
        list![
            server_args(
                FirstFlight::Datagrams(first_flight),
                server_receiver,
                &server_routing
            ),
            extension_args(server_announces),
        ],
        SoleLogicalPath,
        TestLink(server_link.clone()),
    );
    let SharedStart {
        connection: server,
        driver: mut server_driver,
    } = driving::share(server_start, server_configuration, |driver| {
        Rc::new(RefCell::new(driver))
    });
    assert_eq!(
        server
            .borrow_mut()
            .operate(&initial_recovery::<ServerChoices>(&server_link), |_| ()),
        Ok(Some(()))
    );
    let run = Run {
        client_handle,
        server_handle: ConnectionHandle::new(Rc::clone(&server)),
        client,
        server,
    };

    let server_outer = Outer::new();
    for tick in 0..3000 {
        advance_to(ms(tick));
        loop {
            assert!(server_outer.poll(&mut server_driver).is_pending());
            let server_sent = common::take_sent();
            let server_moved = !server_sent.is_empty();
            for (_, datagram) in server_sent {
                client_routing.deliver(datagram, &client_link);
            }

            assert!(client_outer.poll(&mut client_driver).is_pending());
            let client_sent = common::take_sent();
            if !server_moved && client_sent.is_empty() {
                break;
            }
            for (_, datagram) in client_sent {
                server_routing.deliver(datagram, &server_link);
            }
        }
        if done(&run) {
            return;
        }
    }
    panic!(
        "the handshake scenario did not complete by 3s: client {:?}; server {:?}",
        common::events::recorded(Role::Client),
        common::events::recorded(Role::Server),
    );
}

fn code(value: u32) -> ApplicationErrorCode {
    ApplicationErrorCode::new(VarInt::from_u32(value))
}

/// The client writes 10 bytes on a stream and resets it at a reliable
/// size of 4: the server, which announced `reset_stream_at`, reads the
/// first 4 bytes and then the reset, with its code and reliable size
/// (draft-ietf-quic-reliable-stream-reset §4, §5). The client could
/// reset so only because the server's parameter reached it. The client
/// learns that those 4 bytes arrived.
#[test]
fn a_reset_at_a_reliable_size_delivers_the_prefix_and_then_the_reset() {
    let clock = tls_clock();
    let mut client_stream = None;
    let mut server_layer: Option<ServerLayer> = None;
    let mut server_stream = None;
    let mut read = Vec::new();
    let mut reset = None;
    let mut acknowledged = None;
    run_announcing(true, true, &clock, |run| {
        if client_stream.is_none()
            && let Poll::Ready(layer) = poll_now(run.client_handle.established())
        {
            let layer = layer.expect("the client's handshake completed");
            let (mut writer, reader) = layer.try_open_bi().expect("the server grants streams");
            ready(writer.write_all_unpin(Bytes::from_static(b"0123456789"), ()))
                .expect("the data is written");
            writer
                .reset_at(code(7), VarInt::from_u32(4))
                .expect("the server announced reset_stream_at");
            client_stream = Some((writer, reader));
        }
        if let Some((writer, _)) = &mut client_stream
            && acknowledged.is_none()
            && let Poll::Ready(size) = poll_now(writer.reliable_acknowledged())
        {
            acknowledged = Some(size.expect("the connection is open"));
        }
        if server_layer.is_none()
            && let Poll::Ready(layer) = poll_now(run.server_handle.established())
        {
            server_layer = Some(layer.expect("the server's handshake completed"));
        }
        if server_stream.is_none()
            && let Some(layer) = &server_layer
            && let Poll::Ready(stream) = poll_now(layer.accept_bi())
        {
            server_stream = Some(stream.expect("the client's stream is accepted"));
        }
        if let Some((_, reader)) = &mut server_stream
            && reset.is_none()
        {
            let maximum = NonZeroUsize::new(64).expect("not zero");
            loop {
                match poll_now(reader.read_chunk_unpin(maximum)) {
                    Poll::Ready(Ok(Some(nitori_io::ChunkSegment {
                        chunk,
                        metadata: (),
                    }))) => read.extend_from_slice(&chunk),
                    Poll::Ready(Ok(None)) => panic!("the stream was reset, not ended"),
                    Poll::Ready(Err(ReadError::Reset { reset: facts, .. })) => {
                        reset = Some(facts);
                        break;
                    }
                    Poll::Ready(Err(error)) => panic!("the stream is reset: {error:?}"),
                    Poll::Pending => break,
                }
            }
        }
        if reset.is_some() {
            run.assert_neither_side_is_closing();
        }
        reset.is_some() && acknowledged.is_some()
    });
    let reset = reset.expect("the server read the reset within 3 s");
    assert_eq!(read, b"0123");
    assert_eq!(acknowledged, Some(VarInt::from_u32(4)));
    assert_eq!(reset.code(), code(7));
    assert_eq!(reset.reliable_size(), VarInt::from_u32(4));
}

/// A server that does not announce `reset_stream_at` takes no
/// RESET_STREAM_AT: the client's writer refuses to reset at a reliable
/// size, and the stream stays as it was (draft §3).
#[test]
fn a_reset_at_a_reliable_size_needs_the_peers_parameter() {
    let clock = tls_clock();
    let mut refused = None;
    run_announcing(false, true, &clock, |run| {
        if let Poll::Ready(layer) = poll_now(run.client_handle.established()) {
            let layer = layer.expect("the client's handshake completed");
            let (mut writer, _) = layer.try_open_bi().expect("the server grants streams");
            ready(writer.write_all_unpin(Bytes::from_static(b"0123456789"), ()))
                .expect("the data is written");
            refused = Some(writer.reset_at(code(7), VarInt::from_u32(4)));
            writer.reset(code(8)).expect("a plain reset is taken");
            return true;
        }
        false
    });
    assert!(
        matches!(refused, Some(Err(ResetAtError::NotSupportedByPeer))),
        "{refused:?}"
    );
}

/// What code generic over the handles asks of the layer of `connection`: its
/// error carries the connection's own reason for closing, with no bound that
/// says so.
fn peer_support<C>(
    _connection: &C,
    layer: &C::Layer,
) -> Result<bool, LayerEndedError<C::CloseCause>>
where
    C: TakeEstablishedLayers<Layer: PeerResetStreamAt>,
{
    layer.peer_supports_reset_stream_at()
}

/// What code generic over a writer is told by two of its capabilities once
/// the layer ended: the same type of error, with no bound that says so.
fn told_by_close_and_reset<W>(writer: &mut W) -> [LayerEndedError<W::CloseCause>; 2]
where
    W: StreamWrite + ResetsAt,
{
    let Err(CloseError::LayerEnded { source: by_close }) = writer.close() else {
        panic!("the layer ended");
    };
    let Err(ResetAtError::Stream {
        source: SendResetAtError::LayerEnded { source: by_reset },
    }) = writer.reset_at(code(7), VarInt::ZERO)
    else {
        panic!("the layer ended");
    };
    [by_close, by_reset]
}

/// A layer tells before any reset whether the peer announced
/// `reset_stream_at`.
#[test]
fn a_layer_tells_whether_its_peer_takes_reset_stream_at() {
    for announced in [false, true] {
        let clock = tls_clock();
        let mut told = None;
        run_announcing(announced, true, &clock, |run| {
            let Poll::Ready(layer) = poll_now(run.client_handle.established()) else {
                return false;
            };
            let layer = layer.expect("the client's handshake completed");
            let supports = peer_support(&run.client_handle, &layer);
            told = Some(supports.expect("the connection is open"));
            true
        });
        assert_eq!(told, Some(announced));
    }
}

/// Polls the wait for the reliable part of `writer`, kept in `registration`,
/// for the task of `outer`.
fn poll_reliable<W: ResetsAt>(
    mut writer: W,
    registration: &mut Option<WakerRegistration>,
    outer: &Outer,
) -> Poll<Result<VarInt, LayerEndedError<W::CloseCause>>> {
    outer.poll(&mut std::pin::pin!(std::future::poll_fn(|cx| {
        writer.poll_reliable_acknowledged(registration, cx)
    })))
}

/// A writer keeps the registration of its wait from one poll to the next: it
/// is woken once the prefix and the reset were acknowledged, and one that
/// drops the registration is not.
#[test]
fn a_wait_for_the_reliable_part_is_kept_beside_the_writer() {
    let clock = tls_clock();
    let (kept, withdrawn, later) = (Outer::new(), Outer::new(), Outer::new());
    let mut registration = None;
    let mut streams = None;
    let mut acknowledged = None;
    run_announcing(true, true, &clock, |run| {
        if streams.is_none()
            && let Poll::Ready(layer) = poll_now(run.client_handle.established())
        {
            let layer = layer.expect("the client's handshake completed");
            let open = || {
                let (mut writer, reader) = layer.try_open_bi().expect("the server grants streams");
                ready(writer.write_all_unpin(Bytes::from_static(b"0123456789"), ()))
                    .expect("the data is written");
                writer
                    .reset_at(code(7), VarInt::from_u32(4))
                    .expect("the server announced reset_stream_at");
                (writer, reader)
            };
            let (mut first, mut second) = (open(), open());
            assert!(poll_reliable(&mut first.0, &mut registration, &kept).is_pending());
            assert!(registration.is_some());
            let mut dropped = None;
            assert!(poll_reliable(&mut second.0, &mut dropped, &withdrawn).is_pending());
            drop(dropped);
            streams = Some((first, second));
            return false;
        }
        let Some((first, second)) = &mut streams else {
            return false;
        };
        if acknowledged.is_none()
            && kept.wakes() > 0
            && let Poll::Ready(size) = poll_reliable(&mut first.0, &mut registration, &kept)
        {
            assert!(registration.is_none());
            acknowledged = Some(size.expect("the connection is open"));
        }
        // the other stream is done as well, and its first wait heard nothing
        acknowledged.is_some() && poll_reliable(&mut second.0, &mut None, &later).is_ready()
    });
    assert_eq!(acknowledged, Some(VarInt::from_u32(4)));
    assert_eq!(withdrawn.wakes(), 0);
}

mod locked_client {
    use super::*;
    use sakuya_connection::v1::{
        amplification::AddressValidation, first_flight::FirstFlight as Ff,
        handshake_done::ClientOnlyStart, retry::ContinueOnRetry,
        streams::locked::LockedStreamSetFamily,
    };

    choices!(
        pub LockedClientChoices,
        v1::Client<fixtures::ClientConfiguration, common::TestTokenSink, ContinueOnRetry>,
        common::events::RecordingEvents,
        common::ending::IntentEndingSendStrategy<I>,
        LockedStreamSetFamily
    );
    impl ResetStreamAtChoices for LockedClientChoices {}

    pub(super) struct LockedMine;
    sakuya_connection::composition!(impl for LockedMine: client LockedClientChoices, [v1::Part, reset_stream_at::Part]);
    pub(super) type LockedClientDriver = LockedMine;

    pub(super) fn start(
        announces: bool,
        link: TestLink,
        receiver: TestReceiver,
        routing: &Routing,
    ) -> sakuya_connection::v1::handshake::Started<LockedClientDriver> {
        <LockedMine as ConnectionComposition>::connection(
            TestClock,
            list![
                args(
                    ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
                    AddressValidation::Validated,
                    fixtures::client_capacities(),
                    Ff::Datagrams(Vec::new()),
                    receiver,
                    routing,
                    first_local(&CLIENT_CID, 0xc1),
                ),
                extension_args(announces),
            ],
            SoleLogicalPath,
            link,
        )
    }
}

/// When the peer did not negotiate `reset_stream_at` and the layer ends
/// normally, every writer of a client that `$client::start` starts reports
/// `LayerEnded` with the same close cause, and not `NotSupportedByPeer`, and
/// a wait for the reliable part of a stream is woken and ends.
macro_rules! writers_agree_on_the_layer_end {
    ($client:ident) => {
        common::events::reset();
        common::reset_links();
        advance_to(ms(0));
        let clock = tls_clock();
        let (client_link, server_link) = (link(), link());
        let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
        let client_start = $client::start(
            false,
            TestLink(client_link.clone()),
            client_receiver,
            &client_routing,
        );
        let SharedStart {
            connection: client,
            driver: mut client_driver,
        } = driving::share(client_start, client_configuration(&clock, 1), |driver| {
            Rc::new(RefCell::new(driver))
        });
        let client_outer = Outer::new();
        assert!(client_outer.poll(&mut client_driver).is_pending());
        let first_flight: Vec<_> = common::take_sent()
            .into_iter()
            .map(|(_, datagram)| arrived(datagram, &server_link))
            .collect();

        let (server_routing, server_receiver) =
            Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
        let server_start = <Mine as ConnectionComposition>::connection(
            TestClock,
            list![
                server_args(
                    FirstFlight::Datagrams(first_flight),
                    server_receiver,
                    &server_routing
                ),
                extension_args(false),
            ],
            SoleLogicalPath,
            TestLink(server_link.clone()),
        );
        let mut server_driver =
            driving::share(server_start, server_configuration(&clock), |driver| {
                Rc::new(RefCell::new(driver))
            })
            .driver;
        let client_handle = ConnectionHandle::new(Rc::clone(&client));
        let server_outer = Outer::new();

        let mut writers = None;
        let waiting = Outer::new();
        let mut registration = None;
        let mut closed = false;
        let mut verified = false;
        for tick in 0..3000 {
            advance_to(ms(tick));
            loop {
                assert!(server_outer.poll(&mut server_driver).is_pending());
                let server_sent = common::take_sent();
                let server_moved = !server_sent.is_empty();
                for (_, datagram) in server_sent {
                    client_routing.deliver(datagram, &client_link);
                }

                assert!(client_outer.poll(&mut client_driver).is_pending());
                let client_sent = common::take_sent();
                if !server_moved && client_sent.is_empty() {
                    break;
                }
                for (_, datagram) in client_sent {
                    server_routing.deliver(datagram, &server_link);
                }
            }
            if writers.is_none()
                && let Poll::Ready(layer) = poll_now(client_handle.established())
            {
                let layer = layer.expect("the client's handshake completed");
                let (mut first, _first_reader) =
                    layer.try_open_bi().expect("the server grants streams");
                let (second, _second_reader) = layer
                    .try_open_bi()
                    .expect("the server grants a second stream");
                assert!(matches!(layer.peer_supports_reset_stream_at(), Ok(false)));
                assert!(poll_reliable(&mut first, &mut registration, &waiting).is_pending());
                assert!(registration.is_some());
                assert_eq!(waiting.wakes(), 0);
                writers = Some((layer, first, second));
            }
            if writers.is_some() && !closed {
                closed = true;
                client_handle.close(common::AppClose(7));
                continue;
            }
            if closed
                && let Some((layer, first, second)) = writers.as_mut()
                && matches!(
                    first.close(),
                    Err(CloseError::LayerEnded { .. })
                )
            {
                let ended = peer_support(&client_handle, layer)
                    .expect_err("the layer ended with the connection");
                assert!(
                    matches!(
                        ended.end(),
                        LayerEnd::ConnectionClosed(CloseReason::Local(_))
                    ),
                    "the query itself tells why: {ended:?}"
                );
                let first_err = first
                    .reset_at(code(7), VarInt::ZERO)
                    .expect_err("the first writer must report layer end");
                let second_err = second
                    .reset_at(code(7), VarInt::ZERO)
                    .expect_err("the second writer must report layer end");
                assert!(waiting.wakes() > 0, "the end of the layer wakes the wait");
                assert!(matches!(
                    poll_reliable(&mut *first, &mut registration, &waiting),
                    Poll::Ready(Err(_))
                ));
                assert!(registration.is_none());
                assert!(matches!(
                    poll_now(first.reliable_acknowledged()),
                    Poll::Ready(Err(_))
                ));
                assert!(matches!(
                    poll_now(second.reliable_acknowledged()),
                    Poll::Ready(Err(_))
                ));
                let extract_local_close = |err: ResetAtError<_>| match err {
                    ResetAtError::Stream {
                        source: SendResetAtError::LayerEnded { source },
                    } => match source.end() {
                        LayerEnd::ConnectionClosed(CloseReason::Local(cause)) => Arc::clone(cause),
                        other => panic!("unexpected layer end: {other:?}"),
                    },
                    other => panic!("unexpected reset error: {other:?}"),
                };
                let first_cause = extract_local_close(first_err);
                let second_cause = extract_local_close(second_err);
                assert!(matches!(
                    first_cause.as_ref(),
                    LocalCloseCause::Application(common::AppClose(7))
                ));
                assert!(Arc::ptr_eq(&first_cause, &second_cause));
                for ended in told_by_close_and_reset(second) {
                    assert!(matches!(
                        ended.end(),
                        LayerEnd::ConnectionClosed(CloseReason::Local(cause))
                            if Arc::ptr_eq(cause, &first_cause)
                    ));
                }
                verified = true;
                break;
            }
        }
        assert!(verified, "client did not close within 3s");
    };
}

/// The writers keep an entry to the layer and find their streams through it.
#[test]
fn lent_writers_agree_on_layer_ended_after_normal_close() {
    writers_agree_on_the_layer_end!(client);
}

/// The writers stand alone, each with its part of the stream.
#[test]
fn locked_writers_agree_on_layer_ended_after_normal_close() {
    writers_agree_on_the_layer_end!(locked_client);
}

#[path = "handshake/required_prefix.rs"]
mod required_prefix;
