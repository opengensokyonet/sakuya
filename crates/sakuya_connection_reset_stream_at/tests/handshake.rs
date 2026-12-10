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

use std::{cell::RefCell, num::NonZeroUsize, rc::Rc, sync::Arc, task::Poll};

use bytes::Bytes;
use kasen_handshake::{clock::ManualClock, message::MessageLimits};
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{
    driver::{Driver, ViewField},
    structure::KeyAddress,
};
use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::{ConnectionDriver, NativeComposition},
    kind::{Connection, ConnectionPriority},
    share::SoleLogicalPath,
    v1::{
        self,
        advancing::HandshakeStart,
        amplification::AddressValidation,
        application_handles::{
            connection::{ConnectionHandle, LayerSelectionOf},
            established_layer::{
                AcceptStreams as _, EstablishedLayerHandle, OpenDetachedStreams as _,
                OpenStreams as _,
            },
            stream::StreamWrite as _,
        },
        close::{CloseReasonRecord, LocalCloseCause},
        first_flight::FirstFlight,
        new_token::ServerOnlyStart,
        parameters::LocalTransportParameters,
    },
};
use sakuya_connection_reset_stream_at::{
    self as reset_stream_at, ResetAtError, ResetStreamAtChoices, StreamResetAt,
};
use sakuya_stream_reset_stream_at::send::ResetAtError as SendResetAtError;
use sakuya_stream_v1::{
    connection::{CloseReason, LayerEnd},
    receive::read::ReadError,
};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::list;
use sakuya_wire_reset_stream_at::ResetStreamAt;
use sakuya_wire_v1::{application_error::ApplicationErrorCode, role::Role};

use client::{ClientChoices, ClientDriver, Parts};
use common::{Outer, TestClock, TestLink, TestReceiver, advance_to, ms};
use extension_args::extension_args;
use fixtures::{
    CLIENT_CID, CLIENT_DCID, Routing, SERVER_CID, ServerEngine, TlsSynchronization, args, arrived,
    cid, first_local, link, poll_now, ready, server_capacities, server_engine, tls_clock,
};

choices!(
    pub ServerChoices,
    v1::Server<ServerEngine, common::TestNewTokenIssuer>,
    common::events::RecordingEvents
);
impl ResetStreamAtChoices for ServerChoices {}

struct Mine;
sakuya_connection::composition!(impl for Mine: server ServerChoices, [v1::Part, reset_stream_at::Part]);
type ServerDriver = <Mine as NativeComposition<ServerChoices, Parts>>::Composition;
type ServerRoot = Connection<ServerChoices, Parts>;
type ClientRoot = Connection<ClientChoices, Parts>;
type ClientShared = Rc<RefCell<ConnectionDriver<ClientDriver>>>;
type ServerShared = Rc<RefCell<ConnectionDriver<ServerDriver>>>;
type ClientHandle = ConnectionHandle<ClientChoices, Parts, ClientShared>;
type ServerHandle = ConnectionHandle<ServerChoices, Parts, ServerShared>;
type ServerLayer =
    EstablishedLayerHandle<ServerChoices, Parts, ServerShared, LayerSelectionOf<ServerChoices>>;

fn server_args(
    clock: &Arc<ManualClock<TlsSynchronization>>,
    first_flight: FirstFlight<ServerChoices>,
    receiver: TestReceiver,
    routing: &Routing,
) -> v1::ConnectionArgs<ServerChoices, Parts> {
    args(
        HandshakeStart::new(server_engine(clock), MessageLimits::default()),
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
        let (start, v1) = server_args(
            &tls_clock(),
            FirstFlight::Datagrams(Vec::new()),
            receiver,
            &routing,
        )
        .into_driver_inputs();
        let mut driver = Driver::<ServerDriver>::new(
            TestClock,
            list![start, ()],
            list![v1, extension_args(parameter.is_some()), ()],
            ConnectionPriority::Normal,
        );
        driver
            .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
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

/// Drive both ends for up to three seconds of the test clock.
fn run_announcing(
    server_announces: bool,
    client_announces: bool,
    clock: &Arc<ManualClock<TlsSynchronization>>,
    mut done: impl FnMut(&Run) -> bool,
) {
    common::events::reset();
    common::reset_links();
    advance_to(ms(0));
    let (client_link, server_link) = (link(), link());
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let client = Rc::new(RefCell::new(client::start(
        client_announces,
        clock,
        TestLink(client_link.clone()),
        client_receiver,
        &client_routing,
    )));
    let client_outer = Outer::new();
    assert!(client_outer.poll(&mut *client.borrow_mut()).is_pending());
    let first_flight: Vec<_> = common::take_sent()
        .into_iter()
        .map(|(_, datagram)| arrived(datagram, &server_link))
        .collect();
    assert!(!first_flight.is_empty(), "the client sent its first flight");

    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let server = Rc::new(RefCell::new(<Mine as NativeComposition<
        ServerChoices,
        Parts,
    >>::connection(
        TestClock,
        list![
            server_args(
                clock,
                FirstFlight::Datagrams(first_flight),
                server_receiver,
                &server_routing
            ),
            extension_args(server_announces),
        ],
        SoleLogicalPath,
        TestLink(server_link.clone()),
    )));
    let run = Run {
        client_handle: ConnectionHandle::new(Rc::clone(&client)),
        server_handle: ConnectionHandle::new(Rc::clone(&server)),
        client,
        server,
    };

    let server_outer = Outer::new();
    for tick in 0..3000 {
        advance_to(ms(tick));
        loop {
            assert!(
                server_outer
                    .poll(&mut *run.server.borrow_mut())
                    .is_pending()
            );
            let server_sent = common::take_sent();
            let server_moved = !server_sent.is_empty();
            for (_, datagram) in server_sent {
                client_routing.deliver(datagram, &client_link);
            }

            assert!(
                client_outer
                    .poll(&mut *run.client.borrow_mut())
                    .is_pending()
            );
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
/// reset so only because the server's parameter reached it.
#[test]
fn a_reset_at_a_reliable_size_delivers_the_prefix_and_then_the_reset() {
    let clock = tls_clock();
    let mut client_stream = None;
    let mut server_layer: Option<ServerLayer> = None;
    let mut server_stream = None;
    let mut read = Vec::new();
    let mut reset = None;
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
        reset.is_some()
    });
    let reset = reset.expect("the server read the reset within 3 s");
    assert_eq!(read, b"0123");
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

mod locked_client {
    use super::*;
    use sakuya_connection::v1::{
        advancing::HandshakeStart as HsStart, amplification::AddressValidation,
        first_flight::FirstFlight as Ff, handshake_done::ClientOnlyStart, retry::ContinueOnRetry,
        streams::locked::LockedStreamSetFamily,
    };

    choices!(
        pub LockedClientChoices,
        v1::Client<fixtures::ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>,
        common::events::RecordingEvents,
        common::ending::IntentEndingSendStrategy<I>,
        LockedStreamSetFamily
    );
    impl ResetStreamAtChoices for LockedClientChoices {}

    pub(super) struct LockedMine;
    sakuya_connection::composition!(impl for LockedMine: client LockedClientChoices, [v1::Part, reset_stream_at::Part]);
    pub(super) type LockedClientDriver =
        <LockedMine as NativeComposition<LockedClientChoices, Parts>>::Composition;

    pub(super) fn start(
        announces: bool,
        clock: &Arc<ManualClock<TlsSynchronization>>,
        link: TestLink,
        receiver: TestReceiver,
        routing: &Routing,
    ) -> ConnectionDriver<LockedClientDriver> {
        <LockedMine as NativeComposition<LockedClientChoices, Parts>>::connection(
            TestClock,
            list![
                args(
                    HsStart::new(fixtures::client_engine(clock, 1), MessageLimits::default()),
                    ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry, ()),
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

/// Regression test for 庚-01: when the peer did not negotiate
/// `reset_stream_at` and the layer ends normally, both a detached writer
/// (`LockedStreamSendShare`) and a shared writer (`SharedStreamSend`)
/// report `LayerEnded` with the same close cause rather than
/// `NotSupportedByPeer`.
#[test]
fn detached_and_shared_writers_agree_on_layer_ended_after_normal_close() {
    common::events::reset();
    common::reset_links();
    advance_to(ms(0));
    let clock = tls_clock();
    let (client_link, server_link) = (link(), link());
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let client = Rc::new(RefCell::new(locked_client::start(
        false,
        &clock,
        TestLink(client_link.clone()),
        client_receiver,
        &client_routing,
    )));
    let client_outer = Outer::new();
    assert!(client_outer.poll(&mut *client.borrow_mut()).is_pending());
    let first_flight: Vec<_> = common::take_sent()
        .into_iter()
        .map(|(_, datagram)| arrived(datagram, &server_link))
        .collect();

    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let server = Rc::new(RefCell::new(<Mine as NativeComposition<
        ServerChoices,
        Parts,
    >>::connection(
        TestClock,
        list![
            server_args(
                &clock,
                FirstFlight::Datagrams(first_flight),
                server_receiver,
                &server_routing
            ),
            extension_args(false),
        ],
        SoleLogicalPath,
        TestLink(server_link.clone()),
    )));
    let client_handle = ConnectionHandle::<
        locked_client::LockedClientChoices,
        Parts,
        Rc<RefCell<ConnectionDriver<locked_client::LockedClientDriver>>>,
    >::new(Rc::clone(&client));
    let server_outer = Outer::new();

    let mut writers = None;
    let mut closed = false;
    let mut verified = false;
    for tick in 0..3000 {
        advance_to(ms(tick));
        loop {
            assert!(server_outer.poll(&mut *server.borrow_mut()).is_pending());
            let server_sent = common::take_sent();
            let server_moved = !server_sent.is_empty();
            for (_, datagram) in server_sent {
                client_routing.deliver(datagram, &client_link);
            }

            assert!(client_outer.poll(&mut *client.borrow_mut()).is_pending());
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
            let (detached_writer, _detached_reader) = layer
                .try_open_bi_detached()
                .expect("the server grants streams");
            let (shared_writer, _shared_reader) = layer
                .try_open_bi()
                .expect("the server grants a second stream");
            writers = Some((detached_writer, shared_writer));
        }
        if writers.is_some() && !closed {
            closed = true;
            client_handle.close(common::AppClose(7));
            continue;
        }
        if closed
            && let Some((detached_writer, shared_writer)) = writers.as_mut()
            && matches!(
                detached_writer.close(),
                Err(sakuya_stream_v1::send::finish::CloseError::LayerEnded { .. })
            )
        {
            let detached_err = detached_writer
                .reset_at(code(7), VarInt::ZERO)
                .expect_err("detached writer must report layer end");
            let shared_err = shared_writer
                .reset_at(code(7), VarInt::ZERO)
                .expect_err("shared writer must report layer end");
            let extract_local_close = |err: ResetAtError<_>| match err {
                ResetAtError::Stream {
                    source: SendResetAtError::LayerEnded { source },
                } => match source.end() {
                    LayerEnd::ConnectionClosed(CloseReason::Local(cause)) => Arc::clone(cause),
                    other => panic!("unexpected layer end: {other:?}"),
                },
                other => panic!("unexpected reset error: {other:?}"),
            };
            let detached_cause = extract_local_close(detached_err);
            let shared_cause = extract_local_close(shared_err);
            assert!(matches!(
                detached_cause.as_ref(),
                LocalCloseCause::Application(common::AppClose(7))
            ));
            assert!(Arc::ptr_eq(&detached_cause, &shared_cause));
            verified = true;
            break;
        }
    }
    assert!(verified, "client did not close within 3s");
}
