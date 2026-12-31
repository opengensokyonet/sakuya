//! Select a stream implementation after starting a real native connection.

#![recursion_limit = "1024"]

use bytes::Bytes;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::call::Respond;
use nitori_hetero::list;
use nitori_io::PollWriteExt as _;
use sakuya_connection::v1::application_handles::stream::LocalSend as _;
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::ConnectionComposition,
    v1::{
        self,
        amplification::AddressValidation,
        application_handles::shared_stream::StreamAccess,
        first_flight::FirstFlight,
        handshake::Started,
        handshake_done::ClientOnlyStart,
        packet_service::{Application, Attached},
        retry::ContinueOnRetry,
        streams::{
            access::InDriver,
            locked::LockedStreamSetFamily,
            owned::OwnedStreamSetFamily,
            owner::{DeferredStreams, SelectedReader, SelectedStreams},
        },
    },
};
use sakuya_test_support::common::{self, TestClock, TestLink, TestLinkId, TestReceiver};

#[macro_use]
#[allow(
    unused_macros,
    reason = "only the native construction fixtures are needed"
)]
#[path = "common/handshake.rs"]
mod fixtures;

use fixtures::*;

choices!(
    ClientChoices,
    v1::Client<ClientConfiguration, common::TestTokenSink, ContinueOnRetry>,
    common::events::RecordingEvents,
    sakuya_connection::send_strategy::ranked::RankedSendStrategy<I>,
    DeferredStreams
);

type Parts = sakuya_wire::parts::List![v1::Part];
struct Client;

sakuya_connection::composition!(impl for Client: client ClientChoices, [v1::Part]);

/// Whether `C` has `StreamAccess`: the inherent constant is found before the
/// one of the trait, and only where its bound holds.
struct StreamAccessOf<C>(std::marker::PhantomData<C>);

impl<C: StreamAccess> StreamAccessOf<C> {
    const IMPLEMENTED: bool = true;
}

trait NoStreamAccess {
    const IMPLEMENTED: bool = false;
}

impl<C> NoStreamAccess for StreamAccessOf<C> {}

#[test]
fn only_a_set_in_the_layer_is_reached_through_the_shared_connection() {
    const {
        assert!(StreamAccessOf::<ServerDriver>::IMPLEMENTED);
        assert!(!StreamAccessOf::<Client>::IMPLEMENTED);
    }
}

fn start_client() -> (Started<Client>, Routing, TestLinkId) {
    let client_link = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let args = args::<ClientChoices, Parts>(
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&CLIENT_CID, 0xc1),
    );
    let (): () = args.common.stream_set;
    let started = Client::connection(TestClock, list![args], PATH, TestLink(client_link.clone()));
    (started, routing, client_link)
}

#[test]
fn one_native_client_accepts_both_stream_implementations() {
    fn responder<R: Respond<Client>>() {}
    type Owned = SelectedStreams<ClientChoices, Parts, OwnedStreamSetFamily>;
    type Locked = SelectedStreams<ClientChoices, Parts, LockedStreamSetFamily>;
    responder::<Attached<Application<Owned, InDriver>>>();
    responder::<Attached<Application<Locked, InDriver>>>();

    common::reset_links();
    common::events::reset();
    common::advance_to(common::ms(0));
    let (_started, _routing, _link) = start_client();
}

#[macro_use]
#[path = "common/native_link.rs"]
mod native_link;

use std::{
    pin::Pin,
    task::{Context, Poll},
};

use common::{Outer, advance_to, events, ms};
use native_link::poll_and_deliver;
use nitori_driver::structure::KeyAddress;
use nitori_hetero::{List, list_pat};
use sakuya_connection::{
    connection_driver::{Connection, ConnectionDriver, ConnectionEntry},
    kind::Connection as ConnectionKind,
    prelude::*,
    v1::{
        advancing::ConnectionExporter,
        application_handles::connection::{ConnectionHandle, ExporterOf},
        close::CloseReasonRecord,
        confirmation::HandshakeConfirmation,
        continuation::{Running, Selection, UseStreams},
        keys::OneRttKeys,
        new_token::ServerOnlyStart,
        streams::{StreamWaiter, owner::HeldStream},
    },
};
use sakuya_connection_handshake::connection_io::HandshakeIo;
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_test_support::{
    connection_driver::{ServerChoices, ServerDriver},
    driving::{Direct, DirectFunction, TestHandshake as _},
};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    role::Role,
    stream_id::{Directionality, Initiator},
};

type ClientRoot = ConnectionKind<ClientChoices, Parts>;
type ServerRoot = ConnectionKind<ServerChoices, Parts>;

fn start_server(
    clock: &TlsClock,
    first: Vec<Datagram>,
    link: &TestLinkId,
) -> (Direct<ServerDriver>, Routing) {
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let args = args::<ServerChoices, Parts>(
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        FirstFlight::Datagrams(first),
        receiver,
        &routing,
        first_local(&SERVER_CID, 0x5e),
    );
    let started = ServerDriver::connection(TestClock, list![args], PATH, TestLink(link.clone()));
    (Direct::new(started, server_configuration(clock)), routing)
}

fn poll_handshake(
    driver: &mut ConnectionEntry<'_, '_, '_, Client>,
    flow: &mut Option<DirectFunction<Client>>,
    cx: &mut Context<'_>,
) {
    if let Some(tls) = flow
        && tls(driver, cx).is_ready()
    {
        *flow = None;
    }
}

// Both client types poll the same transport and the same external TLS flow.
// Stop at a selection before asking either one to make further progress.
macro_rules! poll_client {
    ($running:ident, $flow:expr, $cx:ident) => {{
        match $running.poll_step(&mut $cx) {
            Poll::Pending => {
                $running.with_driver(|driver| poll_handshake(driver, &mut $flow, &mut $cx));
                $running.poll_step(&mut $cx)
            }
            ready => ready,
        }
    }};
}

fn deliver_to_server(routing: &Routing, link: &TestLinkId) {
    for (_, payload) in common::take_sent() {
        routing.deliver(payload, link);
    }
}

#[path = "continued_driver/in_flight.rs"]
mod in_flight;

/// Writes `data` through one view of `writer`: a piece from a buffer, and the
/// rest into storage it lends.
fn write_through_a_view<W>(writer: &mut W, cx: &mut Context<'_>, data: &[u8])
where
    W: StreamSendOptions<
            Parameters: Default,
            Destination = sakuya_stream_v1::send_options::destination::AnyActiveLinkPath,
        > + nitori_call::Receiver<Family = W>
        + Unpin
        + nitori_io::WriteLent<
            sakuya_stream_v1::send_options::SendOptions<W::Parameters, W::Destination>,
        >,
{
    let (mut first, rest) = data.split_at(7);
    let options = Default::default();
    let mut view = core::pin::pin!(core::pin::Pin::new(writer).view());
    let written = W::poll_write(view.as_mut(), cx, &mut first, &options);
    assert!(matches!(written, Poll::Ready(Ok(_))));
    assert!(first.is_empty());
    let wanted = std::num::NonZeroUsize::new(rest.len()).expect("there is a rest");
    let lent = W::poll_write_lent(view.as_mut(), cx, wanted, |lent| {
        bytes::BufMut::put_slice(lent.buffer(), rest);
        Ok::<_, !>(nitori_io::Filled { value: (), options })
    });
    assert!(matches!(
        lent,
        Poll::Ready(Ok(Some(nitori_io::LentOutcome::Kept(kept)))) if kept.count == wanted
    ));
}

struct DirectSelection {
    client: Running<nitori_sync::Exclusive<Connection<Client>>>,
    flow: Option<DirectFunction<Client>>,
    client_outer: Outer,
    client_routing: Routing,
    client_link: TestLinkId,
    server: Direct<ServerDriver>,
    server_outer: Outer,
    server_routing: Routing,
    server_link: TestLinkId,
}

fn direct_at_selection() -> DirectSelection {
    common::reset_links();
    events::reset();
    advance_to(ms(0));
    let clock = tls_clock();
    let (started, client_routing, client_link) = start_client();
    let mut flow =
        Some(client_configuration(&clock, 1).run_direct(HandshakeIo::new(started.handshake)));
    let mut client = Running::new(ConnectionDriver::exclusive(started.connection).unwrap());
    let client_outer = Outer::new();
    let mut cx = Context::from_waker(client_outer.waker());
    assert!(poll_client!(client, flow, cx).is_pending());

    let server_link = link();
    let first = common::take_sent();
    assert!(
        first
            .first()
            .is_some_and(|(_, data)| data.len() >= MIN_DATAGRAM_SIZE)
    );
    let datagrams = first
        .into_iter()
        .map(|(_, data)| arrived(data, &server_link))
        .collect();
    let (mut server, server_routing) = start_server(&clock, datagrams, &server_link);
    let server_outer = Outer::new();
    // Both links use the same send log. Empty it before changing sides.
    for tick in 0..=100 {
        advance_to(ms(tick));
        poll_and_deliver(&server_outer, &mut server, &client_routing, &client_link);
        let step = poll_client!(client, flow, cx);
        deliver_to_server(&server_routing, &server_link);
        if let Poll::Ready(choice) = step {
            assert_eq!(choice.unwrap(), Selection::Established);
            break;
        }
        assert!(tick < 100, "client did not reach its component choice");
    }
    DirectSelection {
        client,
        flow,
        client_outer,
        client_routing,
        client_link,
        server,
        server_outer,
        server_routing,
        server_link,
    }
}

macro_rules! direct_open_test {
    ($name:ident, $family:ty) => {
        #[test]
        fn $name() {
            let selection = direct_at_selection();
            let mut client = selection
                .client
                .select(UseStreams::<$family>::new(Default::default()), InDriver)
                .unwrap();
            let before = events::shared_recorded(Role::Client);
            let _stream = client
                .with_stream_access(|access| {
                    let stream = access
                        .open_held(Directionality::Bidirectional, None)
                        .unwrap();
                    assert_eq!(events::shared_recorded(Role::Client), before);
                    stream
                })
                .unwrap();
            let after = events::shared_recorded(Role::Client);
            assert!(
                after[before.len()..]
                    .iter()
                    .any(|event| matches!(event, events::SharedRecorded::StreamState { .. }))
            );
        }
    };
}

direct_open_test!(direct_locked_defers_stream_events, LockedStreamSetFamily);
direct_open_test!(direct_owned_defers_stream_events, OwnedStreamSetFamily);

#[test]
fn a_direct_client_selects_owned_streams_and_answers_the_servers_first_stream() {
    let DirectSelection {
        client,
        mut flow,
        client_outer,
        client_routing,
        client_link,
        mut server,
        server_outer,
        server_routing,
        server_link,
    } = direct_at_selection();
    let mut cx = Context::from_waker(client_outer.waker());
    let Ok(mut client) = client.select(
        UseStreams::<OwnedStreamSetFamily>::new(Default::default()),
        InDriver,
    ) else {
        panic!("the established client must accept its first stream selection");
    };

    let start = common::now();
    for tick in 0..=100 {
        advance_to(start + ms(tick));
        poll_and_deliver(&server_outer, &mut server, &client_routing, &client_link);
        assert!(poll_client!(client, flow, cx).is_pending());
        deliver_to_server(&server_routing, &server_link);
        let client_done = client.with_driver(|driver| {
            handshake_complete!(*driver, ClientRoot, ClientChoices, Parts, Role::Client)
        });
        let server_done =
            handshake_complete!(*server, ServerRoot, ServerChoices, Parts, Role::Server);
        if client_done && server_done {
            break;
        }
        assert!(tick < 100, "both sides must confirm the handshake");
    }
    for role in [Role::Client, Role::Server] {
        assert!(events::recorded(role).iter().any(|event| matches!(
            event,
            events::Recorded::Received {
                level: EncryptionLevel::Handshake,
                whole: true,
                ..
            }
        )));
    }

    #[cfg(feature = "test-util")]
    let count = client.with_driver(|driver| {
        use nitori_driver::driver::ViewField;
        use sakuya_connection::{kind::Established, v1::streams::native_set::DriverStreamSetOf};
        driver
            .operate(&Established::<ClientChoices, Parts>::at(), |view| {
                ViewField::<DriverStreamSetOf<ClientChoices, Parts>>::into_field(view)
                    .construction_count()
            })
            .unwrap()
            .unwrap()
    });
    #[cfg(feature = "test-util")]
    assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 0);

    let mut shared = server.into_shared();
    let handle = ConnectionHandle::new(shared.connection).unwrap();
    let layer = ready(handle.established()).unwrap();
    let (mut writer, mut answers) = layer.try_open_bi().unwrap();
    const DATA: &[u8] = b"late choice";
    const ANSWER: &[u8] = b"an answer in two writes";
    let mut input = DATA;
    assert!(matches!(
        Pin::new(&mut writer).poll_write(&mut cx, &mut input, &()),
        Poll::Ready(Ok(_))
    ));
    assert!(input.is_empty());
    writer.close().unwrap();
    let mut acknowledged = std::pin::pin!(writer.confirmation());
    let start = common::now();
    for tick in 0..=100 {
        advance_to(start + ms(tick));
        poll_and_deliver(
            &server_outer,
            &mut shared.driver,
            &client_routing,
            &client_link,
        );
        assert!(poll_client!(client, flow, cx).is_pending());
        deliver_to_server(&server_routing, &server_link);
        if let Poll::Ready(result) = server_outer.poll(&mut acknowledged) {
            result.expect("the client acknowledges the data and FIN");
            break;
        }
        assert!(tick < 100, "the server did not receive the stream ACK");
    }
    // No application operation has borrowed the set yet.
    #[cfg(feature = "test-util")]
    assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 1);
    client
        .with_stream_access(|access| {
            use std::num::NonZeroUsize;
            let Poll::Ready(Ok(HeldStream::Bidirectional { writer, reader })) = access
                .poll_accept_held(
                    Directionality::Bidirectional,
                    StreamWaiter::new(&mut None, cx.waker()),
                )
            else {
                panic!("the acknowledged stream must be available to its owner");
            };
            assert_eq!(writer.stream_id(), reader.stream_id());
            assert_eq!(reader.stream_id().initiator(), Initiator::Server);
            assert_eq!(reader.stream_id().index(), 0);
            let mut reader = access
                .reader(&reader)
                .expect("the reader belongs to this layer");
            let Poll::Ready(Ok(Some(data))) = nitori_io::PollReadExt::poll_read_chunk(
                core::pin::Pin::new(&mut reader),
                &mut cx,
                NonZeroUsize::new(DATA.len()).unwrap(),
            ) else {
                panic!("the client must have the acknowledged bytes");
            };
            assert_eq!(bytes::Buf::chunk(&data.chunk), DATA);
            assert!(matches!(
                nitori_io::PollReadExt::poll_read_chunk(
                    core::pin::Pin::new(&mut reader),
                    &mut cx,
                    NonZeroUsize::MIN
                ),
                Poll::Ready(Ok(None))
            ));
            let mut writer = access
                .writer(&writer)
                .expect("the writer belongs to this layer");
            write_through_a_view(&mut writer, &mut cx, ANSWER);
            writer.close().expect("open");
        })
        .expect("the selected layer is still active");
    #[cfg(feature = "test-util")]
    assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 1);

    use nitori_io::ReadChunkHostExt as _;
    let mut received = Vec::new();
    let start = common::now();
    for tick in 0..=100 {
        advance_to(start + ms(tick));
        assert!(poll_client!(client, flow, cx).is_pending());
        deliver_to_server(&server_routing, &server_link);
        poll_and_deliver(
            &server_outer,
            &mut shared.driver,
            &client_routing,
            &client_link,
        );
        let most = std::num::NonZeroUsize::new(ANSWER.len()).unwrap();
        match poll_now(answers.read_chunk_unpin(most)) {
            Poll::Ready(Ok(Some(data))) => received.extend_from_slice(&data.chunk),
            Poll::Ready(Ok(None)) => break,
            Poll::Ready(Err(error)) => panic!("the answer fails: {error:?}"),
            Poll::Pending => {}
        }
        assert!(
            tick < 100,
            "the server did not receive the answer and its end"
        );
    }
    assert_eq!(received, ANSWER);
}

#[path = "continued_driver/shared.rs"]
mod shared;
