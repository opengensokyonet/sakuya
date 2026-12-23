//! Select streams after TLS and migrate the same connection before using them.

use std::{future::poll_fn, pin::Pin, task::Poll};

use sakuya_connection::{
    shared::SharedConnectionDriver,
    v1::{
        common_choices::V1Choices,
        continuation::{ApplicationHandle, ApplicationSlot, Running, Selection, UseStreams},
        preferred_address::probe::PreferredAddressOutcome,
        streams::{
            access::InDriver,
            owned::OwnedStreamSetFamily,
            owner::{DeferredStreams, HeldStream, SelectedStreams},
        },
    },
};
use sakuya_connection_migration::{MigrationStatus, migrate_to_preferred_address};
use sakuya_stream_v1::send_options::destination::AnyActiveLinkPath;
use sakuya_test_support::driving::HandshakeRole;
use sakuya_wire_v1::stream_id::Directionality;
use tokio::sync::oneshot;

use super::*;

struct Deferred;
sakuya_test_support::engine_handshake_types!(Deferred, client ClientEngine);

impl<T: v1::state_choices::StateMakerChoices> v1::common_choices::CommonHostChoices<T>
    for Deferred
{
    type ApplicationError = AppClose;
    type Events<L> = QlogWriter<Parts, TokioClock>;
    type Streams = DeferredStreams;
}
impl<T: v1::state_choices::StateMakerChoices> v1::state_choices::StateHostChoices<T> for Deferred {}

type Choices = ClientConnectionChoices<InMemory, Deferred, ClientTokens, ContinueOnRetry>;
struct Composition;
sakuya_connection::composition!(impl for Composition: client Choices, [v1::Part]);
type Role = ConnectingClient<Composition, Parts, ClientTokens, ContinueOnRetry>;
type Side = <Choices as V1Choices>::Side;
type State = Rc<RefCell<ConnectionDriver<Composition>>>;
type Selected = SelectedStreams<Choices, Parts, OwnedStreamSetFamily>;
type Live = Running<SharedConnectionDriver<State>, Selected>;
type App = ApplicationHandle<Rc<RefCell<ApplicationSlot<Live>>>>;

struct Connected {
    connection: ConnectionHandle<State>,
    app: App,
}

fn start(link: OutgoingLink<InMemory>) -> ClientTask<impl Future<Output = Connected>> {
    let target = ServerTarget::from_host_name("example.com").unwrap();
    let config = client_config!(Choices, None);
    let engine = config.handshake().start(&target);
    let started = link
        .configure::<Role>(config.config, target)
        .start()
        .unwrap();
    let state = Rc::new(RefCell::new(started.driver));
    let connection = ConnectionHandle::new(state.clone());
    let mut running = Running::new(SharedConnectionDriver::new(state));
    let mut tls = Some(<Side as HandshakeRole<Composition, ClientEngine>>::start::<
        State,
    >(started.handshake, engine.into()));
    let (ready, app) = oneshot::channel();
    let handle = connection.clone();
    let driver = spawn_local(async move {
        let mut advance_tls = |cx: &mut std::task::Context<'_>| {
            let Some(flow) = tls.as_mut() else {
                return false;
            };
            if let Poll::Ready(result) =
                <Side as HandshakeRole<Composition, ClientEngine>>::poll_shared::<State>(
                    flow, &handle, cx,
                )
            {
                result.expect("external TLS and ticket processing");
                tls = None;
            }
            true
        };
        let selection = poll_fn(|cx| match running.poll_step(cx) {
            Poll::Pending if advance_tls(cx) => running.poll_step(cx),
            step => step,
        })
        .await
        .expect("the client reaches stream selection");
        assert_eq!(selection, Selection::Established);
        let selected = running
            .select(
                UseStreams::<OwnedStreamSetFamily>::new(Default::default()),
                InDriver,
            )
            .unwrap();
        let mut shared = selected
            .share_established(|slot| Rc::new(RefCell::new(slot)))
            .unwrap();
        assert!(ready.send(shared.handle).is_ok());
        let _ = poll_fn(|cx| match Pin::new(&mut shared.driver).poll(cx) {
            Poll::Pending if advance_tls(cx) => Pin::new(&mut shared.driver).poll(cx),
            step => step,
        })
        .await;
    });
    ClientTask {
        driver,
        ready: async move {
            Connected {
                connection,
                app: app.await.expect("the client selects streams after TLS"),
            }
        },
    }
}

async fn send_request(app: &App) -> HeldStream<Choices, Parts> {
    let stream = app
        .with_stream_access(|access| access.open_held(Directionality::Bidirectional, None))
        .unwrap()
        .expect("the server granted bidirectional streams");
    let HeldStream::Bidirectional { writer, .. } = &stream else {
        panic!("opened a bidirectional stream");
    };
    let mut bytes = REQUEST;
    while !bytes.is_empty() {
        let before = bytes.len();
        poll_fn(|cx| {
            app.with_stream_access(|access| {
                access.writer(writer).unwrap().poll_write_with(
                    cx,
                    &mut bytes,
                    &Default::default(),
                    &AnyActiveLinkPath,
                )
            })
            .unwrap()
        })
        .await
        .expect("write on the selected stream set");
        assert!(bytes.len() < before);
    }
    app.with_stream_access(|access| access.writer(writer).unwrap().close())
        .unwrap()
        .expect("request FIN");
    stream
}

#[test]
fn selected_streams_send_on_the_validated_preferred_address() {
    run_paused(async {
        let v4 = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), PREFERRED_PORT);
        let preferred = SocketAddr::V4(v4);
        let at = preferred_addresses(
            server_address(),
            client_address(),
            PreferredAddressFamilies::Ipv4(v4),
            &[preferred],
        );
        let pair = Pair::connect_with(17, Impairments::both(plain()), None, &at, start).await;
        let client = &pair.client_conn.connection;
        let outcome = within(
            "the client submits a preferred address",
            migrate_to_preferred_address(client.clone()),
        )
        .await
        .unwrap();
        let MigrationStatus::Submitted { address, probe } = outcome.status else {
            panic!("the client did not submit the preferred address");
        };
        assert_eq!(address, preferred);
        assert!(matches!(
            &*within("preferred path validation and switch", probe.finished()).await,
            PreferredAddressOutcome::Switched { .. }
        ));

        // Discard traffic to the original binding. Probe packets alone
        // cannot satisfy the application's read through FIN.
        let before = pair.network.sent_to(preferred).len();
        let unbound = SocketAddr::from(([10, 0, 0, 1], 1));
        pair.network.redirect(at.server, Some(unbound));
        let stream = within(
            "the client sends its request",
            send_request(&pair.client_conn.app),
        )
        .await;
        let layer = pair.server_conn.established().await.unwrap();
        within("the server reads the request and FIN", async {
            let (_writer, mut reader) = layer.accept_bi().await.unwrap();
            let mut received = Vec::new();
            while let Some(segment) = reader
                .read_chunk_unpin(NonZeroUsize::new(1024).unwrap())
                .await
                .unwrap()
            {
                received.extend_from_slice(&segment.chunk);
            }
            assert_eq!(received, REQUEST);
        })
        .await;
        assert!(pair.network.sent_to(preferred).len() > before);
        drop(stream);
        client.close(AppClose(7));
        within("the client's close", client.closed()).await;
        within("the server's close", pair.server_conn.closed()).await;
        pair.finish().await;
    });
}
