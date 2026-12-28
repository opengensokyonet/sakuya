//! A separate handle task waits on the same connection across the handoff.

use std::{
    cell::RefCell,
    future::Future,
    panic::{AssertUnwindSafe, catch_unwind},
    pin::Pin,
    rc::Rc,
};

use sakuya_connection::{
    shared::SharedConnectionDriver,
    v1::{
        application_handles::stream::StreamWriter, close::LocalCloseCause,
        continuation::SelectionError,
    },
};
use sakuya_stream_v1::connection::{AbortCause, CloseReason, LayerEnd};

use super::*;
use common::RunsOnDrop;

#[derive(Clone)]
struct RefusedPoisoned {
    driver: Rc<RefCell<ConnectionDriver<Client>>>,
    lock: Option<Rc<std::sync::Mutex<()>>>,
}
impl nitori_sync::SharedState for RefusedPoisoned {
    type State = ConnectionDriver<Client>;
    fn with<R>(&self, op: impl FnOnce(&mut Self::State) -> R) -> R {
        let _held = self
            .lock
            .as_ref()
            .map(|lock| lock.try_lock().expect("connection reentered or poisoned"));
        op(&mut self.driver.borrow_mut())
    }
}
thread_local! {static REFUSE:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};}
type Shared = RefusedPoisoned;
type Handle = ConnectionHandle<Shared>;
type Owner = SharedConnectionDriver<Shared>;
type Live = Running<Owner, SelectedStreams<ClientChoices, Parts, LockedStreamSetFamily>>;

struct Network {
    connection: std::rc::Weak<RefCell<ConnectionDriver<Client>>>,
    flow: Option<DirectFunction<Client>>,
    client_outer: Outer,
    client_routing: Routing,
    client_link: TestLinkId,
    server_outer: Outer,
    server_routing: Routing,
    server_link: TestLinkId,
}

impl Network {
    fn tick(&mut self, client: &mut Live, server: &mut (impl Future + Unpin)) {
        advance_to(common::now() + ms(1));
        poll_and_deliver(
            &self.server_outer,
            server,
            &self.client_routing,
            &self.client_link,
        );
        let mut cx = Context::from_waker(self.client_outer.waker());
        assert!(poll_client!(client, self.flow, cx).is_pending());
        deliver_to_server(&self.server_routing, &self.server_link);
    }
}

fn start(clock: &TlsClock) -> (Running<Owner>, Handle, NetworkStart) {
    common::reset_links();
    events::reset();
    advance_to(ms(0));
    let (started, routing, link) = start_client();
    let shared = Rc::new(RefCell::new(started.driver));
    let connection = Rc::downgrade(&shared);
    let shared = RefusedPoisoned {
        driver: shared,
        lock: REFUSE.take().then(Rc::default),
    };
    let handle = ConnectionHandle::new(shared.clone());
    let running = Running::new(SharedConnectionDriver::new(shared));
    let flow = client_configuration(clock, 1).run_direct(HandshakeIo::new(started.handshake));
    (
        running,
        handle,
        NetworkStart {
            connection,
            flow,
            routing,
            link,
        },
    )
}

struct NetworkStart {
    connection: std::rc::Weak<RefCell<ConnectionDriver<Client>>>,
    flow: DirectFunction<Client>,
    routing: Routing,
    link: TestLinkId,
}

fn at_selection() -> (Running<Owner>, Handle, Network, Direct<ServerDriver>) {
    let clock = tls_clock();
    let (mut client, handle, start) = start(&clock);
    let mut observer = Waiting::new(async move {
        handle
            .handshake_completed()
            .await
            .expect("client TLS completed");
        handle
    });
    assert!(observer.poll().is_pending());
    let client_outer = Outer::new();
    let mut cx = Context::from_waker(client_outer.waker());
    let mut flow = Some(start.flow);
    assert!(poll_client!(client, flow, cx).is_pending());
    let server_link = link();
    let first = common::take_sent();
    assert!(!first.is_empty());
    let datagrams = first
        .into_iter()
        .map(|(_, data)| arrived(data, &server_link))
        .collect();
    let (mut server, server_routing) = start_server(&clock, datagrams, &server_link);
    let server_outer = Outer::new();
    for tick in 0..=100 {
        advance_to(ms(tick));
        poll_and_deliver(&server_outer, &mut server, &start.routing, &start.link);
        let step = poll_client!(client, flow, cx);
        deliver_to_server(&server_routing, &server_link);
        if let Poll::Ready(choice) = step {
            assert_eq!(choice.unwrap(), Selection::Established);
            assert!(observer.wakes() > 0);
            let Poll::Ready(handle) = observer.poll() else {
                panic!("the original handle must already see handshake completion");
            };
            let network = Network {
                connection: start.connection,
                flow,
                client_outer,
                client_routing: start.routing,
                client_link: start.link,
                server_outer,
                server_routing,
                server_link,
            };
            return (client, handle, network, server);
        }
    }
    panic!("the client did not request its stream selection");
}

fn connected() -> (Live, Handle, Network, Direct<ServerDriver>) {
    let (client, handle, mut network, mut server) = at_selection();
    let Err(failed) = client.select(InDriver, InDriver) else {
        panic!("the driver must not continue without the deferred stream set");
    };
    assert!(matches!(failed.source, SelectionError::MissingStreams));
    let mut client = failed.running;
    let mut cx = Context::from_waker(network.client_outer.waker());
    assert!(matches!(
        client.poll_step(&mut cx),
        Poll::Ready(Ok(Selection::Established))
    ));
    let mut client = client
        .select(
            UseStreams::<LockedStreamSetFamily>::new(Default::default()),
            failed.datagrams,
        )
        .expect("retry the same boundary with a stream implementation");
    for _ in 0..100 {
        network.tick(&mut client, &mut server);
        let confirmed = client.with_driver(|driver| {
            handshake_complete!(*driver, ClientRoot, ClientChoices, Parts, Role::Client)
        });
        if confirmed && handshake_complete!(*server, ServerRoot, ServerChoices, Parts, Role::Server)
        {
            return (client, handle, network, server);
        }
    }
    panic!("the connection did not continue after the failed selection");
}

fn wait_for_stream(client: &mut Live) -> Outer {
    let task = Outer::new();
    client
        .with_stream_access(|access| {
            assert!(
                access
                    .poll_accept_held(
                        Directionality::Bidirectional,
                        StreamWaiter::new(&mut None, task.waker()),
                    )
                    .is_pending()
            );
        })
        .expect("the selected client layer is live");
    task
}

#[test]
fn a_shared_handle_can_close_at_the_selection_before_any_streams_exist() {
    let (mut client, handle, network, _server) = at_selection();
    let mut closed = Waiting::new(handle.closed());
    assert!(closed.poll().is_pending());
    let mut cx = Context::from_waker(network.client_outer.waker());
    assert!(matches!(
        client.poll_step(&mut cx),
        Poll::Ready(Ok(Selection::Established))
    ));
    let wakes = network.client_outer.wakes();
    handle.close(common::AppClose(31));
    assert!(network.client_outer.wakes() > wakes);
    assert!(closed.wakes() > 0);
    assert!(
        matches!(closed.poll(), Poll::Ready(CloseReason::Local(reason))
        if matches!(&*reason, LocalCloseCause::Application(common::AppClose(31))))
    );
    assert!(!matches!(client.poll_step(&mut cx), Poll::Ready(Ok(_))));
    assert!(client.with_driver(|driver| driver.selection()).is_none());
}

#[test]
fn a_replaced_waker_at_a_selection_is_dropped_once_the_connection_is_let_go() {
    let (mut client, handle, _network, _server) = at_selection();
    let first = RunsOnDrop::waker();
    assert!(matches!(
        client.poll_step(&mut Context::from_waker(&first)),
        Poll::Ready(Ok(Selection::Established))
    ));
    drop(first);

    let free = Rc::new(RefCell::new(Vec::new()));
    common::on_waker_drop(Some(Rc::new({
        let free = Rc::clone(&free);
        // A handle panics when it finds the connection borrowed.
        move || {
            let entered = catch_unwind(AssertUnwindSafe(|| {
                assert!(Waiting::new(handle.closed()).poll().is_pending());
            }));
            free.borrow_mut().push(entered.is_ok());
        }
    })));
    let next = Outer::new();
    let step = client.poll_step(&mut Context::from_waker(next.waker()));
    common::on_waker_drop(None);

    assert!(matches!(step, Poll::Ready(Ok(Selection::Established))));
    assert_eq!(*free.borrow(), [true]);
}

#[test]
fn dropping_the_shared_owner_during_handshake_wakes_both_waits() {
    let (mut client, handle, start) = start(&tls_clock());
    let mut handshake = Waiting::new(handle.handshake_completed());
    let mut closed = Waiting::new(handle.closed());
    assert!(handshake.poll().is_pending());
    assert!(closed.poll().is_pending());
    let outer = Outer::new();
    let mut cx = Context::from_waker(outer.waker());
    let mut flow = Some(start.flow);
    assert!(poll_client!(client, flow, cx).is_pending());
    assert!(!common::take_sent().is_empty());
    // An earlier connection state change may have consumed either waker.
    assert!(handshake.poll().is_pending() && closed.poll().is_pending());
    let previous = (closed.wakes(), handshake.wakes());
    drop(client);
    assert!(closed.wakes() > previous.0 && handshake.wakes() > previous.1);
    assert!(matches!(
        closed.poll(),
        Poll::Ready(CloseReason::Aborted(AbortCause::DriverDropped))
    ));
    assert!(matches!(handshake.poll(), Poll::Ready(Err(error))
        if matches!(error.reason(), CloseReason::Aborted(AbortCause::DriverDropped))));
    drop(flow);
}

#[test]
fn a_panicking_operation_wakes_the_selected_sets_waiter_and_the_shared_handle() {
    let (mut client, handle, network, _server) = connected();
    let waiting = wait_for_stream(&mut client);
    let layer = ready(handle.established()).unwrap();
    let mut ended = Waiting::new(layer.ended());
    let mut closed = Waiting::new(handle.closed());
    assert!(ended.poll().is_pending() && closed.poll().is_pending());
    struct Interrupted;
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        let _ = client.with_streams::<()>(|_, _| std::panic::panic_any(Interrupted));
    }));
    assert!(unwound.is_err_and(|payload| payload.is::<Interrupted>()));
    let mut cx = Context::from_waker(network.client_outer.waker());
    assert!(matches!(
        client.poll_step(&mut cx),
        Poll::Ready(Err(CloseReason::Aborted(AbortCause::Panicked)))
    ));
    assert!(waiting.wakes() > 0);
    assert!(ended.wakes() > 0 && closed.wakes() > 0);
    assert!(matches!(ended.poll(), Poll::Ready(end) if panicked(&end)));
    assert!(matches!(
        closed.poll(),
        Poll::Ready(CloseReason::Aborted(AbortCause::Panicked))
    ));
}

/// What a reader without a `received_zero_rtt` of its own gives.
#[derive(Debug, PartialEq)]
struct NoSuchMethod;

/// Taken where a reader has no method of this name itself.
trait WithoutZeroRtt {
    fn received_zero_rtt(&self) -> NoSuchMethod {
        NoSuchMethod
    }
}

impl<R> WithoutZeroRtt for R {}

/// The reader of a server has the method: this compiles with it only.
#[expect(dead_code, reason = "it is compiled, and no server selects a set here")]
fn a_server_asks_for_zero_rtt(
    reader: &SelectedReader<'_, ServerChoices, Parts, LockedStreamSetFamily>,
) -> bool {
    reader.received_zero_rtt()
}

#[test]
fn the_selected_locked_set_accepts_a_stream_and_wakes_on_application_close() {
    const REQUEST: &[u8] = b"locked request";
    let (mut client, handle, mut network, server) = connected();
    let incoming = wait_for_stream(&mut client);
    let mut server = server.into_shared();
    let peer = ConnectionHandle::new(server.connection);
    let layer = ready(peer.established()).unwrap();
    let (mut writer, reader) = layer.try_open_bi().unwrap();
    let mut input = REQUEST;
    let sender = Outer::new();
    let mut cx = Context::from_waker(sender.waker());
    assert!(matches!(
        Pin::new(&mut writer).poll_write(&mut cx, &mut input, &()),
        Poll::Ready(Ok(_))
    ));
    assert!(input.is_empty());
    writer.close().unwrap();
    let mut acknowledged = Waiting::new(writer.all_acknowledged());
    assert!(acknowledged.poll().is_pending());
    for tick in 0..=100 {
        network.tick(&mut client, &mut server.driver);
        if let Poll::Ready(result) = acknowledged.poll() {
            result.expect("the peer saw an ACK for the request and FIN");
            break;
        }
        assert!(tick < 100, "the request was never acknowledged");
    }

    assert!(incoming.wakes() > 0);
    let mut cx = Context::from_waker(incoming.waker());
    let Poll::Ready(Ok(HeldStream::Bidirectional {
        writer: local_writer,
        reader: local_reader,
    })) = client
        .with_stream_access(|access| {
            access.poll_accept_held(
                Directionality::Bidirectional,
                StreamWaiter::new(&mut None, incoming.waker()),
            )
        })
        .unwrap()
    else {
        panic!("the incoming stream was not queued");
    };
    assert_eq!(local_writer.stream_id(), local_reader.stream_id());
    assert_eq!(local_reader.stream_id().initiator(), Initiator::Server);
    assert_eq!(local_reader.stream_id().index(), 0);
    assert!(local_reader.end().is_none());
    {
        use nitori_io::ReadChunkHostExt as _;
        use std::num::NonZeroUsize;
        const REPLY: &[u8] = b"locked reply";
        client
            .with_stream_access(|access| {
                let mut reader = access.reader(&local_reader).unwrap();
                let mut received = Vec::new();
                assert!(matches!(
                    nitori_io::PollReadExt::poll_read(Pin::new(&mut reader),&mut cx, &mut received),
                    Poll::Ready(Ok(Some(s))) if s.count.get() == REQUEST.len()
                ));
                assert_eq!(received, REQUEST);
                assert_eq!(reader.received_zero_rtt(), NoSuchMethod);
                assert!(matches!(
                    nitori_io::PollReadExt::poll_read(
                        Pin::new(&mut reader),
                        &mut cx,
                        &mut received
                    ),
                    Poll::Ready(Ok(None))
                ));
                let mut writer = access.writer(&local_writer).unwrap();
                write_through_a_view(&mut writer, &mut cx, REPLY);
                writer.close().unwrap();
            })
            .unwrap();
        let before = network.client_outer.wakes();
        drop(local_reader);
        assert!(
            network.client_outer.wakes() > before,
            "returning a half wakes the owner"
        );
        let mut reader = reader;
        let mut received = Vec::new();
        let mut finished = false;
        // asked once, and again only once it was woken
        let acknowledging = Outer::new();
        let mut registration = None;
        let mut asked = None;
        let mut acknowledged = false;
        for tick in 0..=100 {
            network.tick(&mut client, &mut server.driver);
            while !finished {
                match poll_now(reader.read_chunk_unpin(NonZeroUsize::new(REPLY.len()).unwrap())) {
                    Poll::Ready(Ok(Some(data))) => received.extend_from_slice(&data.chunk),
                    Poll::Ready(Ok(None)) => finished = true,
                    Poll::Ready(Err(error)) => panic!("reading the reply failed: {error:?}"),
                    Poll::Pending => break,
                }
            }
            if asked != Some(acknowledging.wakes()) {
                asked = Some(acknowledging.wakes());
                drop(registration.take());
                let ack = client
                    .with_stream_access(|access| {
                        access.writer(&local_writer).unwrap().poll_all_acknowledged(
                            &mut registration,
                            &mut Context::from_waker(acknowledging.waker()),
                        )
                    })
                    .unwrap();
                acknowledged = matches!(ack, Poll::Ready(Ok(())));
            }
            if finished && acknowledged {
                break;
            }
            assert!(tick < 100, "the reply or its acknowledgment did not arrive");
        }
        assert_eq!(received, REPLY);
        assert!(local_writer.end().is_none());
    }

    let waiting = wait_for_stream(&mut client);
    let layer = ready(handle.established()).unwrap();
    let mut ended = Waiting::new(layer.ended());
    assert!(ended.poll().is_pending());
    handle.close(common::AppClose(73));
    let mut cx = Context::from_waker(network.client_outer.waker());
    for _ in 0..100 {
        advance_to(common::now() + ms(10));
        let result = client.poll_step(&mut cx);
        if waiting.wakes() > 0 || result.is_ready() {
            break;
        }
    }
    assert!(
        waiting.wakes() > 0,
        "the locked set woke its pending accept"
    );
    assert!(
        matches!(local_writer.end(), Some(LayerEnd::ConnectionClosed(CloseReason::Local(reason)))
        if matches!(&*reason, LocalCloseCause::Application(common::AppClose(73))))
    );
    let before = network.client_outer.wakes();
    drop(local_writer);
    assert_eq!(
        network.client_outer.wakes(),
        before,
        "an ended layer accepts no returns"
    );
    assert!(ended.wakes() > 0);
    assert!(
        matches!(ended.poll(), Poll::Ready(LayerEnd::ConnectionClosed(CloseReason::Local(reason)))
        if matches!(&*reason, LocalCloseCause::Application(common::AppClose(73))))
    );
}

#[test]
fn abandoning_the_unstarted_handshake_reports_the_real_cause() {
    let (mut client, handle, start) = start(&tls_clock());
    let mut handshake = Waiting::new(handle.handshake_completed());
    assert!(handshake.poll().is_pending());
    drop(start.flow);
    let outer = Outer::new();
    let mut cx = Context::from_waker(outer.waker());
    assert!(
        matches!(client.poll_step(&mut cx), Poll::Ready(Err(CloseReason::Local(reason)))
        if matches!(&*reason, LocalCloseCause::HandshakeAbandoned))
    );
    assert!(handshake.wakes() > 0);
    assert!(matches!(handshake.poll(), Poll::Ready(Err(error))
        if matches!(error.reason(), CloseReason::Local(reason)
            if matches!(&**reason, LocalCloseCause::HandshakeAbandoned))));
    assert!(common::take_sent().is_empty());
}

#[test]
fn the_same_stream_id_on_a_new_connection_does_not_authorize_old_halves() {
    fn first(client: &mut Live) -> HeldStream<ClientChoices, Parts> {
        client
            .with_stream_access(|access| {
                access
                    .open_held(Directionality::Bidirectional, None)
                    .unwrap()
            })
            .unwrap()
    }

    let (old_writer, old_reader) = {
        let (mut client, _handle, _network, _server) = connected();
        let HeldStream::Bidirectional { writer, reader } = first(&mut client) else {
            panic!("a local bidirectional stream gives both halves");
        };
        (writer, reader)
    };
    assert!(matches!(
        old_reader.end(),
        Some(LayerEnd::ConnectionClosed(CloseReason::Aborted(
            AbortCause::DriverDropped
        )))
    ));
    let (mut client, _handle, _network, _server) = connected();
    let HeldStream::Bidirectional { writer, reader } = first(&mut client) else {
        panic!("the replacement connection opens a fresh stream");
    };
    assert_eq!(writer.stream_id(), old_writer.stream_id());
    assert_eq!(reader.stream_id(), old_reader.stream_id());
    client
        .with_stream_access(|access| {
            assert!(access.writer(&old_writer).is_none());
            assert!(access.reader(&old_reader).is_none());
            assert!(access.writer(&writer).is_some());
            assert!(access.reader(&reader).is_some());
        })
        .unwrap();
}

#[test]
fn the_borrowed_halves_reset_stop_and_abandon_a_stream() {
    use sakuya_connection::v1::application_handles::stream::AllAcknowledgedError;
    use sakuya_stream_v1::{receive::read::ReadError, send::write::WriteError};
    use sakuya_var_int::VarInt;
    use sakuya_wire_v1::application_error::ApplicationErrorCode;
    use std::pin::pin;

    let code = |value| ApplicationErrorCode::new(VarInt::from_u32(value));
    let (mut client, _handle, network, _server) = connected();
    let mut cx = Context::from_waker(network.client_outer.waker());
    client
        .with_stream_access(|access| {
            let HeldStream::Bidirectional { writer, reader } = access
                .open_held(Directionality::Bidirectional, None)
                .unwrap()
            else {
                panic!("a local bidirectional stream gives both halves");
            };
            let mut write = StreamWriter::new(access.writer(&writer).unwrap());
            let mut data = &b"given up"[..];
            assert!(matches!(
                Pin::new(&mut write).poll_write(&mut cx, &mut data, &()),
                Poll::Ready(Ok(_))
            ));
            assert!(matches!(
                pin!(write.flush()).poll(&mut cx),
                Poll::Ready(Ok(()))
            ));
            assert!(pin!(write.all_acknowledged()).poll(&mut cx).is_pending());
            write.reset(code(5)).unwrap();
            assert!(matches!(
                pin!(write.all_acknowledged()).poll(&mut cx),
                Poll::Ready(Err(AllAcknowledgedError::Reset { .. }))
            ));
            assert!(matches!(
                Pin::new(&mut write).poll_write(&mut cx, &mut &b"late"[..], &()),
                Poll::Ready(Err(WriteError::Reset { .. }))
            ));

            let mut read = access.reader(&reader).unwrap();
            assert!(
                nitori_io::PollReadExt::poll_read(Pin::new(&mut read), &mut cx, &mut Vec::new())
                    .is_pending()
            );
            read.stop(code(6)).unwrap();
            read.abort_reading(code(7));
            assert!(matches!(
                nitori_io::PollReadExt::poll_read(Pin::new(&mut read),&mut cx, &mut Vec::new()),
                Poll::Ready(Err(ReadError::Abandoned { code: given })) if given == code(7)
            ));
        })
        .unwrap();
}

/// A wait for where a stream ends stays with the stream once the borrow of
/// the connection ends, as a read's does.
#[test]
fn a_borrowed_halfs_wait_for_an_end_outlasts_the_borrow() {
    use sakuya_connection::prelude::{
        AccountedEnd as _, LocalFinalSize as _, RemoteFinalSize as _,
    };
    use sakuya_var_int::VarInt;
    use sakuya_wire_v1::application_error::ApplicationErrorCode;

    let (mut client, handle, network, _server) = connected();
    let (size, end, further) = (Outer::new(), Outer::new(), Outer::new());
    let zero = VarInt::from_u32(0);
    let (writer, reader) = client
        .with_stream_access(|access| {
            let HeldStream::Bidirectional { writer, reader } = access
                .open_held(Directionality::Bidirectional, None)
                .unwrap()
            else {
                panic!("a local bidirectional stream gives both halves");
            };
            let mut read = access.reader(&reader).unwrap();
            assert!(matches!(read.accounted_end(), Ok(accounted) if accounted == zero));
            assert!(
                read.poll_final_size(&mut Context::from_waker(end.waker()), None)
                    .is_pending()
            );
            assert!(
                read.poll_accounted_beyond(&mut Context::from_waker(further.waker()), zero)
                    .is_pending()
            );
            assert!(
                access
                    .writer(&writer)
                    .unwrap()
                    .poll_final_size(&mut Context::from_waker(size.waker()))
                    .is_pending()
            );
            (writer, reader)
        })
        .unwrap();
    assert_eq!((size.wakes(), end.wakes(), further.wakes()), (0, 0, 0));

    client
        .with_stream_access(|access| {
            let mut write = access.writer(&writer).unwrap();
            write
                .reset(ApplicationErrorCode::new(VarInt::from_u32(5)))
                .unwrap();
        })
        .unwrap();
    assert_eq!((size.wakes(), end.wakes(), further.wakes()), (1, 0, 0));
    client
        .with_stream_access(|access| {
            let mut write = access.writer(&writer).unwrap();
            let fixed = write.poll_final_size(&mut Context::from_waker(size.waker()));
            assert!(matches!(fixed, Poll::Ready(Ok(fixed)) if fixed == zero));
        })
        .unwrap();

    handle.close(common::AppClose(73));
    let mut cx = Context::from_waker(network.client_outer.waker());
    for _ in 0..100 {
        advance_to(common::now() + ms(10));
        let result = client.poll_step(&mut cx);
        if end.wakes() > 0 || result.is_ready() {
            break;
        }
    }
    assert_eq!((end.wakes(), further.wakes()), (1, 1));
    drop((writer, reader));
}

/// A wait for the acknowledgments is polled again with what its last poll
/// left, and leaves nothing once it is over.
#[test]
fn a_wait_over_several_borrows_is_polled_again_with_its_registration() {
    use sakuya_connection::v1::application_handles::stream::{
        AllAcknowledgedError, StreamIdAccess,
    };
    use sakuya_var_int::VarInt;
    use sakuya_wire_v1::application_error::ApplicationErrorCode;

    let (mut client, _handle, _network, _server) = connected();
    let waiting = Outer::new();
    let mut cx = Context::from_waker(waiting.waker());
    let (writer, _reader) = client
        .with_stream_access(|access| {
            let HeldStream::Bidirectional { writer, reader } = access
                .open_held(Directionality::Bidirectional, None)
                .unwrap()
            else {
                panic!("a local bidirectional stream gives both halves");
            };
            let mut data = &b"waited for"[..];
            assert!(matches!(
                Pin::new(&mut StreamWriter::new(access.writer(&writer).unwrap())).poll_write(
                    &mut cx,
                    &mut data,
                    &()
                ),
                Poll::Ready(Ok(_))
            ));
            (writer, reader)
        })
        .unwrap();

    assert_eq!(
        format!("{writer:?}"),
        format!("HeldWriter {{ stream_id: {:?}, .. }}", writer.stream_id())
    );

    let mut registration = None;
    for _ in 0..2 {
        client
            .with_stream_access(|access| {
                let id = writer.stream_id();
                let mut writer = access.writer(&writer).unwrap();
                assert_eq!(StreamIdAccess::stream_id(&writer), id);
                assert!(
                    writer
                        .poll_all_acknowledged(&mut registration, &mut cx)
                        .is_pending()
                );
            })
            .unwrap();
        assert!(registration.is_some());
    }
    client
        .with_stream_access(|access| {
            let mut writer = access.writer(&writer).unwrap();
            writer
                .reset(ApplicationErrorCode::new(VarInt::from_u32(5)))
                .unwrap();
            assert!(matches!(
                writer.poll_all_acknowledged(&mut registration, &mut cx),
                Poll::Ready(Err(AllAcknowledgedError::Reset { .. }))
            ));
        })
        .unwrap();
    assert!(registration.is_none());
}

#[path = "shared/application.rs"]
mod application;

#[test]
fn running_stream_callback_can_borrow_connection_again() {
    REFUSE.set(true);
    let (mut client, handle, _network, _server) = connected();
    let seen = Rc::new(std::cell::Cell::new(false));
    let observed = Rc::clone(&seen);
    events::on_stream(move || {
        assert!(Waiting::new(handle.closed()).poll().is_pending());
        observed.set(true);
    });
    let _stream = client
        .with_stream_access(|access| {
            access
                .open_held(Directionality::Bidirectional, None)
                .unwrap()
        })
        .unwrap();
    assert!(seen.get());
}

#[test]
fn running_callback_panic_does_not_poison_host_on_drop() {
    REFUSE.set(true);
    let (mut client, handle, _network, _server) = connected();
    struct Injected;
    events::on_stream(|| std::panic::panic_any(Injected));
    let err = catch_unwind(AssertUnwindSafe(move || {
        let _stream = client
            .with_stream_access(|access| {
                access
                    .open_held(Directionality::Bidirectional, None)
                    .unwrap()
            })
            .unwrap();
    }))
    .expect_err("callback panics");
    assert!(err.is::<Injected>());
    assert!(Waiting::new(handle.closed()).poll().is_ready());
}

#[test]
fn selected_reader_zero_skip_withdraws_borrowed_wait() {
    use nitori_call::Receiver;
    use std::{
        sync::Arc,
        task::{Wake, Waker},
    };
    struct Task;
    impl Wake for Task {
        fn wake(self: Arc<Self>) {
            panic!("withdrawn reader")
        }
    }
    use std::task::{RawWaker, RawWakerVTable};
    static VT: RawWakerVTable = RawWakerVTable::new(
        |_| panic!("zero skip cloned"),
        |_| panic!("wake"),
        |_| panic!("wake"),
        |_| {},
    );
    // SAFETY: callbacks never dereference the pointer or access shared state.
    let unused = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VT)) };
    let (mut client, _handle, _network, _server) = connected();
    let task = Arc::new(Task);
    let waker = Waker::from(task.clone());
    let cx = &mut Context::from_waker(&waker);
    client
        .with_stream_access(|access| {
            let HeldStream::Bidirectional { reader, .. } = access
                .open_held(Directionality::Bidirectional, None)
                .unwrap()
            else {
                panic!("bidirectional")
            };
            let mut read = access.reader(&reader).unwrap();
            let mut view = std::pin::pin!(Pin::new(&mut read).view());
            type Reader<'a> = SelectedReader<'a, ClientChoices, Parts, LockedStreamSetFamily>;
            assert!(
                <Reader<'_> as nitori_io::Skip>::poll_skip(view.as_mut(), cx, 1usize).is_pending()
            );
            assert_eq!(Arc::strong_count(&task), 3);
            assert!(matches!(
                <Reader<'_> as nitori_io::Skip>::poll_skip(
                    view.as_mut(),
                    &mut Context::from_waker(&unused),
                    0usize
                ),
                Poll::Ready(Ok(Some(0)))
            ));
            assert_eq!(Arc::strong_count(&task), 3);
        })
        .unwrap();
    assert_eq!(Arc::strong_count(&task), 2);
}

#[test]
fn selected_writer_ack_repoll_and_cancellation_release_after_access() {
    use sakuya_connection::v1::application_handles::stream::CloseStream as _;
    let (mut client, handle, _network, _server) = connected();
    let free = Rc::new(RefCell::new(Vec::new()));
    common::on_waker_drop(Some(Rc::new({
        let free = free.clone();
        move || {
            let entered = catch_unwind(AssertUnwindSafe(|| {
                assert!(Waiting::new(handle.closed()).poll().is_pending());
            }));
            free.borrow_mut().push(entered.is_ok());
        }
    })));
    let (writer, _reader) = client
        .with_stream_access(|access| {
            let HeldStream::Bidirectional { writer, reader } = access
                .open_held(Directionality::Bidirectional, None)
                .unwrap()
            else {
                panic!("bidirectional")
            };
            (writer, reader)
        })
        .unwrap();
    let mut registration = None;
    for expected in 0..2 {
        client
            .with_stream_access(|access| {
                let mut selected = access.writer(&writer).unwrap();
                assert!(
                    selected
                        .poll_all_acknowledged(
                            &mut registration,
                            &mut Context::from_waker(&RunsOnDrop::waker())
                        )
                        .is_pending()
                );
                assert!(free.borrow().is_empty());
            })
            .unwrap();
        assert_eq!(free.borrow().len(), expected);
    }
    client
        .with_stream_access(|access| {
            let mut selected = access.writer(&writer).unwrap();
            drop(registration.take());
            {
                let mut wait = std::pin::pin!(selected.all_acknowledged());
                for _ in 0..2 {
                    assert!(
                        wait.as_mut()
                            .poll(&mut Context::from_waker(&RunsOnDrop::waker()))
                            .is_pending()
                    );
                }
            }
            assert_eq!(*free.borrow(), [true]);
        })
        .unwrap();
    common::on_waker_drop(None);
    assert_eq!(*free.borrow(), [true; 4]);
}
