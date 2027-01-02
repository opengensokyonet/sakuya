use super::*;

#[test]
fn the_borrowed_halves_reset_stop_and_abandon_a_stream() {
    use nitori_io::{PollAtEndExt as _, PollFlushExt as _};
    use sakuya_connection::v1::application_handles::stream::LocalSend as _;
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
            assert!(matches!(
                Pin::new(&mut write).poll_flush(&mut cx),
                Poll::Ready(Ok(()))
            ));
            assert!(pin!(write.confirmation()).poll(&mut cx).is_pending());
            write.reset(code(5)).unwrap();
            assert!(matches!(
                Pin::new(&mut write).poll_flush(&mut cx),
                Poll::Ready(Err(sakuya_stream_v1::send::write::FlushError::Reset { .. }))
            ));
            assert!(matches!(
                pin!(write.confirmation()).poll(&mut cx),
                Poll::Pending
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
            assert!(Pin::new(&mut read).poll_at_end(&mut cx).is_pending());
            assert!(Pin::new(&mut read).poll_remaining_len(&mut cx).is_pending());
            read.stop(code(6)).unwrap();
            read.abort_reading(code(7));
            assert!(matches!(
                Pin::new(&mut read).poll_at_end(&mut cx),
                Poll::Ready(Err(ReadError::Abandoned { .. }))
            ));
            assert!(matches!(
                Pin::new(&mut read).poll_remaining_len(&mut cx),
                Poll::Ready(Err(ReadError::Abandoned { .. }))
            ));
            let Poll::Ready(Err(error)) =
                nitori_io::PollReadExt::poll_read(Pin::new(&mut read), &mut cx, &mut Vec::new())
            else {
                panic!("abandoned")
            };
            // Cross-crate exhaustiveness for a live default reader. Neither
            // access failure nor a policy reason can carry a value.
            match error {
                ReadError::Abandoned { code: given } => assert_eq!(given, code(7)),
                ReadError::Reset { .. } | ReadError::LayerEnded { .. } => panic!("unexpected end"),
                ReadError::Unavailable { source } => match source {},
                ReadError::BufferDestroyed { reason, .. }
                | ReadError::DeliveryLimitReached { reason, .. }
                | ReadError::AcceptanceLimitReached { reason, .. } => match reason {},
            }
        })
        .unwrap();
}

/// A wait for where a stream ends stays with the stream once the borrow of
/// the connection ends, as a read's does.
#[test]
fn a_borrowed_halfs_wait_for_an_end_outlasts_the_borrow() {
    use sakuya_connection::prelude::{LocalSend as _, ReadProgress as _};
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
            assert!(matches!(read.delivered_end(), Ok(at) if at == zero));
            assert!(matches!(read.reading_ended(), Ok(false)));
            assert!(
                read.poll_peer_end(&mut Context::from_waker(end.waker()))
                    .is_pending()
            );
            assert!(
                read.poll_beyond(&mut Context::from_waker(further.waker()), zero)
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
        if further.wakes() > 0 || result.is_ready() {
            break;
        }
    }
    assert_eq!((end.wakes(), further.wakes()), (0, 1));
    drop((writer, reader));
}

/// A wait for the acknowledgments is polled again with what its last poll
/// left, and leaves nothing once it is over.
#[test]
fn a_confirmation_wait_survives_reborrowing() {
    use sakuya_connection::v1::application_handles::stream::{LocalSend as _, StreamIdAccess};
    use sakuya_var_int::VarInt;
    use sakuya_wire_v1::application_error::ApplicationErrorCode;

    let (mut client, _handle, mut network, mut server) = connected();
    let waiting = std::sync::Arc::new(Count::default());
    let waker = std::task::Waker::from(waiting.clone());
    let mut cx = Context::from_waker(&waker);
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

    client
        .with_stream_access(|access| {
            let mut selected = access.writer(&writer).unwrap();
            assert_eq!(StreamIdAccess::stream_id(&selected), writer.stream_id());
            assert!(selected.poll_confirmed(&mut cx).is_pending());
        })
        .unwrap();
    drop(waker);
    assert_eq!(Arc::strong_count(&waiting), 2);
    client
        .with_stream_access(|access| {
            access
                .writer(&writer)
                .unwrap()
                .reset(ApplicationErrorCode::new(VarInt::from_u32(5)))
                .unwrap();
        })
        .unwrap();
    assert_eq!(waiting.wakes(), 0);
    for _ in 0..100 {
        network.tick(&mut client, &mut server);
        if waiting.wakes() != 0 {
            break;
        }
    }
    assert_eq!(waiting.wakes(), 1);
    assert_eq!(Arc::strong_count(&waiting), 1);
    client
        .with_stream_access(|access| {
            assert!(matches!(
                access
                    .writer(&writer)
                    .unwrap()
                    .poll_confirmed(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(Ok(_))
            ));
        })
        .unwrap();
}

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Wake, Waker},
};

#[derive(Default)]
struct Count(AtomicUsize);
impl Count {
    fn wakes(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}
impl Wake for Count {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn held_drop_cancels_tasks_before_driver_reclaim() {
    use sakuya_connection::v1::application_handles::stream::ResetWhen;
    let (mut client, _, mut network, mut server) = connected();
    let [io, peer, send, stop] = core::array::from_fn(|_| Arc::new(Count::default()));
    let (reader, writer) = client
        .with_stream_access(|access| {
            let HeldStream::Bidirectional { reader, writer } = access
                .open_held(Directionality::Bidirectional, None)
                .unwrap()
            else {
                unreachable!()
            };
            let mut read = access.reader(&reader).unwrap();
            assert!(
                nitori_io::PollReadExt::poll_read(
                    Pin::new(&mut read),
                    &mut Context::from_waker(&Waker::from(io.clone())),
                    &mut Vec::new()
                )
                .is_pending()
            );
            assert!(
                read.poll_peer_reset(
                    &mut Context::from_waker(&Waker::from(peer.clone())),
                    ResetWhen::Any
                )
                .is_pending()
            );
            let mut write = access.writer(&writer).unwrap();
            assert!(
                write
                    .poll_confirmed(&mut Context::from_waker(&Waker::from(send.clone())))
                    .is_pending()
            );
            assert!(
                write
                    .poll_stopped(&mut Context::from_waker(&Waker::from(stop.clone())))
                    .is_pending()
            );
            (reader, writer)
        })
        .unwrap();
    for task in [&io, &peer, &send, &stop] {
        assert_eq!(Arc::strong_count(task), 2);
    }
    drop(reader);
    assert_eq!(Arc::strong_count(&io), 1);
    assert_eq!(Arc::strong_count(&peer), 1);
    drop(writer);
    assert_eq!(Arc::strong_count(&send), 1);
    assert_eq!(Arc::strong_count(&stop), 1);
    network.tick(&mut client, &mut server);
    drop(client);
    for task in [&io, &peer, &send, &stop] {
        assert_eq!(task.wakes(), 0);
    }
}

#[test]
fn selected_delivery_counts_copy_chunk_and_skip() {
    use nitori_io::ReadChunkHostExt as _;
    use sakuya_connection::prelude::ReadProgress as _;
    use std::num::NonZeroUsize;
    let (mut client, _, mut network, server) = connected();
    let mut server = server.into_shared();
    let peer = ConnectionHandle::new(server.connection).unwrap();
    let layer = ready(peer.established()).unwrap();
    let (mut writer, _reader) = layer.try_open_bi().unwrap();
    let cx = &mut Context::from_waker(Waker::noop());
    let mut bytes = &b"peer"[..];
    assert!(matches!(
        Pin::new(&mut writer).poll_write(cx, &mut bytes, &()),
        Poll::Ready(Ok(_))
    ));
    assert!(bytes.is_empty());
    writer.close().unwrap();
    let mut waiter = None;
    let mut incoming = None;
    for _ in 0..100 {
        network.tick(&mut client, &mut server.driver);
        if let Poll::Ready(Ok(held)) = client
            .with_stream_access(|access| {
                access.poll_accept_held(
                    Directionality::Bidirectional,
                    StreamWaiter::new(&mut waiter, cx.waker()),
                )
            })
            .unwrap()
        {
            incoming = Some(held);
            break;
        }
    }
    let Some(HeldStream::Bidirectional { reader, .. }) = incoming else {
        panic!("peer stream missing")
    };
    client
        .with_stream_access(|access| {
            let mut read = access.reader(&reader).unwrap();
            let mut first = [0; 1];
            assert!(matches!(
                nitori_io::PollReadExt::poll_read(Pin::new(&mut read), cx, &mut &mut first[..]),
                Poll::Ready(Ok(Some(_)))
            ));
            assert_eq!(first, *b"p");
            assert_eq!(read.delivered_end().unwrap().get(), 1);
            let chunk = ready(read.read_chunk_unpin(NonZeroUsize::MIN))
                .unwrap()
                .unwrap();
            assert_eq!(&chunk.chunk[..], b"e");
            assert_eq!(read.delivered_end().unwrap().get(), 2);
            let view = core::pin::pin!(nitori_call::Receiver::view(Pin::new(&mut read)));
            type Reader<'a> = SelectedReader<'a, ClientChoices, Parts, LockedStreamSetFamily>;
            assert!(matches!(
                <Reader<'_> as nitori_io::Skip>::poll_skip(view, cx, 1usize),
                Poll::Ready(Ok(Some(1)))
            ));
            assert_eq!(read.delivered_end().unwrap().get(), 3);
        })
        .unwrap();
}

type Visit = Box<dyn Fn(&'static str)>;
thread_local! { static VISIT: RefCell<Option<Visit>> = const { RefCell::new(None) }; }

pub(super) struct TaskProbe(pub(super) Waker);

impl TaskProbe {
    pub(super) fn new(hook: impl Fn(&'static str) + 'static) -> Self {
        use std::task::{RawWaker, RawWakerVTable};
        fn visit(event: &'static str) {
            let _ = VISIT.try_with(|visit| {
                if let Some(visit) = &*visit.borrow() {
                    visit(event);
                }
            });
        }
        static VT: RawWakerVTable = RawWakerVTable::new(
            |p| {
                visit("clone");
                RawWaker::new(p, &VT)
            },
            |_| visit("wake"),
            |_| visit("by_ref"),
            |_| visit("drop"),
        );
        VISIT.set(Some(Box::new(hook)));
        #[allow(unsafe_code)]
        // SAFETY: no callback dereferences data. Each thread accesses only its own hook.
        let task = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VT)) };
        Self(task)
    }
}

impl Drop for TaskProbe {
    fn drop(&mut self) {
        VISIT.take();
    }
}

#[test]
fn reclaim_and_driver_replacement_reenter_after_both_loans() {
    use sakuya_connection::v1::continuation::SharedApplication;
    for unwind in [false, true] {
        let (client, observer, network, _server) = connected();
        let mut storage = None;
        let SharedApplication { handle, mut driver } = client
            .share_established(|slot| {
                let slot = Rc::new(RefCell::new(slot));
                storage = Some(slot.clone());
                slot
            })
            .unwrap();
        let slot = storage.unwrap();
        let root = network.connection.upgrade().unwrap();
        let calls = Rc::new(RefCell::new(Vec::new()));
        let seen = calls.clone();
        let probe = TaskProbe::new(move |event| {
            let free = slot.try_borrow_mut().is_ok() && root.try_borrow_mut().is_ok();
            let entered = free
                && catch_unwind(AssertUnwindSafe(|| {
                    let _ = Waiting::new(observer.closed()).poll();
                }))
                .is_ok();
            seen.borrow_mut().push((event, entered));
        });
        for next in [&probe.0, &probe.0, Waker::noop(), &probe.0] {
            assert!(
                Pin::new(&mut driver)
                    .poll(&mut Context::from_waker(next))
                    .is_pending()
            );
        }
        assert!(
            calls
                .borrow()
                .iter()
                .filter(|(event, _)| *event == "clone")
                .count()
                >= 3
        );
        let before = calls.borrow().len();
        let result = catch_unwind(AssertUnwindSafe(|| {
            handle
                .with_stream_access(|access| {
                    let halves = access
                        .open_held(Directionality::Bidirectional, None)
                        .unwrap();
                    drop(halves);
                    assert_eq!(calls.borrow().len(), before);
                    if unwind {
                        panic!("after reclaim");
                    }
                })
                .unwrap();
        }));
        if unwind {
            assert_eq!(
                result.unwrap_err().downcast_ref::<&str>(),
                Some(&"after reclaim")
            );
        } else {
            result.unwrap();
            assert!(
                Pin::new(&mut driver)
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        }
        drop(driver);
        common::drop_kept_wakers();
        drop(probe);
        let calls = calls.borrow();
        assert!(calls.iter().all(|(_, entered)| *entered), "{calls:?}");
        assert!(
            calls.iter().filter(|(event, _)| *event == "by_ref").count() >= 2,
            "{calls:?}"
        );
        assert!(calls.contains(&("drop", true)), "{calls:?}");
    }
}

mod budget;

#[cfg(feature = "test-util")]
#[test]
fn a_selected_read_is_delivered_before_a_later_connection_loan_ends() {
    use nitori_driver::driver::ViewField;
    use sakuya_connection::v1::{
        application_handles::connection::ConnectionHandleStateOf, send::SendTypes,
        streams::StreamSet,
    };
    use sakuya_var_int::VarIntField;
    use sakuya_wire_v1::frame::stream::StreamFrame;
    use std::{
        sync::mpsc::channel,
        thread,
        time::{Duration, Instant},
    };
    let (mut client, _handle, _network, _server) = connected();
    let task = Arc::new(Count::default());
    let (_writer, reader) = client
        .with_stream_access(|access| {
            let HeldStream::Bidirectional { writer, reader } = access
                .open_held(Directionality::Bidirectional, None)
                .unwrap()
            else {
                unreachable!()
            };
            let mut read = access.reader(&reader).unwrap();
            assert!(
                nitori_io::PollReadExt::poll_read(
                    Pin::new(&mut read),
                    &mut Context::from_waker(&Waker::from(task.clone())),
                    &mut Vec::new()
                )
                .is_pending()
            );
            (writer, reader)
        })
        .unwrap();
    assert_eq!(Arc::strong_count(&task), 2);
    let wakes = client.with_driver(|driver| {
        driver
            .operate(&KeyAddress::<ClientRoot, ClientRoot>::here(), |view| {
                ViewField::<ConnectionHandleStateOf<ClientChoices, Parts>>::into_field(view)
                    .deferred_wakes()
            })
            .unwrap()
            .unwrap()
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    let (start, unlocked) = channel();
    let (entered, inside) = channel();
    let (resume, released) = channel();
    thread::scope(|scope| {
        scope.spawn(move || {
            unlocked
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .expect("A unlocked");
            wakes.with_loan(|| {
                entered.send(()).unwrap();
                released
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .expect("A returned");
            });
        });
        client
            .with_streams(|set, publish| {
                let frame = StreamFrame::new(
                    VarIntField::shortest(reader.stream_id()),
                    None,
                    &b"x"[..],
                    false,
                )
                .unwrap()
                .into_without_length()
                .into();
                StreamSet::<_, SendTypes<ClientChoices, Parts>, _>::on_stream_frame(
                    set,
                    publish,
                    EncryptionLevel::OneRtt,
                    frame,
                )
                .unwrap();
                assert_eq!(task.wakes(), 0);
                AFTER_UNLOCK.set(Some(Box::new(move || {
                    start.send(()).unwrap();
                    inside
                        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                        .expect("B entered");
                })));
            })
            .unwrap();
        let observed = (task.wakes(), Arc::strong_count(&task));
        resume.send(()).unwrap();
        assert_eq!(observed, (1, 1));
    });
}

#[test]
fn migration_waiters_reenter_the_connection_after_close_and_cancellation() {
    use nitori_sync::SharedState as _;
    use sakuya_connection::v1::preferred_address::ClientMigration;

    let (mut client, _observer, network, _server) = at_selection();
    let root = network.connection.upgrade().unwrap();
    let mut handle = ConnectionHandle::new(root.clone()).unwrap();
    let calls = Rc::new(RefCell::new(Vec::new()));
    let seen = calls.clone();
    let connection = root.clone();
    let probe = TaskProbe::new(move |event| {
        connection.with(|_| seen.borrow_mut().push(event));
    });
    let mut cx = Context::from_waker(&probe.0);
    let mut cancelled = handle.migration_changed().unwrap();
    let mut changed = handle.migration_changed().unwrap();
    assert!(Pin::new(&mut cancelled).poll(&mut cx).is_pending());
    assert!(Pin::new(&mut changed).poll(&mut cx).is_pending());
    assert_eq!(calls.take(), ["clone", "clone"]);
    handle.lend_connection::<nitori_hetero::list::List0, (), _>(|_| {
        drop(cancelled);
        assert!(calls.borrow().is_empty());
    });
    assert_eq!(calls.take(), ["drop"]);
    handle.close(common::AppClose(42));
    // The next transport poll applies the close request and fires the reaction.
    let mut driver_cx = Context::from_waker(network.client_outer.waker());
    assert!(!matches!(
        client.poll_step(&mut driver_cx),
        Poll::Ready(Ok(_))
    ));
    assert_eq!(calls.take(), ["wake"]);
    assert!(Pin::new(&mut changed).poll(&mut cx).is_ready());
}
