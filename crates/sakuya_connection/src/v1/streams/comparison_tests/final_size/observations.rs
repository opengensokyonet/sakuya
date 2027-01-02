//! Stream number broadcasts, stream data credit and the two read endings.
use super::*;
use crate::v1::application_handles::stream::ResetWhen;
use crate::v1::streams::{credit, set_state::max_streams_frame};

on_both_sets!(
    credit_is_observed_without_opening,
    sender_waits_prepare_tasks_before_lock_or_borrow,
    borrowed_sender_waits_release_after_borrow,
    multiple_failing_opens_and_observers_complete_the_batch,
    last_reader_release_survives_publication_panic,
    reset_wait_drop_cannot_strand_the_last_reader,
    opener_clone_allows_reentry,
    only_growth_wakes_writers,
    local_stop_freezes_a_fin_with_a_gap,
    replacing_protocol_targets_releases_outside_borrow,
    abandon_after_eof,
    opener_panic_preserves_observer_broadcast,
    zero_skip_withdraws_previous_read,
    layer_end_wakes_readers_after_borrow,
    replacing_and_cancelling_openers_releases_outside_borrow,
    skip_clone_and_release_allow_reentry,
    reset_wait_allows_synchronous_reentry
);

fn credit_is_observed_without_opening<S: ComparedSet>() {
    let dir = Directionality::Unidirectional;
    for handshake in [false, true] {
        let h = Harness::<S>::new();
        assert_eq!(h.drive(|s, _| s.peer_limit(dir)).get(), 4);
        assert!(h.drive(|s, _| s.can_open(dir)));
        let waiting = || Box::pin(credit::wait(h.lender.clone(), dir));
        let a = Task::new();
        assert!(matches!(
            waiting().as_mut().poll(&mut a.cx()),
            Poll::Ready(Ok(()))
        ));
        let _streams: Vec<_> = (0..4).map(|_| h.open_uni()).collect();
        assert!(!h.drive(|s, _| s.can_open(dir)));
        assert!(h.drive(|s, _| s.can_open(Directionality::Bidirectional)));
        let mut first = waiting();
        let mut second = waiting();
        let count = || Arc::strong_count(&a.wakes);
        for _ in 0..100 {
            let mut cancelled = waiting();
            assert!(cancelled.as_mut().poll(&mut a.cx()).is_pending());
            assert_eq!(count(), 3);
            drop(cancelled);
            assert_eq!(count(), 2);
        }
        assert!(first.as_mut().poll(&mut a.cx()).is_pending());
        assert!(second.as_mut().poll(&mut a.cx()).is_pending());
        assert_eq!(count(), 4);
        drop(second);
        assert_eq!(count(), 3);
        let b = Task::new();
        let mut another = waiting();
        assert!(another.as_mut().poll(&mut b.cx()).is_pending());
        assert!(h.published().is_empty());
        let opener = Task::new();
        let mut open = pin!(LayerCall::new(h.lender.clone(), S::open_uni()));
        assert!(open.as_mut().poll(&mut opener.cx()).is_pending());
        let raise = |n| {
            let limit = StreamCount::new(n).unwrap();
            if handshake {
                let granted = FlowControlParameters {
                    initial_max_data: InitialMaxData::new(v(1000)),
                    initial_max_stream_data_bidi_local: InitialMaxStreamDataBidiLocal::new(v(100)),
                    initial_max_stream_data_bidi_remote: InitialMaxStreamDataBidiRemote::new(v(
                        100,
                    )),
                    initial_max_stream_data_uni: InitialMaxStreamDataUni::new(v(100)),
                    initial_max_streams_bidi: InitialMaxStreamsBidi::new(
                        StreamCount::new(4).unwrap(),
                    ),
                    initial_max_streams_uni: InitialMaxStreamsUni::new(limit),
                };
                h.drive(|s, p| s.peer_transport_parameters_known(p, granted, false));
            } else {
                h.drive(|s, p| s.on_max_streams(p, max_streams_frame(dir, limit)))
                    .unwrap();
            }
        };
        raise(4);
        assert_eq!((a.woken(), b.woken(), opener.woken()), (0, 0, 0));
        raise(5);
        assert_eq!((a.woken(), b.woken(), opener.woken()), (1, 1, 1));
        assert!(matches!(
            first.as_mut().poll(&mut a.cx()),
            Poll::Ready(Ok(()))
        ));
        let Poll::Ready(Ok(_writer)) = open.as_mut().poll(&mut opener.cx()) else {
            panic!("observer used the stream number")
        };
        assert!(another.as_mut().poll(&mut b.cx()).is_pending());
        assert_eq!(h.drive(|s, _| s.peer_limit(dir)).get(), 4);
        h.end(handshake);
        assert_eq!(b.woken(), 2);
        assert!(matches!(
            another.as_mut().poll(&mut b.cx()),
            Poll::Ready(Err(_))
        ));
    }
}

fn only_growth_wakes_writers<S: ComparedSet>() {
    let h = Harness::<S>::with_credit(1000, 10);
    let (mut writer, id) = h.writer();
    write(&mut writer, 10);
    let mut other = writer.clone();
    let mut ack = pin!(other.confirmation());
    let a = Task::new();
    let b = Task::new();
    assert!(ack.as_mut().poll(&mut a.cx()).is_pending());
    let mut input = Bytes::from_static(b"x");
    assert!(
        write_segment::<Writer<S>>(
            &mut visit(&mut writer, &Default::default()),
            &mut b.cx(),
            &mut input
        )
        .is_pending()
    );
    for (limit, wakes) in [(10, 0), (9, 0), (11, 1)] {
        let frame = MaxStreamDataFrame::new(field(id), VarIntField::shortest(v(limit)));
        h.drive(|s, p| s.on_max_stream_data(p, frame)).unwrap();
        assert_eq!((a.woken(), b.woken()), (0, wakes));
    }
}

fn abandon_after_eof<S: ComparedSet>() {
    let h = Harness::<S>::new();
    h.data(PEER_UNI, 0, 10, true);
    let mut reader: Reader<S> = h.accept_uni().into_shared();
    let task = Task::new();
    {
        let view = pin!(nitori_call::Receiver::view(Pin::new(&mut reader)));
        assert!(matches!(
            <Reader<S> as nitori_io::Skip>::poll_skip(view, &mut task.cx(), 3usize),
            Poll::Ready(Ok(Some(3)))
        ));
    }
    assert_eq!(reader.delivered_end().unwrap(), v(3));
    assert_eq!(read(&mut reader, &task), Some(7));
    assert_eq!(reader.delivered_end().unwrap(), v(10));
    assert!(
        reader
            .poll_peer_reset(&mut task.cx(), ResetWhen::Any)
            .is_pending()
    );
    assert_eq!(read(&mut reader, &task), Some(0));
    assert_eq!(task.woken(), 1);
    reader
        .clone()
        .abort_reading(ApplicationErrorCode::new(v(37)));
    assert_eq!(
        reader.poll_peer_reset(&mut task.cx(), ResetWhen::Any),
        Poll::Ready(Ok(None))
    );
    assert_eq!(reader.delivered_end().unwrap(), v(10));
    assert_eq!(read(&mut reader, &task), Some(0));
}

fn opener_panic_preserves_observer_broadcast<S: ComparedSet>() {
    struct Panics;
    impl Wake for Panics {
        fn wake(self: Arc<Self>) {
            panic!("opener")
        }
    }
    let h = Harness::<S>::new();
    let dir = Directionality::Unidirectional;
    let _opened: Vec<_> = (0..4).map(|_| h.open_uni()).collect();
    let mut open = pin!(LayerCall::new(h.lender.clone(), S::open_uni()));
    let waker = Waker::from(Arc::new(Panics));
    assert!(
        open.as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    let task = Task::new();
    let second = Task::new();
    let mut another = pin!(LayerCall::new(h.lender.clone(), S::open_uni()));
    assert!(another.as_mut().poll(&mut second.cx()).is_pending());
    let mut wait = pin!(credit::wait(h.lender.clone(), dir));
    assert!(wait.as_mut().poll(&mut task.cx()).is_pending());
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            h.drive(|s, p| {
                s.on_max_streams(p, max_streams_frame(dir, StreamCount::new(6).unwrap()))
            })
            .unwrap();
        }))
        .is_err()
    );
    assert_eq!(second.woken(), 1);
    assert_eq!(task.woken(), 1);
    assert!(matches!(
        wait.as_mut().poll(&mut task.cx()),
        Poll::Ready(Ok(()))
    ));
}

fn zero_skip_withdraws_previous_read<S: ComparedSet>() {
    let h = Harness::<S>::new();
    let mut reader = h.reader(1);
    let task = Task::new();
    let mut view = pin!(nitori_call::Receiver::view(Pin::new(&mut reader)));
    let mut skip =
        |n: usize| <Reader<S> as nitori_io::Skip>::poll_skip(view.as_mut(), &mut task.cx(), n);
    assert!(skip(1).is_pending());
    assert_eq!(Arc::strong_count(&task.wakes), 3);
    assert!(matches!(skip(0), Poll::Ready(Ok(Some(0)))));
    assert_eq!(Arc::strong_count(&task.wakes), 2);
}

thread_local! {
    static REENTER:std::cell::RefCell<Option<Box<dyn FnMut()>>>=const{std::cell::RefCell::new(None)};
}
fn reset_wait_allows_synchronous_reentry<S: ComparedSet + 'static>()
where
    Reader<S>: 'static,
{
    use core::task::{RawWaker, RawWakerVTable};
    fn enter(_: *const ()) {
        REENTER.with_borrow_mut(|op| op.as_mut().unwrap()());
    }
    fn duplicate(p: *const ()) -> RawWaker {
        enter(p);
        RawWaker::new(p, &VT)
    }
    static VT: RawWakerVTable = RawWakerVTable::new(duplicate, enter, enter, |_| {});
    let h = Harness::<S>::new();
    let mut reader = h.reader(0);
    let probe = reader.clone();
    let calls = std::rc::Rc::new(std::cell::Cell::new(0));
    let count = calls.clone();
    REENTER.set(Some(Box::new(move || {
        assert_eq!(probe.accounted_end().unwrap(), v(10));
        count.set(count.get() + 1);
    })));
    #[allow(unsafe_code)]
    // SAFETY: no pointer is dereferenced. The callback is local to this thread.
    let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VT)) };
    assert!(
        reader
            .poll_peer_reset(&mut Context::from_waker(&waker), ResetWhen::Any)
            .is_pending()
    );
    assert_eq!(calls.get(), 1);
    let hold = h.drive(|set, _| credit::LayerNotifications::hold_notifications(set).unwrap());
    h.reset(PEER_UNI, 10);
    assert_eq!(calls.get(), 1);
    drop(hold);
    assert_eq!(calls.get(), 2);
    REENTER.take();
}

#[test]
fn disabled_layer_calls_do_not_install_delivery_scopes() {
    use crate::v1::application_handles::layer_call::LayerOperation;
    struct Probe<const ENABLED: bool>;
    impl<const ENABLED: bool> LayerOperation<Lender<Locked>> for Probe<ENABLED> {
        const STREAM_EVENTS: bool = ENABLED;
        type Output = bool;
        type WaitRegistration = ();
        fn poll(
            &mut self,
            set: &mut Locked,
            _: &mut TestPublisher,
            _: &Lender<Locked>,
            _: &mut Option<()>,
            _: &Waker,
        ) -> Poll<bool> {
            use std::sync::{
                Arc,
                atomic::{AtomicBool, Ordering},
            };
            let released = Arc::new(AtomicBool::new(false));
            let flag = released.clone();
            set.event_batches()
                .after_borrow(move || flag.store(true, Ordering::Release));
            Poll::Ready(released.load(Ordering::Acquire))
        }
        fn cancel_wait(_: &mut Locked, (): ()) -> Option<Waker> {
            unreachable!()
        }
    }
    let h = Harness::<Locked>::new();
    let task = Task::new();
    assert!(matches!(
        pin!(LayerCall::new(h.lender.clone(), Probe::<false>)).poll(&mut task.cx()),
        Poll::Ready(Ok(true))
    ));
    assert!(matches!(
        pin!(LayerCall::new(h.lender.clone(), Probe::<true>)).poll(&mut task.cx()),
        Poll::Ready(Ok(false))
    ));
}

fn count_reentry<S: ComparedSet>(h: &Harness<S>) -> std::rc::Rc<std::cell::Cell<usize>> {
    let lender = h.lender.clone();
    let calls = std::rc::Rc::new(std::cell::Cell::new(0));
    let count = calls.clone();
    REENTER.set(Some(Box::new(move || {
        drop(lender.0.borrow_mut());
        count.set(count.get() + 1);
    })));
    calls
}
struct Reenter;
impl Wake for Reenter {
    fn wake(self: Arc<Self>) {
        REENTER.with_borrow_mut(|op| op.as_mut().unwrap()());
    }
}
struct OnRelease;
impl Wake for OnRelease {
    fn wake(self: Arc<Self>) {
        panic!("cancelled")
    }
}
impl Drop for OnRelease {
    fn drop(&mut self) {
        REENTER.with_borrow_mut(|op| op.as_mut().unwrap()());
    }
}

fn layer_end_wakes_readers_after_borrow<S: ComparedSet>() {
    use crate::v1::streams::credit::LayerNotifications;
    let h = Harness::<S>::new();
    let mut reader = h.reader(1);
    let calls = count_reentry(&h);
    let waker = Waker::from(Arc::new(Reenter));
    let cx = &mut Context::from_waker(&waker);
    assert!(reader.poll_peer_reset(cx, ResetWhen::Any).is_pending());
    let mut other = reader.clone();
    {
        let view = pin!(nitori_call::Receiver::view(Pin::new(&mut other)));
        assert!(<Reader<S> as nitori_io::Skip>::poll_skip(view, cx, 1usize).is_pending());
    }
    // Mirror the driver's acquired connection hold, outside its RefCell.
    let hold = h.drive(|set, _| LayerNotifications::hold_notifications(set).unwrap());
    h.end(false);
    assert_eq!(calls.get(), 0);
    drop(hold);
    assert_eq!(calls.get(), 2);
    REENTER.take();
}

fn replacing_and_cancelling_openers_releases_outside_borrow<S: ComparedSet>() {
    let h = Harness::<S>::new();
    let _opened: Vec<_> = (0..4).map(|_| h.open_uni()).collect();
    let calls = count_reentry(&h);
    {
        let mut open = pin!(LayerCall::new(h.lender.clone(), S::open_uni()));
        for n in 0..2 {
            let task = Waker::from(Arc::new(OnRelease));
            assert!(
                open.as_mut()
                    .poll(&mut Context::from_waker(&task))
                    .is_pending()
            );
            assert_eq!(calls.get(), n);
        }
    }
    assert_eq!(calls.get(), 2);
    REENTER.take();
}

fn skip_clone_and_release_allow_reentry<S: ComparedSet>() {
    use core::task::{RawWaker, RawWakerVTable};
    fn enter(_: *const ()) {
        REENTER.with_borrow_mut(|op| op.as_mut().unwrap()());
    }
    fn duplicate(p: *const ()) -> RawWaker {
        enter(p);
        RawWaker::new(p, &VT)
    }
    static VT: RawWakerVTable = RawWakerVTable::new(duplicate, enter, enter, enter);
    let h = Harness::<S>::new();
    let mut reader = h.reader(1);
    let calls = count_reentry(&h);
    let mut view = pin!(nitori_call::Receiver::view(Pin::new(&mut reader)));
    #[allow(unsafe_code)]
    // SAFETY: stateless callbacks ignore the pointer and use only thread-local state.
    let task = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VT)) };
    assert!(
        <Reader<S> as nitori_io::Skip>::poll_skip(
            view.as_mut(),
            &mut Context::from_waker(&task),
            1usize
        )
        .is_pending()
    );
    assert_eq!(calls.get(), 1);
    drop(task);
    assert_eq!(calls.get(), 2);
    assert!(matches!(
        <Reader<S> as nitori_io::Skip>::poll_skip(
            view.as_mut(),
            &mut Context::from_waker(Waker::noop()),
            0usize
        ),
        Poll::Ready(Ok(Some(0)))
    ));
    assert_eq!(calls.get(), 3);
    REENTER.take();
}

fn multiple_failing_opens_and_observers_complete_the_batch<S: ComparedSet>() {
    struct Fails(AtomicUsize);
    impl Wake for Fails {
        fn wake(self: Arc<Self>) {
            let index = self.0.fetch_add(1, Ordering::SeqCst);
            std::panic::panic_any(index);
        }
    }
    let h = Harness::<S>::new();
    let dir = Directionality::Unidirectional;
    let _opened: Vec<_> = (0..4).map(|_| h.open_uni()).collect();
    let failures = Arc::new(Fails(AtomicUsize::new(0)));
    let waker = Waker::from(failures.clone());
    let cx = &mut Context::from_waker(&waker);
    let mut opens = std::array::from_fn::<_, 2, _>(|_| {
        Box::pin(LayerCall::new(h.lender.clone(), S::open_uni()))
    });
    let mut observers =
        std::array::from_fn::<_, 2, _>(|_| Box::pin(credit::wait(h.lender.clone(), dir)));
    for open in &mut opens {
        assert!(open.as_mut().poll(cx).is_pending());
    }
    for wait in &mut observers {
        assert!(wait.as_mut().poll(cx).is_pending());
    }
    let good = Task::new();
    let mut last = pin!(credit::wait(h.lender.clone(), dir));
    assert!(last.as_mut().poll(&mut good.cx()).is_pending());
    let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        h.drive(|s, p| s.on_max_streams(p, max_streams_frame(dir, StreamCount::new(6).unwrap())))
            .unwrap();
    }))
    .unwrap_err();
    assert_eq!(failure.downcast_ref::<usize>(), Some(&0));
    assert_eq!(failures.0.load(Ordering::SeqCst), 4);
    assert_eq!(good.woken(), 1);
}

fn last_reader_release_survives_publication_panic<S: ComparedSet>() {
    let h = Harness::<S>::new();
    let mut reader = h.reader(1);
    let calls = count_reentry(&h);
    {
        let waker = Waker::from(Arc::new(OnRelease));
        let view = pin!(nitori_call::Receiver::view(Pin::new(&mut reader)));
        assert!(
            <Reader<S> as nitori_io::Skip>::poll_skip(
                view,
                &mut Context::from_waker(&waker),
                1usize
            )
            .is_pending()
        );
    }
    assert_eq!(calls.get(), 0);
    let hold = h.drive(|s, _| credit::LayerNotifications::hold_notifications(s).unwrap());
    crate::v1::streams::frame_release_tests::publisher_panics(|| drop(reader));
    assert_eq!(calls.get(), 0);
    drop(hold);
    assert_eq!(calls.get(), 1);
    REENTER.take();
}

fn opener_clone_allows_reentry<S: ComparedSet>() {
    use core::task::{RawWaker, RawWakerVTable};
    fn duplicate(p: *const ()) -> RawWaker {
        REENTER.with_borrow_mut(|op| op.as_mut().unwrap()());
        RawWaker::new(p, &VT)
    }
    static VT: RawWakerVTable = RawWakerVTable::new(duplicate, |_| {}, |_| {}, |_| {});
    let h = Harness::<S>::new();
    let _opened: Vec<_> = (0..4).map(|_| h.open_uni()).collect();
    let calls = count_reentry(&h);
    #[allow(unsafe_code)]
    // SAFETY: stateless callbacks ignore the pointer and access thread-local state.
    let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VT)) };
    let mut open = pin!(LayerCall::new(h.lender.clone(), S::open_uni()));
    assert!(
        open.as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    assert_eq!(calls.get(), 1);
    REENTER.take();
}

fn reset_wait_drop_cannot_strand_the_last_reader<S: ComparedSet>() {
    struct Fails(Arc<AtomicUsize>);
    impl Wake for Fails {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(100, Ordering::SeqCst);
        }
    }
    impl Drop for Fails {
        fn drop(&mut self) {
            let index = self.0.fetch_add(1, Ordering::SeqCst);
            std::panic::panic_any(index);
        }
    }
    let h = Harness::<S>::new();
    let mut reader = h.reader(1);
    let ordinary = Task::new();
    let dropped = Arc::new(AtomicUsize::new(0));
    assert_eq!(read(&mut reader, &ordinary), None);
    assert!(ordinary.kept());
    {
        let task = || Waker::from(Arc::new(Fails(dropped.clone())));
        assert!(
            reader
                .poll_peer_reset(&mut Context::from_waker(&task()), ResetWhen::Any)
                .is_pending()
        );
    }
    let failure =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(reader))).unwrap_err();
    assert_eq!(failure.downcast_ref::<usize>(), Some(&0));
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
    assert!(!ordinary.kept());
    assert!(
        h.published()
            .contains(&StreamIntentKey::StopSending(StreamId::from(v(PEER_UNI))))
    );
    h.reset(PEER_UNI, 11);
    assert!(h.reclaimed_a_peer_stream());
}

#[test]
fn ready_borrowed_queries_release_the_task_after_the_connection() {
    use crate::v1::streams::locked::tests::lent;
    use core::task::{RawWaker, RawWakerVTable};
    fn duplicate(p: *const ()) -> RawWaker {
        RawWaker::new(p, &VT)
    }
    fn release(_: *const ()) {
        REENTER.with_borrow_mut(|op| op.as_mut().unwrap()());
    }
    static VT: RawWakerVTable = RawWakerVTable::new(duplicate, release, release, release);
    let h = Harness::<Locked>::new();
    h.data(PEER_UNI, 0, 10, true);
    let _reader = h.accept_uni();
    let id = StreamId::from(v(PEER_UNI));
    let calls = count_reentry(&h);
    #[allow(unsafe_code)]
    // SAFETY: callbacks use only thread-local state and ignore the pointer.
    let task = unsafe { Waker::from_raw(duplicate(core::ptr::null())) };
    let cx = &mut Context::from_waker(&task);
    let mut hold = None;
    h.drive(|set, _| {
        hold = credit::LayerNotifications::hold_notifications(set);
        assert_eq!(
            lent(set).poll_peer(id, cx, Target::FinalSize),
            Poll::Ready(Ok(Outcome::FinalSize(fin(10))))
        );
        assert_eq!(
            lent(set).poll_peer(id, cx, Target::Beyond(v(3))),
            Poll::Ready(Ok(Outcome::Beyond(OffsetProgress::Reached(v(10)))))
        );
        assert_eq!(calls.get(), 0);
    });
    drop(hold);
    assert_eq!(calls.get(), 2);
    drop(task);
    REENTER.take();
}

fn sender_waits_prepare_tasks_before_lock_or_borrow<S: ComparedSet>() {
    use core::task::{RawWaker, RawWakerVTable};
    fn clone(p: *const ()) -> RawWaker {
        REENTER.with_borrow_mut(|op| op.as_mut().unwrap()());
        RawWaker::new(p, &VT)
    }
    static VT: RawWakerVTable = RawWakerVTable::new(clone, |_| {}, |_| {}, |_| {});
    let h = Harness::<S>::new();
    let (mut writer, _) = h.writer();
    let unlocked = h.drive(|set, _| S::lock_watch(set));
    let lender = h.lender.clone();
    let calls = Rc::new(std::cell::Cell::new(0));
    let count = calls.clone();
    REENTER.set(Some(Box::new(move || {
        assert!(unlocked());
        drop(lender.0.borrow_mut());
        count.set(count.get() + 1);
    })));
    #[allow(unsafe_code)]
    // SAFETY: callbacks ignore the data pointer and use only thread-local state.
    let task = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VT)) };
    let cx = &mut Context::from_waker(&task);
    assert!(writer.poll_final_size(cx).is_pending());
    assert!(pin!(writer.confirmation()).poll(cx).is_pending());
    assert_eq!(calls.get(), 2);
    REENTER.take();
}

fn borrowed_sender_waits_release_after_borrow<S>()
where
    S: ComparedSet + HeldEnds<(), TestTypes, ExtensionTestResets, SendParameters = Urgency>,
{
    let h = Harness::<S>::new();
    let id = h.drive(|set, publish| {
        set.open_held::<_, _>(publish, Directionality::Unidirectional, None)
            .unwrap()
    });
    let calls = count_reentry(&h);
    let mut hold = None;
    let task = || Waker::from(Arc::new(OnRelease));
    h.drive(|set, _| {
        hold = credit::LayerNotifications::hold_notifications(set);
        for _ in 0..2 {
            assert!(
                set.poll_send(
                    id,
                    &mut Context::from_waker(&task()),
                    SendTarget::Confirmation
                )
                .is_pending()
            );
            assert!(
                set.poll_send(id, &mut Context::from_waker(&task()), SendTarget::FinalSize)
                    .is_pending()
            );
        }
        set.withdraw_send_wait(id);
        assert!(
            set.poll_send(
                id,
                &mut Context::from_waker(Waker::noop()),
                SendTarget::FinalSize
            )
            .is_pending()
        );
        assert_eq!(calls.get(), 0);
    });
    drop(hold);
    assert_eq!(calls.get(), 4);
    REENTER.take();
}

fn local_stop_freezes_a_fin_with_a_gap<S: ComparedSet>() {
    let h = Harness::<S>::new();
    h.data(PEER_UNI, 4, 6, true);
    let mut reader: Reader<S> = h.accept_uni().into_shared();
    let task = Task::new();
    assert!(
        reader
            .poll_peer_reset(&mut task.cx(), ResetWhen::Any)
            .is_pending()
    );
    reader.abort_reading(ApplicationErrorCode::new(v(7)));
    assert_eq!(reader.delivered_end().unwrap(), v(0));
    assert_eq!(task.woken(), 0);
    let key = StreamIntentKey::StopSending(StreamId::from(v(PEER_UNI)));
    let frames = h.drive(|s, p| written_through(s, p, key, 100, true));
    assert!(matches!(frames.as_slice(), [Read::Other]));
    assert_eq!(task.woken(), 1);
    assert_eq!(
        reader.poll_peer_reset(&mut task.cx(), ResetWhen::Any),
        Poll::Ready(Ok(None))
    );
    assert_eq!(
        reader.poll_peer_end(&mut task.cx()),
        Poll::Ready(Ok(fin(10)))
    );
    assert_eq!(reader.delivered_end().unwrap(), v(0));
}

fn replacing_protocol_targets_releases_outside_borrow<S: ComparedSet>() {
    let h = Harness::<S>::new();
    let mut reader = h.reader(0);
    let (mut writer, _) = h.writer();
    let unlocked = h.drive(|set, _| S::lock_watch(set));
    let lender = h.lender.clone();
    let calls = Rc::new(std::cell::Cell::new(0));
    let count = calls.clone();
    REENTER.set(Some(Box::new(move || {
        assert!(unlocked());
        drop(lender.0.borrow_mut());
        count.set(count.get() + 1);
    })));
    let task = || Waker::from(Arc::new(OnRelease));
    assert!(
        reader
            .poll_peer_end(&mut Context::from_waker(&task()))
            .is_pending()
    );
    assert!(
        reader
            .poll_peer_reset(&mut Context::from_waker(&task()), ResetWhen::Any)
            .is_pending()
    );
    assert_eq!(calls.get(), 1);
    reader.withdraw_peer_wait();
    assert_eq!(calls.get(), 2);
    assert!(
        writer
            .poll_stopped(&mut Context::from_waker(&task()))
            .is_pending()
    );
    assert!(
        writer
            .poll_final_size(&mut Context::from_waker(&task()))
            .is_pending()
    );
    assert!(
        writer
            .poll_confirmed(&mut Context::from_waker(&task()))
            .is_pending()
    );
    assert_eq!(calls.get(), 3);
    drop(writer);
    assert_eq!(calls.get(), 5);
    REENTER.take();
}
