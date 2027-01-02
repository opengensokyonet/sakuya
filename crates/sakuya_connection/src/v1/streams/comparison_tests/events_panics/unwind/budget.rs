use super::*;
/// Two full pieces, then two writers waiting for one piece each. The
/// first piece leaves with its FIN. The second keeps the budget from
/// broadcasting, so a missing handoff cannot be masked by another ACK.
pub(super) fn full_budget<S: ComparedSet>() -> (Harness<S>, [Writer<S>; 4], Turns<4>) {
    let room = 2 * (SharedSendBufferBudget::PIECE_OVERHEAD + 16);
    let limit = SendBufferLimit::Fixed(NonZeroUsize::new(room).unwrap());
    let h = Harness::<S>::with_limits(1000, limit);
    let mut writers: [Writer<S>; 4] = core::array::from_fn(|_| h.open_uni().into_shared());
    let turns = Turns::new();
    for (task, writer) in writers.iter_mut().enumerate() {
        assert_eq!(
            turns.write::<S>(task, writer, 16, if task < 2 { 16 } else { 0 }),
            task < 2
        );
    }
    writers[0].close().expect("open");
    assert!(turns.woken().is_empty());
    start();
    h.send_and_acknowledge(2);
    assert_eq!(turns.woken(), [2]);
    assert_eq!(
        CHANGES.take(),
        [
            sending(Ready, Some(DataSent)),
            sending(DataSent, Some(DataRecvd)),
            sending(DataRecvd, None),
        ]
    );
    (h, writers, turns)
}

/// The first writer borrows the only room. An unwind must return that
/// loan and pass on its turn without reporting a move or calling the host.
pub(super) fn a_fill_unwinds_after_the_fin_freed_one_turn<S: ComparedSet>() {
    let (_h, mut writers, turns) = full_budget::<S>();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    catch_fill(|| {
        let mut view = visit(&mut writers[2], &options);
        fill::<S>(&mut view, || assert!(turns.woken().is_empty()));
    });
    assert!(APPENDED.take().is_empty());
    assert_eq!(turns.woken(), [3]);
    assert!(turns.write::<S>(3, &mut writers[3], 16, 16));
    assert_eq!(APPENDED.take(), [0]);
    assert!(turns.woken().is_empty());
}

/// Resetting the writer woken by the FIN has to wake its successor even
/// when publishing the reset unwinds the change.
pub(super) fn a_reset_that_panics_passes_on_the_turn<S: ComparedSet>() {
    use crate::v1::application_handles::stream::ResetStream as _;
    let (h, mut writers, turns) = full_budget::<S>();
    publisher_panics(|| writers[2].reset(ApplicationErrorCode::new(v(3))));
    check_callbacks();
    assert_eq!(turns.woken(), [2, 3]);
    assert!(turns.write::<S>(3, &mut writers[3], 16, 16));
    assert!(CHANGES.take().is_empty());
    // The next change publishes the reset and gives its pending event once.
    h.stop_sending(10);
    send_reset(&h, StreamId::from(v(10)));
    assert_eq!(
        CHANGES.take(),
        [
            sending(Ready, Some(ResetSent)),
            sending(ResetSent, Some(ResetRecvd)),
            sending(ResetRecvd, None),
        ]
    );
    assert!(turns.woken().is_empty());
}

/// A holder may take the space before the first task is cancelled. The
/// second task then waits for a real release instead of a spurious handoff.
pub(super) fn cancelling_after_a_fin_rechecks_the_budget<S: ComparedSet>() {
    let (h, [_, mut other, first, mut next], turns) = full_budget::<S>();
    assert!(turns.write::<S>(1, &mut other, 16, 16));
    drop(first);
    assert!(turns.woken().is_empty());
    h.stop_sending(6);
    assert_eq!(turns.woken(), [3]);
    assert!(turns.write::<S>(3, &mut next, 16, 16));
}

/// Unlike a panic while consuming input, there is no reservation whose
/// release could wake the next writer. The old registration must go.
pub(super) fn a_panic_before_admission_passes_on_the_turn<S: ComparedSet>() {
    struct Input;
    impl Buf for Input {
        fn remaining(&self) -> usize {
            2000
        }

        fn has_remaining(&self) -> bool {
            panic!("checking the input")
        }

        fn chunk(&self) -> &[u8] {
            unreachable!()
        }

        fn advance(&mut self, _: usize) {
            unreachable!()
        }
    }

    let (_h, mut writers, turns) = full_budget::<S>();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let panic = catch_unwind(AssertUnwindSafe(|| {
        let _ = write_segment::<Writer<S>>(
            &mut visit(&mut writers[2], &options),
            &mut Context::from_waker(&turns.wakers[2]),
            &mut Input,
        );
    }))
    .expect_err("the write reached the input");
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"checking the input"));
    check_callbacks();
    assert_eq!(turns.woken(), [3]);
    assert!(turns.write::<S>(3, &mut writers[3], 16, 16));
    assert_eq!(APPENDED.take(), [0]);
}

pub(super) fn inspecting_the_input_passes_on_the_turn_on_panic<S: ComparedSet>() {
    struct Input;
    impl Buf for Input {
        fn remaining(&self) -> usize {
            panic!("first remaining")
        }
        fn chunk(&self) -> &[u8] {
            unreachable!()
        }
        fn advance(&mut self, _: usize) {
            unreachable!()
        }
    }
    let (_h, mut writers, turns) = full_budget::<S>();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let panic = catch_unwind(AssertUnwindSafe(|| {
        let _ = write_segment::<Writer<S>>(
            &mut visit(&mut writers[2], &options),
            &mut Context::from_waker(&turns.wakers[2]),
            &mut Input,
        );
    }))
    .unwrap_err();
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"first remaining"));
    assert_eq!(turns.woken(), [3]);
    assert!(turns.write::<S>(3, &mut writers[3], 16, 16));
    assert!(!turns.write::<S>(2, &mut writers[2], 16, 0));
}

pub(super) fn abandoning_a_writer_passes_on_the_turn_on_policy_panic<S: ComparedSet>() {
    use crate::v1::streams::test_resets::PANIC_ABANDON;
    let (h, [_, _kept, first, mut next], mut turns) = full_budget::<S>();
    turns.wakers[2] = Waker::noop().clone();
    // Only the old writer keeps task 2 alive.
    assert_eq!(Arc::strong_count(&turns.queue), 5);
    PANIC_ABANDON.set(true);
    let panic = catch_unwind(AssertUnwindSafe(|| drop(first))).unwrap_err();
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"abandon policy"));
    assert_eq!(Arc::strong_count(&turns.queue), 4);
    assert_eq!(turns.woken(), [3]);
    assert!(turns.write::<S>(3, &mut next, 16, 16));
    h.stop_sending(10);
    assert!(turns.woken().is_empty(), "the old wait was withdrawn");
    h.send_and_acknowledge(14);
}

pub(super) fn a_policy_panic_after_commit_keeps_the_move_and_passes_on_the_turn<S: ComparedSet>() {
    use crate::v1::streams::test_resets::PANIC_APPEND;
    for len in [16, 2000] {
        let (h, mut writers, turns) = full_budget::<S>();
        let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
        let mut input = Bytes::from(vec![7; len]);
        PANIC_APPEND.set(true);
        let panic = catch_unwind(AssertUnwindSafe(|| {
            let _ = write_segment::<Writer<S>>(
                &mut visit(&mut writers[2], &options),
                &mut Context::from_waker(&turns.wakers[2]),
                &mut input,
            );
        }))
        .unwrap_err();
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"append policy"));
        assert_eq!(input.remaining(), len - 16);
        assert!(
            h.published()
                .contains(&StreamIntentKey::Stream(StreamId::from(v(10))))
        );
        assert!(APPENDED.take().is_empty());
        assert!(turns.woken().is_empty());
        assert!(!turns.write::<S>(2, &mut writers[2], 16, 0));
        assert_eq!(APPENDED.take(), [0]);
        h.send_and_acknowledge(10);
        assert_eq!(turns.woken(), [3]);
        assert!(turns.write::<S>(3, &mut writers[3], 16, 16));
        assert_eq!(APPENDED.take(), [0]);
    }
}

/// Another writer of the same stream consumes its last credit after the
/// budget woke it. Keep the woken writer alive throughout the handoff.
pub(super) fn a_panicking_clone_while_switching_to_stream_credit_passes_the_turn<S: ComparedSet>() {
    use core::{
        ptr,
        task::{RawWaker, RawWakerVTable},
    };
    fn clone(_: *const ()) -> RawWaker {
        panic!("cloning a stream wait")
    }
    fn ignore(_: *const ()) {}
    static TABLE: RawWakerVTable = RawWakerVTable::new(clone, ignore, ignore, ignore);
    #[allow(unsafe_code)]
    // SAFETY: no state is shared or dereferenced. The clone never returns.
    let task = unsafe { Waker::from_raw(RawWaker::new(ptr::null(), &TABLE)) };
    const LIMIT: usize = 3000;
    const LAST: usize = 1100;
    let room = 3 * (LIMIT + SharedSendBufferBudget::PIECE_OVERHEAD) - LAST;
    for size in [100, 2000] {
        let h = Harness::<S>::made(
            50_000,
            LIMIT as u32,
            SendBufferLimit::Fixed(NonZeroUsize::new(room).unwrap()),
        );
        let [mut first, mut kept, mut waiting, mut next]: [Writer<S>; 4] =
            core::array::from_fn(|_| h.open_uni().into_shared());
        let turns = Turns::<4>::new();
        let mut another = waiting.clone();
        assert!(turns.write::<S>(0, &mut first, LIMIT, LIMIT));
        assert!(turns.write::<S>(1, &mut kept, LIMIT, LIMIT));
        assert!(turns.write::<S>(2, &mut waiting, LIMIT - LAST, LIMIT - LAST));
        assert!(!turns.write::<S>(2, &mut waiting, size, 0));
        assert!(!turns.write::<S>(3, &mut next, 100, 0));
        h.stop_sending(2);
        assert_eq!(turns.woken(), [2]);
        assert!(turns.write::<S>(2, &mut another, LAST, LAST));
        assert!(turns.woken().is_empty());
        let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
        let panic = catch_unwind(AssertUnwindSafe(|| {
            let _ = write_with::<S>(&mut visit(&mut waiting, &options), &task, size);
        }))
        .unwrap_err();
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"cloning a stream wait"));
        assert_eq!(turns.woken(), [3]);
        assert!(turns.write::<S>(3, &mut next, 100, 100));
        assert!(!turns.write::<S>(2, &mut waiting, size, 0));
    }
}

pub(super) fn dropping_a_final_size_wait_cannot_strand_a_write_wait<S: ComparedSet>() {
    struct Panics;
    #[expect(
        clippy::manual_noop_waker,
        reason = "Drop panics to exercise unwinding while releasing the stored waker"
    )]
    impl Wake for Panics {
        fn wake(self: Arc<Self>) {}
    }
    impl Drop for Panics {
        fn drop(&mut self) {
            panic!("dropping final size")
        }
    }
    for last in [false, true] {
        let (_h, [_, _kept, mut first, mut next], mut turns) = full_budget::<S>();
        let other = (!last).then(|| first.clone());
        let task = Waker::from(Arc::new(Panics));
        assert!(
            first
                .poll_final_size(&mut Context::from_waker(&task))
                .is_pending()
        );
        drop(task);
        turns.wakers[2] = Waker::noop().clone();
        assert_eq!(Arc::strong_count(&turns.queue), 5);
        let panic = catch_unwind(AssertUnwindSafe(|| drop(first))).unwrap_err();
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"dropping final size"));
        assert_eq!(Arc::strong_count(&turns.queue), 4);
        assert_eq!(turns.woken(), [3]);
        assert!(turns.write::<S>(3, &mut next, 16, 16));
        drop(other);
        assert!(turns.woken().is_empty());
    }
}

pub(super) fn the_last_loan_commits_a_waiting_close_even_if_the_append_policy_panics<
    S: ComparedSet,
>() {
    use crate::v1::streams::test_resets::{PANIC_APPEND, POLICY_ON_UNWIND};
    let h = Harness::<S>::with_credit(100, 100);
    let (mut writer, stream) = h.writer();
    let mut closing = writer.clone();
    let id = StreamId::from(v(stream));
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let size = Counted::new();
    let mut view = visit(&mut writer, &options);
    start();
    FIN_SET.take();
    assert!(write_with::<S>(&mut view, Waker::noop(), 16));
    closing.close().expect("close waits for the loan");
    assert!(closing.poll_final_size(&mut size.cx()).is_pending());
    h.published();
    POLICY_ON_UNWIND.take();
    PANIC_APPEND.set(true);
    let panic = catch_unwind(AssertUnwindSafe(|| drop(view))).unwrap_err();
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"append policy"));
    assert!(!POLICY_ON_UNWIND.take());
    assert!(!RECEIVED_WHILE_UNWINDING.take());
    assert!(APPENDED.take().is_empty());
    assert_eq!(size.woken(), 1);
    assert!(!size.kept());
    assert!(
        matches!(closing.poll_final_size(&mut size.cx()), Poll::Ready(Ok(end)) if end == v(16))
    );
    let key = StreamIntentKey::Stream(id);
    assert!(h.published().contains(&key));
    assert_eq!(
        h.send(stream),
        [Read::Stream {
            stream: id,
            offset: v(0),
            len: 16,
            fin: true
        }]
    );
    assert!(
        h.drive(|set, publish| written_through(set, publish, key, 100, true))
            .is_empty()
    );
    let ack = Counted::new();
    {
        let mut acknowledged = pin!(closing.confirmation());
        assert!(acknowledged.as_mut().poll(&mut ack.cx()).is_pending());
        h.drive(|set, publish| {
            set.on_frame_delivered(
                publish,
                StreamSetFrameSummary::Stream(StreamSummary {
                    stream_id: id,
                    offset: v(0),
                    len: 16,
                    fin: true,
                }),
            )
        });
        assert_eq!(ack.woken(), 1);
        assert!(matches!(
            acknowledged.as_mut().poll(&mut ack.cx()),
            Poll::Ready(Ok(_))
        ));
    }
    drop((writer, closing));
    h.end(false);
    assert_eq!((size.woken(), ack.woken()), (1, 1));
    assert_eq!(APPENDED.take(), [0, 16]);
    assert_eq!(FIN_SET.take(), 1);
    assert_eq!(
        CHANGES.take(),
        [
            sending(Ready, Some(DataSent)),
            sending(DataSent, Some(DataRecvd)),
            sending(DataRecvd, None),
        ]
    );
}
