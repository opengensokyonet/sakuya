//! Writing into lent storage.
use super::super::lending::{LendOutcome, LoanReturnError, StreamLoan};
use super::super::test_support::narrow_on_stop_sending;
use super::*;
use core::num::NonZeroUsize;
use sakuya_stream_v1::send::flow_control::SendFlowControlPolicy;
use sakuya_stream_v1::send::write::WriteReport;
use sakuya_stream_v1::send_buffer::lending::{LendingSendBuffer, LentStorage as _};
use sakuya_stream_v1::send_buffer::offset_map::LentBlocks;

type Loan = StreamLoan<LentBlocks, Reservation>;

/// Lends for `wanted` bytes, which must not wait.
fn lend<C, Lc>(sender: &mut StreamSender<C, Connection, Lc>, wanted: usize) -> Loan
where
    C: LendingSendBuffer<Bytes, Reservation, Options, Storage = LentBlocks>
        + SendFlowControlPolicy<LocalReset>
        + SendTerminationPolicy<LocalReset>,
    C::WriteLimitReason: core::fmt::Debug,
    Lc: core::fmt::Debug,
{
    match sender.lend(NonZeroUsize::new(wanted).unwrap()).unwrap() {
        LendOutcome::Lent(loan) => loan,
        LendOutcome::Wait(wait) => panic!("waits for {wait:?}"),
    }
}

fn put(loan: &mut Loan, length: usize) {
    loan.storage_mut().put_slice(&vec![0xa5; length]);
}

fn report(new_bytes: u32) -> Option<WriteReport> {
    Some(WriteReport::new(v(new_bytes)))
}

#[test]
fn what_was_put_is_appended_and_the_rest_of_the_credit_given_back() {
    let connection = new_connection(1000);
    let mut sender = test_sender(&connection, 1000);
    let mut loan = lend(&mut sender, 300);
    assert_eq!(loan.granted().get(), 300);
    assert_eq!(connection.reserved(), v(300));
    assert_eq!(sender.written_end(), VarInt::ZERO);
    put(&mut loan, 100);
    assert_eq!(sender.append_loan(loan, &options()).ok(), report(100));
    assert_eq!(connection.reserved(), v(100));
    assert_eq!(sender.written_end(), v(100));
    assert_eq!(
        sender.composition().flow_control.settlements,
        [(v(300), Some(v(100)))]
    );
    assert_eq!(
        sender.composition().termination.events,
        [SendTerminationEvent::DataAppended {
            appended_range: v(0)..v(100)
        }]
    );
}

#[test]
fn a_loan_is_held_to_the_limits_a_write_is_held_to() {
    let connection = new_connection(1000);
    let mut sender = test_sender(&connection, 200);
    let loan = lend(&mut sender, 5000);
    assert_eq!(loan.granted().get(), 200);
    // all the peer allows is lent
    assert_eq!(
        sender.write(&mut source(1), &options()).unwrap(),
        WriteOutcome::Wait(WriteWait::StreamCredit)
    );
    sender.take_back_loan(loan).unwrap();
    assert_eq!(connection.reserved(), VarInt::ZERO);
    write_all(&mut sender, 200);

    let connection = new_connection(50);
    let mut sender = test_sender(&connection, 200);
    let loan = lend(&mut sender, 5000);
    assert_eq!(loan.granted().get(), 50);
    let outcome = sender.lend(NonZeroUsize::MIN).unwrap();
    assert!(matches!(
        outcome,
        LendOutcome::Wait(WriteWait::ConnectionCredit)
    ));
    sender.take_back_loan(loan).unwrap();
}

/// The storage has the room it is granted for: what is put there does not
/// have to grow it and move.
#[test]
fn a_loan_grants_no_more_than_its_storage_has_room_for() {
    let connection = new_connection(100_000);
    let mut sender = test_sender(&connection, 100_000);
    for _ in 0..20 {
        let mut loan = lend(&mut sender, 5000);
        let granted = loan.granted().get();
        assert_eq!(
            connection.reserved().get(),
            sender.written_end().get() + granted as u64
        );
        assert!(granted <= loan.storage().room());
        put(&mut loan, granted);
        assert!(sender.append_loan(loan, &options()).is_ok());
    }
}

#[test]
fn writes_while_a_loan_is_out_leave_room_for_it() {
    let connection = new_connection(1000);
    let mut sender = test_sender(&connection, 200);
    let mut loan = lend(&mut sender, 150);
    let mut input = source(100);
    assert_eq!(sender.write(&mut input, &options()).unwrap(), written(50));
    put(&mut loan, 150);
    assert_eq!(sender.append_loan(loan, &options()).ok(), report(150));
    assert_eq!(sender.written_end(), v(200));
    assert_eq!(connection.reserved(), v(200));
}

#[test]
fn a_loan_with_nothing_or_too_much_put_keeps_nothing() {
    let connection = new_connection(1000);
    let mut sender = test_sender(&connection, 1000);
    let loan = lend(&mut sender, 10);
    assert!(matches!(
        sender.append_loan(loan, &options()),
        Err(LoanReturnError::NotKept)
    ));
    let mut loan = lend(&mut sender, 10);
    put(&mut loan, 11);
    assert!(matches!(
        sender.append_loan(loan, &options()),
        Err(LoanReturnError::NotKept)
    ));
    assert_eq!(sender.written_end(), VarInt::ZERO);
    assert_eq!(connection.reserved(), VarInt::ZERO);
    assert_eq!(
        sender.composition().flow_control.settlements,
        [(v(10), None), (v(10), None)]
    );
    write_all(&mut sender, 1000);
}

/// Has the stream take no more data while a loan is out, and looks that the
/// loan keeps nothing and what it had is given back.
fn refuses_after(
    end: impl FnOnce(
        &mut TestSender<
            fn(&SendTerminationEvent, &SendTerminationContext) -> Action<LocalReset>,
            LocalReset,
        >,
    ),
) {
    let connection = new_connection(1000);
    let mut sender = super::super::test_support::scripted_sender(
        &connection,
        1000,
        keep::<LocalReset> as fn(&_, &_) -> _,
    );
    write_all(&mut sender, 20);
    let mut loan = lend(&mut sender, 10);
    put(&mut loan, 10);
    end(&mut sender);
    let reserved = connection.reserved();
    assert!(matches!(
        sender.append_loan(loan, &options()),
        Err(LoanReturnError::NotKept)
    ));
    assert_eq!(sender.written_end(), v(20));
    assert_eq!(connection.reserved(), reserved.saturating_sub(v(10)));
    assert!(sender.write(&mut source(1), &options()).is_err());
}

#[test]
fn a_stream_that_ended_meanwhile_keeps_nothing() {
    refuses_after(|sender| sender.reset(CODE).unwrap());
    refuses_after(|sender| sender.on_layer_ended(LayerEnd::ConnectionClosed(close_reason())));
}

/// A write limit holds back what asks for credit after it narrowed. What was
/// lent before is appended whole, also past the limit, and the policy is told
/// of it after the narrowing.
#[test]
fn a_write_limit_that_narrows_leaves_what_was_lent_before() {
    let connection = new_connection(1000);
    let mut sender = scripted_sender(&connection, 1000, narrow_on_stop_sending(15));
    let mut first = lend(&mut sender, 10);
    let mut second = lend(&mut sender, 10);
    put(&mut first, 10);
    put(&mut second, 10);
    sender.on_stop_sending(CODE);
    assert_eq!(sender.append_loan(first, &options()).ok(), report(10));
    // what is still lent counts against the limit: nothing is left of it
    assert!(matches!(
        sender.lend(NonZeroUsize::MIN).unwrap(),
        LendOutcome::Wait(WriteWait::StreamCredit)
    ));
    assert_eq!(sender.append_loan(second, &options()).ok(), report(10));
    assert_eq!(sender.written_end(), v(20));
    let error = sender.lend(NonZeroUsize::MIN).unwrap_err();
    assert!(matches!(error, WriteError::WriteLimitReached { .. }));
    let appended = |range| SendTerminationEvent::DataAppended {
        appended_range: range,
    };
    assert_eq!(
        sender.composition().termination.events[1..],
        [
            SendTerminationEvent::WriteLimitNarrowed {
                write_limit_end: v(15)
            },
            appended(v(0)..v(10)),
            appended(v(10)..v(20)),
        ]
    );
}

/// A write that was reported before the limit narrowed is not lost when the
/// stream is closed right after its loan came back, nor when it is closed
/// before.
#[test]
fn a_close_after_the_limit_narrowed_ends_behind_what_was_lent_before() {
    for closed_first in [false, true] {
        let connection = new_connection(1000);
        let mut sender = scripted_sender(&connection, 1000, narrow_on_stop_sending(5));
        let mut loan = lend(&mut sender, 10);
        put(&mut loan, 10);
        sender.on_stop_sending(CODE);
        if closed_first {
            sender.close().unwrap();
        }
        assert_eq!(sender.append_loan(loan, &options()).ok(), report(10));
        if !closed_first {
            sender.close().unwrap();
        }
        assert_eq!(sender.end_state().final_size(), Some(v(10)));
        assert_eq!(connection.reserved(), v(10));
    }
}

/// The close takes effect at once for new writes, and counts what the loans
/// that were out put into the stream: its end is committed once, after the
/// last of them.
#[test]
fn a_close_waits_for_the_loans_that_are_out() {
    let connection = new_connection(1000);
    let mut sender = test_sender(&connection, 1000);
    write_all(&mut sender, 20);
    let mut first = lend(&mut sender, 10);
    let mut second = lend(&mut sender, 10);
    sender.close().unwrap();
    assert!(sender.is_closing());
    assert_eq!(sender.end_state(), SendEndState::Open);
    assert!(sender.prepare_end_frame().is_none());
    assert_eq!(end_commits(&sender), 0);
    assert!(matches!(
        sender.write(&mut source(1), &options()),
        Err(WriteError::Closed)
    ));
    assert!(matches!(
        sender.lend(NonZeroUsize::MIN),
        Err(WriteError::Closed)
    ));
    sender.flush().unwrap();
    sender.close().unwrap();

    put(&mut second, 4);
    assert_eq!(sender.append_loan(second, &options()).ok(), report(4));
    assert!(sender.is_closing());
    put(&mut first, 7);
    assert_eq!(sender.append_loan(first, &options()).ok(), report(7));
    assert!(!sender.is_closing());
    assert_eq!(
        sender.end_state(),
        SendEndState::Closed {
            final_size: v(31),
            source: EndSource::Application
        }
    );
    assert_eq!(end_commits(&sender), 1);
    assert_eq!(connection.reserved(), v(31));
    assert!(sender.prepare_end_frame().is_some());
}

/// A loan that keeps nothing lets the close go on too.
#[test]
fn a_close_goes_on_once_the_last_loan_is_taken_back() {
    let connection = new_connection(1000);
    let mut sender = test_sender(&connection, 1000);
    let loan = lend(&mut sender, 10);
    sender.close().unwrap();
    sender.take_back_loan(loan).unwrap();
    assert_eq!(sender.end_state().final_size(), Some(VarInt::ZERO));
    assert_eq!(connection.reserved(), VarInt::ZERO);

    let mut sender = test_sender(&connection, 1000);
    let loan = lend(&mut sender, 10);
    sender.close().unwrap();
    // nothing was put there
    assert!(matches!(
        sender.append_loan(loan, &options()),
        Err(LoanReturnError::NotKept)
    ));
    assert_eq!(sender.end_state().final_size(), Some(VarInt::ZERO));
}

/// No end is committed yet, so a reset goes as on an open stream, and what
/// is lent is dropped with it.
#[test]
fn a_reset_replaces_a_close_that_waits_for_a_loan() {
    let connection = new_connection(1000);
    let mut sender = test_sender(&connection, 1000);
    write_all(&mut sender, 20);
    let mut loan = lend(&mut sender, 10);
    sender.close().unwrap();
    sender.reset(CODE).unwrap();
    assert!(!sender.is_closing());
    let ended = sender.end_state();
    assert!(matches!(ended, SendEndState::Reset { .. }));
    put(&mut loan, 10);
    assert!(matches!(
        sender.append_loan(loan, &options()),
        Err(LoanReturnError::NotKept)
    ));
    assert_eq!(sender.end_state(), ended);
    assert_eq!(sender.written_end(), v(20));
    assert_eq!(end_commits(&sender), 1);
}

/// The layer's end comes first: the close never commits, whether the loan is
/// given back with data or without.
#[test]
fn a_layer_that_ends_drops_a_close_that_waits_for_a_loan() {
    for append in [true, false] {
        let connection = new_connection(1000);
        let mut sender = test_sender(&connection, 1000);
        let mut loan = lend(&mut sender, 10);
        put(&mut loan, 10);
        sender.close().unwrap();
        sender.on_layer_ended(LayerEnd::ConnectionClosed(close_reason()));
        if append {
            assert!(matches!(
                sender.append_loan(loan, &options()),
                Err(LoanReturnError::NotKept)
            ));
        } else {
            sender.take_back_loan(loan).unwrap();
        }
        assert_eq!(sender.written_end(), VarInt::ZERO);
        assert_eq!(sender.end_state(), SendEndState::Open);
        assert_eq!(end_commits(&sender), 0);
        assert_eq!(connection.reserved(), VarInt::ZERO);
    }
}

/// The writer given up after a close that waits leaves the close: a policy
/// that resets an abandoned stream is not asked.
#[test]
fn a_writer_abandoned_after_a_close_that_waits_leaves_the_close() {
    let connection = new_connection(1000);
    let mut sender = scripted_sender(&connection, 1000, |event, _| match event {
        SendTerminationEvent::WriterAbandoned => TerminationAction::Close,
        _ => TerminationAction::Keep,
    });
    let mut loan = lend(&mut sender, 10);
    sender.close().unwrap();
    sender.on_writer_abandoned();
    assert!(
        !sender
            .composition
            .termination
            .events
            .contains(&SendTerminationEvent::WriterAbandoned)
    );
    put(&mut loan, 10);
    assert_eq!(sender.append_loan(loan, &options()).ok(), report(10));
    assert_eq!(
        sender.end_state(),
        SendEndState::Closed {
            final_size: v(10),
            source: EndSource::Application
        }
    );
}

/// A policy that closes when the last loan is appended does not take the
/// close of the application over.
#[test]
fn the_first_close_that_waited_is_the_one_committed() {
    let connection = new_connection(1000);
    let mut sender = scripted_sender(&connection, 1000, |event, _| match event {
        SendTerminationEvent::DataAppended { .. } => TerminationAction::Close,
        _ => TerminationAction::Keep,
    });
    let mut loan = lend(&mut sender, 10);
    sender.close().unwrap();
    put(&mut loan, 4);
    assert_eq!(sender.append_loan(loan, &options()).ok(), report(4));
    assert_eq!(
        sender.end_state(),
        SendEndState::Closed {
            final_size: v(4),
            source: EndSource::Application
        }
    );
    assert_eq!(end_commits(&sender), 1);
}

/// A policy that narrows the write limit while a close waits holds back no
/// write: what the loans append still counts.
#[test]
fn a_write_limit_narrowed_after_a_close_that_waits_drops_nothing() {
    let connection = new_connection(1000);
    let mut sender = scripted_sender(&connection, 1000, narrow_on_stop_sending(5));
    let mut loan = lend(&mut sender, 10);
    sender.close().unwrap();
    sender.on_stop_sending(CODE);
    assert_eq!(sender.write_limit_end(), None);
    put(&mut loan, 10);
    assert_eq!(sender.append_loan(loan, &options()).ok(), report(10));
    assert_eq!(sender.end_state().final_size(), Some(v(10)));
}

#[test]
fn loans_settle_only_the_bytes_appended_in_return_order() {
    let connection = new_connection(1000);
    let mut sender = test_sender(&connection, 1000);
    let mut first = lend(&mut sender, 10);
    let mut second = lend(&mut sender, 10);
    put(&mut first, 3);
    put(&mut second, 8);
    assert_eq!(sender.append_loan(second, &options()).ok(), report(8));
    assert_eq!(sender.append_loan(first, &options()).ok(), report(3));
    assert_eq!(
        sender.composition().flow_control.settlements,
        [(v(10), Some(v(8))), (v(10), Some(v(3)))]
    );
    assert_eq!(
        sender.composition().termination.events,
        [
            SendTerminationEvent::DataAppended {
                appended_range: v(0)..v(8)
            },
            SendTerminationEvent::DataAppended {
                appended_range: v(8)..v(11)
            }
        ]
    );
}

use sakuya_stream_v1::send::flow_control::{BudgetedSendAdmission, SharedSendBufferBudget};

#[test]
fn foreign_loan_cannot_settle_another_senders_credit() {
    for append in [false, true] {
        let connection = new_connection(1000);
        let budget = SharedSendBufferBudget::new(NonZeroUsize::new(1000));
        let make = || -> StreamSender<_, Connection, TestCloseCause> {
            StreamSender::new(
                stream(),
                v(1000),
                SendComposition::new(
                    OffsetMapStreamSendBuffer::new(),
                    BudgetedSendAdmission::new(budget.clone()),
                    ResetOnAbandonTermination::new(CODE, EXHAUSTED_CODE),
                ),
                connection.clone(),
            )
        };
        let mut a = make();
        let mut b = make();
        let mut foreign = lend(&mut a, 10);
        put(&mut foreign, 3);
        let own = lend(&mut b, 10);
        a.close().unwrap();
        b.close().unwrap();
        let error = if append {
            b.append_loan(foreign, &options()).unwrap_err()
        } else {
            b.take_back_loan(foreign).unwrap_err()
        };
        let LoanReturnError::WrongSender { loan } = error else {
            panic!("lost loan")
        };
        assert_eq!(
            budget.used(),
            2 * (10 + SharedSendBufferBudget::PIECE_OVERHEAD)
        );
        assert_eq!(a.append_loan(*loan, &options()).unwrap().new_bytes, v(3));
        assert_eq!(a.end_state().final_size(), Some(v(3)));
        drop(a);
        assert!(b.is_closing());
        assert_eq!(b.written_end(), v(0));
        b.take_back_loan(own).unwrap();
        assert_eq!(budget.used(), 0);
        assert_eq!(b.end_state().final_size(), Some(v(0)));
        assert_eq!(connection.reserved(), v(0));
    }
}

#[test]
fn direct_budget_keeps_simultaneous_loans_until_each_returns() {
    let connection = new_connection(1000);
    let piece = 10 + SharedSendBufferBudget::PIECE_OVERHEAD;
    let budget = SharedSendBufferBudget::new(NonZeroUsize::new(2 * piece));
    let mut sender: StreamSender<_, Connection, TestCloseCause> = StreamSender::new(
        stream(),
        v(1000),
        SendComposition::new(
            OffsetMapStreamSendBuffer::new(),
            BudgetedSendAdmission::new(budget.clone()),
            ResetOnAbandonTermination::new(CODE, EXHAUSTED_CODE),
        ),
        connection.clone(),
    );
    let mut first = lend(&mut sender, 10);
    let second = lend(&mut sender, 10);
    assert_eq!(budget.used(), piece * 2);
    assert!(matches!(
        sender.lend(NonZeroUsize::MIN),
        Ok(LendOutcome::Wait(_))
    ));
    sender.take_back_loan(second).unwrap();
    assert_eq!(budget.used(), piece);
    put(&mut first, 3);
    assert_eq!(sender.append_loan(first, &options()).ok(), report(3));
    assert_eq!(budget.used(), piece - 7);
    drop(sender);
    assert_eq!(budget.used(), 0);
}

#[test]
fn marker_panics_leave_no_hole_and_close_at_retained_bytes() {
    use sakuya_stream_v1::send_options::urgency::SendUrgency;
    #[derive(Debug)]
    struct Marker(u8, usize);
    impl Clone for Marker {
        fn clone(&self) -> Self {
            assert_ne!(self.0, 1);
            assert!(self.0 != 4 || self.1 == 0, "second block marker");
            Self(self.0, self.1 + 1)
        }
    }
    impl PartialEq for Marker {
        fn eq(&self, other: &Self) -> bool {
            assert_ne!(other.0, 2);
            self.0 == other.0 || other.0 == 5
        }
    }
    impl SendUrgency for Marker {
        fn urgency(&self) -> Urgency {
            assert_ne!(self.0, 3);
            Urgency::default()
        }
    }
    impl Drop for Marker {
        fn drop(&mut self) {
            assert!(!(self.0 == 5 && self.1 == 2), "unused first marker");
        }
    }
    for fail in 1..=5 {
        let connection = new_connection(3000);
        let budget = SharedSendBufferBudget::new(NonZeroUsize::new(10000));
        let mut sender: StreamSender<
            _,
            Connection,
            TestCloseCause,
            LocalReset,
            Bytes,
            SendOptions<Marker, AnyActiveLinkPath>,
        > = StreamSender::new(
            stream(),
            v(3000),
            SendComposition::new(
                OffsetMapStreamSendBuffer::new(),
                BudgetedSendAdmission::new(budget.clone()),
                ResetOnAbandonTermination::new(CODE, EXHAUSTED_CODE),
            ),
            connection.clone(),
        );
        for step in [0, fail] {
            // Leave three bytes in the first block. The next loan spans
            // two blocks and needs a second copy of its marker.
            let wanted = if step == 0 { 1021 } else { 8 };
            let LendOutcome::Lent(mut loan) =
                sender.lend(NonZeroUsize::new(wanted).unwrap()).unwrap()
            else {
                panic!("credit")
            };
            put(&mut loan, if step == 0 { 1021 } else { 4 });
            let marker = SendOptions::new(Marker(step, 0), AnyActiveLinkPath);
            if step == 0 {
                assert_eq!(sender.append_loan(loan, &marker).ok(), report(1021));
            } else {
                sender.close().unwrap();
                assert!(
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sender
                        .append_loan(loan, &marker)
                        .ok()))
                    .is_err()
                );
            }
        }
        if fail == 5 {
            assert_eq!(sender.written_end(), v(1025));
            assert_eq!(sender.end_state().final_size(), Some(v(1025)));
            assert_eq!(connection.reserved(), v(1025));
            assert_eq!(
                budget.used(),
                1025 + 2 * SharedSendBufferBudget::PIECE_OVERHEAD
            );
            for len in [1024, 1] {
                let sent = sender.select(&AnyActiveLinkPath, 2048).unwrap();
                assert_eq!(sent.bytes.as_ref(), vec![0xa5; len]);
            }
            assert!(sender.next_segment(&AnyActiveLinkPath).is_none());
            continue;
        }
        assert_eq!(sender.written_end(), v(1021));
        assert_eq!(sender.end_state().final_size(), Some(v(1021)));
        assert_eq!(connection.reserved(), v(1021));
        assert_eq!(budget.used(), 1021 + SharedSendBufferBudget::PIECE_OVERHEAD);
        assert_eq!(
            sender
                .select(&AnyActiveLinkPath, 2048)
                .unwrap()
                .bytes
                .as_ref(),
            &[0xa5; 1021]
        );
        assert!(sender.next_segment(&AnyActiveLinkPath).is_none());
    }
}

#[test]
fn retained_budget_overflow_rejects_without_mutation() {
    let budget = SharedSendBufferBudget::new(NonZeroUsize::new(usize::MAX));
    let mut a = BudgetedSendAdmission::new(budget.clone());
    let mut b = BudgetedSendAdmission::new(budget.clone());
    a.sync_retained_bytes_without_wake(usize::MAX - 1);
    b.sync_retained_bytes_without_wake(1);
    assert_eq!(budget.used(), usize::MAX);
    assert_eq!(b.sync_retained_bytes_without_wake(2), 0);
    assert!(!budget.has_room());
    assert_eq!((budget.used(), b.charged()), (usize::MAX, 1));
    drop((a, b));
    assert_eq!(budget.used(), 0);
}

#[test]
fn returned_view_has_one_authoritative_marker() {
    use crate::send::lending::{LoanMarkers, ViewMarker};
    let connection = new_connection(32);
    let mut sender = test_sender(&connection, 32);
    let mut first = lend(&mut sender, 6);
    let mut second = lend(&mut sender, 6);
    let a = SendOptions::new(Urgency::new(7).unwrap(), AnyActiveLinkPath);
    let b = SendOptions::new(Urgency::new(0).unwrap(), AnyActiveLinkPath);
    let prepared = LoanMarkers::prepare(&first, &a);
    put(&mut first, 6);
    put(&mut second, 6);
    assert_eq!(
        sender
            .append_view_loan(first, ViewMarker::Prepared(prepared))
            .ok(),
        report(6)
    );
    assert_eq!(
        sender
            .append_view_loan(second, ViewMarker::Borrowed(&b))
            .ok(),
        report(6)
    );
    for (marker, offset) in [(b, 6), (a, 0)] {
        let next = sender.next_segment(&AnyActiveLinkPath).unwrap();
        assert_eq!(next.marker, &marker);
        assert_eq!(next.offset, v(offset));
        assert_eq!(
            sender.select(&AnyActiveLinkPath, 32).unwrap().bytes.len(),
            6
        );
    }
}

#[test]
fn lending_credit_panics_abandon_once_then_allow_retry() {
    credit_fault::check(|sender| {
        let LendOutcome::Lent(loan) = sender.lend(NonZeroUsize::new(6).unwrap()).unwrap() else {
            panic!("credit")
        };
        sender.take_back_loan(loan).unwrap();
    });
}

thread_local! {
    static FAIL_LEND:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};
    static FAIL_ROOM:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};
}
#[derive(Debug)]
pub(super) struct EmptyStorage;
impl Buf for EmptyStorage {
    fn remaining(&self) -> usize {
        0
    }
    fn chunk(&self) -> &[u8] {
        &[]
    }
    fn advance(&mut self, count: usize) {
        assert_eq!(count, 0);
    }
}
impl sakuya_stream_v1::send_buffer::lending::LentStorage for EmptyStorage {
    fn room(&self) -> usize {
        assert!(!FAIL_ROOM.take(), "room");
        6
    }
}
impl LendingSendBuffer<Bytes, Reservation, Options> for StubBuffer {
    type Storage = EmptyStorage;
    fn lend(&mut self, _: NonZeroUsize) -> EmptyStorage {
        assert!(!FAIL_LEND.take(), "lend");
        EmptyStorage
    }
    fn take_back(&mut self, _: EmptyStorage) {}
    fn append_lent(
        &mut self,
        _: CoveredBytes<EmptyStorage, Reservation, Options>,
    ) -> Result<(), AppendError<EmptyStorage, Reservation, Options>> {
        unreachable!()
    }
}
#[test]
fn storage_panics_abandon_once_then_allow_retry() {
    for fault in [&FAIL_LEND, &FAIL_ROOM] {
        let connection = new_connection(6);
        let mut sender = StreamSender::<_, _, TestCloseCause>::new(
            stream(),
            v(6),
            SendComposition::new(
                StubBuffer(v(0)),
                RecordingFlow::default(),
                ResetOnAbandonTermination::new(CODE, EXHAUSTED_CODE),
            ),
            connection.clone(),
        );
        fault.set(true);
        let wanted = NonZeroUsize::new(6).unwrap();
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sender.lend(wanted))).is_err()
        );
        assert_eq!(connection.reserved(), v(0));
        assert_eq!(
            sender.composition().flow_control.settlements,
            [(v(6), None)]
        );
        let LendOutcome::Lent(loan) = sender.lend(wanted).unwrap() else {
            panic!("credit")
        };
        sender.take_back_loan(loan).unwrap();
        assert_eq!(
            sender.composition().flow_control.settlements,
            [(v(6), None); 2]
        );
    }
}

#[test]
fn failed_recovery_cannot_close_on_a_later_return() {
    check_failed_recovery(true, false);
}

#[test]
fn failed_recovery_without_close_refuses_writes_and_outstanding_loans() {
    for reset in [true, false] {
        check_failed_recovery(false, reset);
    }
}

fn check_failed_recovery(close_first: bool, reset: bool) {
    use crate::send::lending::ViewMarker;
    use sakuya_stream_v1::send_options::urgency::SendUrgency;
    #[derive(Debug, PartialEq)]
    struct Marker(bool);
    impl Clone for Marker {
        fn clone(&self) -> Self {
            assert!(!self.0, "reported write");
            Self(false)
        }
    }
    impl SendUrgency for Marker {
        fn urgency(&self) -> Urgency {
            Urgency::default()
        }
    }
    let policy = ScriptedTermination::new(
        |event: &SendTerminationEvent, context: &SendTerminationContext<LocalReset>| {
            assert!(
                !matches!(event, SendTerminationEvent::WriterAbandoned),
                "recovery"
            );
            keep(event, context)
        },
    );
    let mut sender: StreamSender<
        _,
        Connection,
        TestCloseCause,
        LocalReset,
        Bytes,
        SendOptions<Marker, AnyActiveLinkPath>,
    > = StreamSender::new(
        stream(),
        v(100),
        SendComposition::new(
            OffsetMapStreamSendBuffer::new(),
            RecordingFlow::default(),
            policy,
        ),
        new_connection(100),
    );
    let mut loan = || {
        let LendOutcome::Lent(loan) = sender.lend(NonZeroUsize::new(6).unwrap()).unwrap() else {
            panic!("credit")
        };
        loan
    };
    let mut first = loan();
    let mut last = loan();
    first.storage_mut().put_slice(b"abcdef");
    if close_first {
        sender.close().unwrap();
        assert!(sender.is_closing());
    }
    let marker = SendOptions::new(Marker(true), AnyActiveLinkPath);
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = sender.append_view_loan(first, ViewMarker::Borrowed(&marker));
    }))
    .unwrap_err();
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"reported write"));
    assert!(!sender.is_closing());
    let good = SendOptions::new(Marker(false), AnyActiveLinkPath);
    if close_first {
        sender.take_back_loan(last).unwrap();
    } else {
        last.storage_mut().put_slice(b"ghijkl");
        let result = if reset {
            sender.append_loan(last, &good)
        } else {
            sender.append_view_loan(last, ViewMarker::Borrowed(&good))
        };
        assert!(matches!(result, Err(LoanReturnError::NotKept)));
    }
    assert!(matches!(
        sender.lend(NonZeroUsize::MIN),
        Err(WriteError::Closed)
    ));
    let mut input = source(6);
    assert!(matches!(
        sender.write(&mut input, &good),
        Err(WriteError::Closed)
    ));
    assert_eq!(input.remaining(), 6);
    assert_eq!(sender.written_end(), v(0));
    assert!(sender.next_segment(&AnyActiveLinkPath).is_none());
    sender.on_writer_abandoned();
    sender.close().unwrap();
    assert!(!sender.is_closing());
    assert_eq!(sender.end_state().final_size(), None);
    assert_eq!(
        sender.composition().flow_control.settlements,
        [(v(6), None); 2]
    );
    if reset {
        sender.reset(CODE).unwrap();
        assert!(matches!(sender.end_state(), SendEndState::Reset { .. }));
    } else {
        sender.on_layer_ended(LayerEnd::ConnectionClosed(close_reason()));
        assert!(matches!(
            sender.write(&mut input, &good),
            Err(WriteError::LayerEnded { .. })
        ));
    }
}
