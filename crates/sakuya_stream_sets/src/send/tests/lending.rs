//! Writing into lent storage.
use super::super::lending::{LendOutcome, StreamLoan};
use super::super::test_support::narrow_on_stop_sending;
use super::*;
use bytes::{BufMut as _, BytesMut};
use core::num::NonZeroUsize;
use sakuya_stream_v1::send::flow_control::SendFlowControlPolicy;
use sakuya_stream_v1::send::write::WriteReport;
use sakuya_stream_v1::send_buffer::lending::LendingSendBuffer;

type Loan = StreamLoan<BytesMut, Reservation>;

/// Lends for `wanted` bytes, which must not wait.
fn lend<C, Lc>(sender: &mut StreamSender<C, Connection, Lc>, wanted: usize) -> Loan
where
    C: LendingSendBuffer<Bytes, Reservation, Options, Storage = BytesMut>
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
    loan.storage_mut().put_bytes(0xa5, length);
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
    assert_eq!(sender.append_loan(loan, &options()), report(100));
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
    sender.take_back_loan(loan);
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
    sender.take_back_loan(loan);
}

/// The data stays where it is put: the storage has the room it is granted
/// for, and does not have to grow and move.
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
        let (start, capacity) = {
            let storage = loan.storage_mut();
            (storage.as_ptr(), storage.capacity())
        };
        put(&mut loan, granted);
        let storage = loan.storage_mut();
        assert_eq!((storage.as_ptr(), storage.capacity()), (start, capacity));
        assert!(sender.append_loan(loan, &options()).is_some());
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
    assert_eq!(sender.append_loan(loan, &options()), report(150));
    assert_eq!(sender.written_end(), v(200));
    assert_eq!(connection.reserved(), v(200));
}

#[test]
fn a_loan_with_nothing_or_too_much_put_keeps_nothing() {
    let connection = new_connection(1000);
    let mut sender = test_sender(&connection, 1000);
    let loan = lend(&mut sender, 10);
    assert_eq!(sender.append_loan(loan, &options()), None);
    let mut loan = lend(&mut sender, 10);
    put(&mut loan, 11);
    assert_eq!(sender.append_loan(loan, &options()), None);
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
    assert_eq!(sender.append_loan(loan, &options()), None);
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
    assert_eq!(sender.append_loan(first, &options()), report(10));
    // what is still lent counts against the limit: nothing is left of it
    assert!(matches!(
        sender.lend(NonZeroUsize::MIN).unwrap(),
        LendOutcome::Wait(WriteWait::StreamCredit)
    ));
    assert_eq!(sender.append_loan(second, &options()), report(10));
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
        assert_eq!(sender.append_loan(loan, &options()), report(10));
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
    assert_eq!(sender.append_loan(second, &options()), report(4));
    assert!(sender.is_closing());
    put(&mut first, 7);
    assert_eq!(sender.append_loan(first, &options()), report(7));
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
    sender.take_back_loan(loan);
    assert_eq!(sender.end_state().final_size(), Some(VarInt::ZERO));
    assert_eq!(connection.reserved(), VarInt::ZERO);

    let mut sender = test_sender(&connection, 1000);
    let loan = lend(&mut sender, 10);
    sender.close().unwrap();
    // nothing was put there
    assert_eq!(sender.append_loan(loan, &options()), None);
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
    assert_eq!(sender.append_loan(loan, &options()), None);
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
            assert_eq!(sender.append_loan(loan, &options()), None);
        } else {
            sender.take_back_loan(loan);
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
    assert_eq!(sender.append_loan(loan, &options()), report(10));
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
    assert_eq!(sender.append_loan(loan, &options()), report(4));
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
    assert_eq!(sender.append_loan(loan, &options()), report(10));
    assert_eq!(sender.end_state().final_size(), Some(v(10)));
}
