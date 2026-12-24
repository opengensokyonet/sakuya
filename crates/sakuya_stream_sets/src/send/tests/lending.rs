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
    refuses_after(|sender| sender.close().unwrap());
    refuses_after(|sender| sender.reset(CODE).unwrap());
    refuses_after(|sender| sender.on_layer_ended(LayerEnd::ConnectionClosed(close_reason())));
}

#[test]
fn a_write_limit_that_narrowed_meanwhile_is_not_crossed() {
    let connection = new_connection(1000);
    let mut sender = scripted_sender(&connection, 1000, narrow_on_stop_sending(5));
    let mut loan = lend(&mut sender, 10);
    put(&mut loan, 10);
    sender.on_stop_sending(CODE);
    assert_eq!(sender.append_loan(loan, &options()), None);
    let mut loan = lend(&mut sender, 10);
    assert_eq!(loan.granted().get(), 5);
    put(&mut loan, 5);
    assert_eq!(sender.append_loan(loan, &options()), report(5));
    let error = sender.lend(NonZeroUsize::MIN).unwrap_err();
    assert!(matches!(error, WriteError::WriteLimitReached { .. }));
}
