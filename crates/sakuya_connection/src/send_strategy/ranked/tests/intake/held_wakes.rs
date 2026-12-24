//! The wakes put off while a hold of the intake lives.

use std::panic::{AssertUnwindSafe, catch_unwind};

use super::*;

/// The planner of another active link path, as wide as the first one's.
fn second_link_path(core: &mut Core) -> Planner {
    let mut planner = core.add_link_path(2, LinkPathRoleKind::Active);
    let _ = planner.observe(limits(12_000));
    let _ = planner.observe(PacketOverheads {
        one_rtt: Some(30),
        ..PacketOverheads::default()
    });
    planner
}

/// Each change of the content the driver waits for is told once the hold goes.
#[test]
fn a_hold_puts_off_what_publishing_and_its_tickets_wake() {
    let (mut core, mut planner, handle) = setup(100);
    let (count, waker) = waker();

    assert_eq!(all(&mut planner, &mut core, &waker), None);
    let hold = handle.hold_wakes();
    let mut ticket = publish(&handle, data(1, 3));
    assert_eq!(wakes(&count), 0, "put off");
    drop(hold);
    assert_eq!(wakes(&count), 1);

    ticket.resize(lengths(500));
    assert_eq!(all(&mut planner, &mut core, &waker), None);
    let hold = handle.hold_wakes();
    ticket.resize(lengths(10));
    assert_eq!(wakes(&count), 1, "put off");
    drop(hold);
    assert_eq!(wakes(&count), 2);

    let withdrawing: [fn(CellIntentTicket<()>); 2] = [
        |ticket| {
            let _ = ticket.withdraw();
        },
        drop,
    ];
    for withdraw in withdrawing {
        ticket.resize(lengths(500));
        assert_eq!(all(&mut planner, &mut core, &waker), None);
        let before = wakes(&count);
        let hold = handle.hold_wakes();
        withdraw(ticket);
        assert_eq!(wakes(&count), before, "put off");
        drop(hold);
        assert_eq!(wakes(&count), before + 1);
        ticket = publish(&handle, data(1, 3));
    }
}

/// A component that knows an intake only by its trait puts the wakes off
/// through the handle it takes.
#[test]
fn the_handle_of_any_intake_puts_wakes_off() {
    fn publish_held<K, Idx>(
        intake: &K,
        held: impl FnOnce(),
    ) -> <K as PublishOutcome<TestIntent, AnyActiveLinkPath>>::Outcome
    where
        K: SendIntentIntake<AnyActiveLinkPath>
            + SharedPublishTo<TestIntent, AnyActiveLinkPath, Idx>,
    {
        let handle = intake.handle::<TestIntent, Idx>();
        let _hold = handle.hold_wakes();
        let ticket = handle.publish_to(data(1, 3), AnyActiveLinkPath);
        held();
        ticket
    }

    let (mut core, mut planner, _handle) = setup(12_000);
    let (count, waker) = waker();
    assert_eq!(all(&mut planner, &mut core, &waker), None);
    let _ticket = publish_held(&core.intake(), || assert_eq!(wakes(&count), 0, "put off"));
    assert_eq!(wakes(&count), 1);
}

#[test]
fn a_hold_nothing_was_put_off_for_wakes_nobody() {
    let (mut core, mut planner, handle) = setup(100);
    let (count, waker) = waker();
    assert_eq!(all(&mut planner, &mut core, &waker), None);
    drop(handle.hold_wakes());
    assert_eq!(wakes(&count), 0);
    // and without one, what is published wakes at once
    let _ticket = publish(&handle, data(1, 3));
    assert_eq!(wakes(&count), 1);
}

#[test]
fn the_first_of_several_holds_to_go_wakes_and_the_others_go_on_holding() {
    let (mut core, mut planner, handle) = setup(12_000);
    let (count, waker) = waker();
    assert_eq!(all(&mut planner, &mut core, &waker), None);
    let first = handle.hold_wakes();
    let second = handle.hold_wakes();
    let ticket = publish(&handle, data(1, 3));
    drop(second);
    assert_eq!(wakes(&count), 1, "it does not wait for the other hold");

    drop(ticket);
    assert_eq!(all(&mut planner, &mut core, &waker), None);
    let _ticket = publish(&handle, data(2, 3));
    assert_eq!(wakes(&count), 1, "the other hold still puts off");
    drop(first);
    assert_eq!(wakes(&count), 2);
}

/// The driver waits with one waker for all its link paths.
#[test]
fn a_waker_put_off_for_two_link_paths_is_woken_once() {
    let (mut core, mut first, handle) = setup(12_000);
    let mut second = second_link_path(&mut core);
    let (count, waker) = waker();
    assert_eq!(all(&mut first, &mut core, &waker), None);
    assert_eq!(all(&mut second, &mut core, &waker), None);
    let hold = handle.hold_wakes();
    let _ticket = publish(&handle, data(1, 3));
    drop(hold);
    assert_eq!(wakes(&count), 1);
}

#[test]
fn a_hold_dropped_by_a_panic_wakes() {
    let (mut core, mut planner, handle) = setup(12_000);
    let (count, waker) = waker();
    assert_eq!(all(&mut planner, &mut core, &waker), None);
    let mut ticket = None;
    catch_unwind(AssertUnwindSafe(|| {
        let _hold = handle.hold_wakes();
        ticket = Some(publish(&handle, data(1, 3)));
        panic!("the component panics");
    }))
    .expect_err("it panics");
    assert_eq!(wakes(&count), 1);
}

/// A leaked hold goes on putting wakes off, until another one is dropped.
#[test]
fn what_a_leaked_hold_puts_off_the_next_hold_wakes() {
    let (mut core, mut planner, handle) = setup(12_000);
    let (count, waker) = waker();
    assert_eq!(all(&mut planner, &mut core, &waker), None);
    core::mem::forget(handle.hold_wakes());
    let _ticket = publish(&handle, data(1, 3));
    assert_eq!(wakes(&count), 0);
    drop(handle.hold_wakes());
    assert_eq!(wakes(&count), 1);
}
