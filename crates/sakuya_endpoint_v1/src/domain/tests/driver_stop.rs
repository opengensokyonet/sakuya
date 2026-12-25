//! A binding driver waits for its endpoint in one place, whatever wakes it in
//! between and whatever its waker is told by, and leaves nothing behind.

use core::pin::Pin;

use sakuya_test_support::measure::TwoTableTask;

use super::*;
use crate::{
    binding::{Accepting, BindingStopReason},
    endpoint::EndpointBindingDriver,
};

type Driver = EndpointBindingDriver<TestChoices, MemoryBinding, Accepting>;

fn driver_of(endpoint: &Endpoint<TestChoices>) -> Driver {
    driver_on(endpoint, &MemoryBinding::new())
}

fn driver_on(endpoint: &Endpoint<TestChoices>, binding: &MemoryBinding) -> Driver {
    let (_handle, driver) = endpoint
        .add_accepting_binding(binding.clone(), BindingDeclarations::default())
        .unwrap();
    driver
}

fn receiver() -> ConnectionDatagramReceiver<TestChoices> {
    ConnectionDatagramReceiver::new(64 << 10).unwrap()
}

fn poll(driver: &mut Driver, waker: &Waker) -> Poll<BindingStopReason<BindingEndedError>> {
    Pin::new(driver).poll(&mut Context::from_waker(waker))
}

/// How many places the drivers of `endpoint` take among those that wait for
/// its close.
fn waiting_for_close(endpoint: &Endpoint<TestChoices>) -> usize {
    let domain = endpoint.domain();
    domain.shared.with(|state| state.close_waiters.len())
}

#[test]
fn a_driver_polled_again_is_woken_once_by_the_close() {
    let endpoint = bare_endpoint();
    let mut driver = driver_of(&endpoint);
    let task = TwoTableTask::default();
    for _ in 0..3 {
        assert!(poll(&mut driver, &task.waker()).is_pending());
        assert_eq!(waiting_for_close(&endpoint), 1);
    }
    let polled = task.wakes();
    endpoint.domain().close();
    assert_eq!(task.wakes() - polled, 1);
    assert!(poll(&mut driver, &task.waker()).is_ready());
}

/// The close wakes the task that polled the driver last.
#[test]
fn a_driver_that_changed_its_task_wakes_the_last_one() {
    let endpoint = bare_endpoint();
    let mut driver = driver_of(&endpoint);
    let [before, after] = [TwoTableTask::default(), TwoTableTask::default()];
    assert!(poll(&mut driver, &before.waker()).is_pending());
    assert!(poll(&mut driver, &after.waker()).is_pending());
    let polled = [before.wakes(), after.wakes()];
    endpoint.domain().close();
    assert_eq!([before.wakes(), after.wakes()], [polled[0], polled[1] + 1]);
}

/// Once the endpoint is closed, the driver waits for the last registration.
#[test]
fn a_driver_polled_again_is_woken_once_by_the_last_registration() {
    let endpoint = bare_endpoint();
    let mut driver = driver_of(&endpoint);
    let receiver = receiver();
    let entry = endpoint.domain().register(
        MatchAssociation::InitialDcid(NonEmptyCid::try_from(&[0x83; 8][..]).unwrap()),
        &receiver,
        [VERSION],
    );
    endpoint.domain().close();
    let task = TwoTableTask::default();
    for _ in 0..3 {
        assert!(poll(&mut driver, &task.waker()).is_pending());
    }
    let polled = task.wakes();
    drop(entry);
    assert_eq!(task.wakes() - polled, 1);
    assert!(poll(&mut driver, &task.waker()).is_ready());
}

/// A host may add and drop bindings for as long as the endpoint is open.
#[test]
fn a_dropped_driver_leaves_no_waker_with_the_endpoint() {
    let endpoint = bare_endpoint();
    let mut driver = driver_of(&endpoint);
    let task = TwoTableTask::default();
    assert!(poll(&mut driver, &task.waker()).is_pending());
    assert!(task.wakers() > 0);
    drop(driver);
    assert_eq!(task.wakers(), 0);
    assert_eq!(waiting_for_close(&endpoint), 0);
}

/// The routing index keeps what it was given until its last registration goes.
#[test]
fn a_driver_dropped_after_the_close_lets_go_of_its_task() {
    let endpoint = bare_endpoint();
    let mut driver = driver_of(&endpoint);
    let receiver = receiver();
    let _entry = endpoint.domain().register(
        MatchAssociation::InitialDcid(NonEmptyCid::try_from(&[0x83; 8][..]).unwrap()),
        &receiver,
        [VERSION],
    );
    endpoint.domain().close();
    let task = TwoTableTask::default();
    assert!(poll(&mut driver, &task.waker()).is_pending());
    drop(driver);
    assert_eq!(task.wakers(), 0);
}

/// The registration a driver waited for may be followed by another before the
/// driver is polled again, from another task by then.
#[test]
fn a_driver_waits_again_for_a_registration_made_since_it_was_woken() {
    let endpoint = bare_endpoint();
    let mut driver = driver_of(&endpoint);
    let receiver = receiver();
    let register = |id: u8| {
        let association =
            MatchAssociation::InitialDcid(NonEmptyCid::try_from(&[id; 8][..]).unwrap());
        endpoint
            .domain()
            .register(association, &receiver, [VERSION])
    };
    let first = register(0x83);
    endpoint.domain().close();
    let [before, after] = [TwoTableTask::default(), TwoTableTask::default()];
    assert!(poll(&mut driver, &before.waker()).is_pending());
    drop(first);
    let second = register(0x84);
    assert!(poll(&mut driver, &after.waker()).is_pending());
    let polled = [before.wakes(), after.wakes()];
    drop(second);
    assert_eq!([before.wakes(), after.wakes()], [polled[0], polled[1] + 1]);
    assert!(poll(&mut driver, &after.waker()).is_ready());
}

/// One binding may be added again while its earlier driver is still there.
#[test]
fn a_driver_that_ends_leaves_the_wait_of_another_of_its_binding() {
    let endpoint = bare_endpoint();
    let binding = MemoryBinding::new();
    let [mut first, mut second] = [(); 2].map(|()| driver_on(&endpoint, &binding));
    let tasks = [TwoTableTask::default(), TwoTableTask::default()];
    assert!(poll(&mut first, &tasks[0].waker()).is_pending());
    assert!(poll(&mut second, &tasks[1].waker()).is_pending());
    drop(second);
    assert_eq!(waiting_for_close(&endpoint), 1);
    let polled = tasks[0].wakes();
    endpoint.domain().close();
    assert_eq!(tasks[0].wakes() - polled, 1);
}

#[test]
fn a_driver_whose_binding_ended_waits_for_the_close_no_more() {
    let endpoint = bare_endpoint();
    let binding = MemoryBinding::new();
    let mut driver = driver_on(&endpoint, &binding);
    let task = TwoTableTask::default();
    assert!(poll(&mut driver, &task.waker()).is_pending());
    binding.end();
    assert!(poll(&mut driver, &task.waker()).is_ready());
    assert_eq!(waiting_for_close(&endpoint), 0);
}

/// The handle of a binding, and its links, may outlive the driver.
#[test]
fn a_driver_that_ended_leaves_no_waker_with_the_handle() {
    let endpoint = bare_endpoint();
    let (handle, mut driver) = endpoint
        .add_accepting_binding(MemoryBinding::new(), BindingDeclarations::default())
        .unwrap();
    let task = TwoTableTask::default();
    assert!(poll(&mut driver, &task.waker()).is_pending());
    drop(driver);
    assert_eq!(task.wakers(), 0);
    drop(handle);
}
