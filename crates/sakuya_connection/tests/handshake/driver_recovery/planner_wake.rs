//! Timer changes wake the planner on the Recovery's own link path.

use nitori_driver::driver::ViewField;
use sakuya_connection::v1::driver_declarations as decl;

use std::{future::poll_fn, task::Poll};

use super::{
    views::{LinkPathView, RecoveryView},
    *,
};
use v1::sending::planned_batch::filling_ended;

fn link_path(link: &TestLinkId) -> KeyAddress<Root, LinkNode> {
    KeyAddress::<Root, Root>::below::<Path, _, _>(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
    )
}

fn wait_for_planner(driver: &mut Driver<DriverChoices>, link: &TestLinkId) -> Outer {
    let sender = Outer::new();
    let at = link_path(link);
    let mut filling = poll_fn(|cx| {
        Poll::Ready(
            driver
                .operate(&at, |view: LinkPathView<'_>| {
                    let planner = ViewField::<
                        decl::DriverLinkPathPlannerOf<RecordingChoices, ProtocolParts>,
                    >::into_field(view);

                    filling_ended::<RecordingChoices, ProtocolParts>(planner, false, true, cx)
                })
                .unwrap()
                .expect("the link path exists"),
        )
    });
    assert_eq!(sender.poll(&mut filling), Poll::Ready(false));
    assert_eq!(sender.wakes(), 0);
    sender
}

#[test]
fn a_pmtu_deadline_wakes_its_link_path_planner() {
    let RecoveryFactoryFixture {
        mut driver,
        routing: _routing,
        events,
        first,
        second,
    } = recovery_factory_fixture();
    add_recovery_layers(&mut driver, [(&second, None)]);

    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    let target = wait_for_planner(&mut driver, &second);
    let other = wait_for_planner(&mut driver, &first);
    events.borrow_mut().clear();

    advance_to(ms(40));
    assert!(outer.poll(&mut driver).is_pending());

    assert_eq!(
        events.borrow().as_slice(),
        &[FactoryEvent::PmtuDeadline {
            link: second,
            at: ms(40),
        }]
    );
    assert_eq!(target.wakes(), 1);
    assert_eq!(other.wakes(), 0);
}

#[test]
fn a_pacing_refill_wakes_its_link_path_planner() {
    let RecoveryFactoryFixture {
        mut driver,
        routing: _routing,
        events,
        first,
        second,
    } = recovery_factory_fixture();
    // The factory starts the second Recovery with a drained pacer.
    add_recovery_layers(&mut driver, [(&first, None), (&second, Some(ms(32)))]);
    let recovery = KeyAddress::<Root, Root>::below::<Path, _, _>(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::below::<LinkNode, _, _>(
            second.clone(),
            KeyAddress::<LinkNode, LinkNode>::child::<RecoveryNode, _>(()),
        ),
    );
    let pacing_deadline = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate(&recovery, |view: RecoveryView<'_>| {
                let waker = ViewField::<decl::CongestionTimer<Duration>>::waker(&view);
                ViewField::<decl::TimerTable<TestClock, ConnectionPriority>>::field(&view)
                    .get(&waker)
            })
            .unwrap()
            .expect("the recovery exists")
    };

    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    let release = pacing_deadline(&mut driver).expect("the drained pacer has a release");
    assert!(Duration::ZERO < release && release < ms(40));
    let target = wait_for_planner(&mut driver, &second);
    let other = wait_for_planner(&mut driver, &first);
    events.borrow_mut().clear();

    advance_to(release);
    assert!(outer.poll(&mut driver).is_pending());

    assert_eq!(
        events.borrow().as_slice(),
        &[FactoryEvent::CongestionLent {
            at: release,
            peers: vec![first],
        }]
    );
    assert_eq!(pacing_deadline(&mut driver), None);
    assert_eq!(target.wakes(), 1);
    assert_eq!(other.wakes(), 0);
}
