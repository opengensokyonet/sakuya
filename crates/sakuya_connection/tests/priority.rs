//! The connection's wake order and a timer wake queued before packet receipt.
#![feature(impl_trait_in_assoc_type)]

use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
    time::Duration,
};

use nitori_clock::MonotonicClock;
use nitori_driver::{
    component::{ArgsOf, Build, Component, ComponentView, Part, PartList},
    composition,
    driver::Driver,
    export_needs,
    id::Numbered,
    need::{Clock, Mut, Pos, View, WakerOf, Wakes},
    part,
    structure::{KeyAddress, NodeKind},
};
use nitori_hetero::{List, list, list_pat};
use sakuya_connection::kind::ConnectionPriority::{self, Normal, Receive, Timer};

const FIRST: Duration = Duration::from_secs(1);
const RESET: Duration = Duration::from_secs(2);

#[derive(Clone, Default)]
struct TestClock(Arc<Mutex<ClockState>>);

#[derive(Default)]
struct ClockState {
    now: Duration,
    waiting: Option<Waker>,
}

impl TestClock {
    fn advance(&self, now: Duration) {
        let waker = {
            let mut state = self.0.lock().unwrap();
            state.now = now;
            state.waiting.take().expect("the timer call is sleeping")
        };
        waker.wake();
    }
}

struct Sleep {
    clock: TestClock,
    at: Duration,
}

impl Future for Sleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut state = self.clock.0.lock().unwrap();
        if state.now >= self.at {
            return Poll::Ready(());
        }
        state.waiting = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl MonotonicClock for TestClock {
    type Instant = Duration;
    type Sleep = Sleep;

    fn now(&self) -> Duration {
        self.0.lock().unwrap().now
    }

    fn checked_add(&self, at: Duration, by: Duration) -> Option<Duration> {
        at.checked_add(by)
    }

    fn sleep_until(&self, at: Duration) -> Sleep {
        Sleep {
            clock: self.clone(),
            at,
        }
    }

    fn timer_granularity(&self) -> Duration {
        Duration::ZERO
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Received,
    Ordinary,
    Timeout,
    StillWaiting(Duration),
}

#[derive(Numbered)]
struct Root;
impl NodeKind for Root {
    type Children = List![];
}

#[derive(Numbered)]
struct Work {
    events: Vec<Event>,
    deadline: Duration,
    reset_to: Option<Duration>,
}

#[export_needs]
impl<L: PartList<L>> Build<TestPart, L, Root> for Work {
    fn build<P: Pos>(
        _: &mut (),
        reset_to: &Option<Duration>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        Self {
            events: Vec::new(),
            deadline: FIRST,
            reset_to: *reset_to,
        }
    }
}

#[export_needs]
impl<L: PartList<L>> Component<TestPart, L, Root> for Work {
    fn wake<P: Pos>(ComponentView { state: work, .. }: ComponentView<'_, Self, Self::Needs, P>) {
        work.events.push(Event::Ordinary);
    }
}

#[derive(Numbered)]
struct ReceivePacket;
#[export_needs]
impl<L: PartList<L>> Build<TestPart, L, Root> for ReceivePacket {
    fn build<P: Pos>(
        _: &mut (),
        _: &Option<Duration>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        Self
    }
}

#[export_needs]
impl<L: PartList<L>> Component<TestPart, L, Root> for ReceivePacket {
    // Match the timer part's registration, including its generic punctuation.
    #[rustfmt::skip]
    type Needs = List![
        Mut<Work>,
        Mut<
            nitori_driver_timer::TimerTable<
                nitori_driver::call::ClockOf<Q>,
                nitori_driver::call::PriorityOf<Q>
            >,
        >,
        WakerOf<Alarm>,
    ];

    fn wake<P: Pos>(
        ComponentView {
            needs: list_pat![work, table, alarm],
            ..
        }: ComponentView<'_, Self, Self::Needs, P>,
    ) {
        work.events.push(Event::Received);
        if let Some(at) = work.reset_to.take() {
            assert_eq!(table.get(&alarm), None, "the old timer must have fired");
            work.deadline = at;
            table.set(at, &alarm, Timer);
        }
    }
}

#[derive(Numbered)]
struct Alarm;
#[export_needs]
impl<L: PartList<L>> Build<TestPart, L, Root> for Alarm {
    fn build<P: Pos>(
        _: &mut (),
        _: &Option<Duration>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        Self
    }
}

#[export_needs]
impl<L: PartList<L>> Component<TestPart, L, Root> for Alarm {
    type Needs = List![Mut<Work>, Clock<TestClock>];

    fn wake<P: Pos>(
        ComponentView {
            needs: list_pat![work, clock],
            ..
        }: ComponentView<'_, Self, Self::Needs, P>,
    ) {
        let event = if clock.now() >= work.deadline {
            Event::Timeout
        } else {
            Event::StillWaiting(work.deadline)
        };
        work.events.push(event);
    }
}

#[derive(Numbered)]
struct TestPart;
part! {
    impl<L> Part<L> for TestPart {
        type Args = Option<Duration>;
        components [Root: [Work, ReceivePacket, Alarm]];
    }
}

struct Q;
composition! {
    impl for Q: Root, TestClock, ConnectionPriority;
    parts [TestPart, nitori_driver_timer::Part<Q>];
    views { RootView for Root; }
    scoped {
        take_events [TakeEvents] on [Root] needs [Mut<Work>];
        arm_alarm [ArmAlarm] on [Root] needs [
            List![
                Mut<
                    nitori_driver_timer::TimerTable<
                        nitori_driver::call::ClockOf<Q>,
                        nitori_driver::call::PriorityOf<Q>
                    >
                >,
                WakerOf<Alarm>,
            ]
        ];
        wake_work_and_receive [WakeWorkAndReceive] on [Root] needs [
            List![Wakes<ConnectionPriority>, WakerOf<Work>, WakerOf<ReceivePacket>]
        ];
        wake_alarm_and_receive [WakeAlarmAndReceive] on [Root] needs [
            List![
                Mut<
                    nitori_driver_timer::TimerTable<
                        nitori_driver::call::ClockOf<Q>,
                        nitori_driver::call::PriorityOf<Q>
                    >
                >,
                Wakes<ConnectionPriority>,
                WakerOf<Alarm>,
                WakerOf<ReceivePacket>,
            ]
        ];
    }
}

fn poll(driver: &mut Driver<Q>) {
    assert_eq!(
        Pin::new(driver).poll(&mut Context::from_waker(Waker::noop())),
        Poll::Pending
    );
}

fn events(driver: &mut Driver<Q>) -> Vec<Event> {
    driver
        .operate_named()
        .take_events(&KeyAddress::here(), |work| std::mem::take(&mut work.events))
        .unwrap()
        .unwrap()
}

#[test]
fn receive_runs_before_due_timers_and_ordinary_work() {
    let clock = TestClock::default();
    let mut driver = Driver::<Q>::new(clock.clone(), (), list![None, ()], Normal);
    driver
        .operate_named()
        .arm_alarm(&KeyAddress::here(), |list_pat![timers, alarm]| {
            timers.set(FIRST, &alarm, Timer);
        })
        .unwrap()
        .unwrap();
    poll(&mut driver);

    clock.advance(FIRST);
    driver
        .operate_named()
        .wake_work_and_receive(&KeyAddress::here(), |list_pat![wakes, work, receive]| {
            wakes.wake(&work, Normal);
            wakes.wake(&receive, Receive);
        })
        .unwrap()
        .unwrap();
    poll(&mut driver);
    assert_eq!(
        events(&mut driver),
        [Event::Received, Event::Timeout, Event::Ordinary]
    );
}

#[test]
fn an_already_queued_timer_wake_checks_the_reset_deadline() {
    let clock = TestClock::default();
    let mut driver = Driver::<Q>::new(clock.clone(), (), list![Some(RESET), ()], Normal);
    driver
        .operate_named()
        .arm_alarm(&KeyAddress::here(), |list_pat![timers, alarm]| {
            timers.set(FIRST, &alarm, Timer);
        })
        .unwrap()
        .unwrap();
    poll(&mut driver);

    clock.advance(FIRST);
    driver
        .operate_named()
        .wake_alarm_and_receive(
            &KeyAddress::here(),
            |list_pat![timers, wakes, alarm, receive]| {
                // A fired timer has left the table and queued a wake.
                timers.clear(&alarm);
                wakes.wake(&alarm, Timer);
                wakes.wake(&receive, Receive);
            },
        )
        .unwrap()
        .unwrap();
    poll(&mut driver);
    assert_eq!(
        events(&mut driver),
        [Event::Received, Event::StillWaiting(RESET)]
    );

    clock.advance(RESET);
    poll(&mut driver);
    assert_eq!(events(&mut driver), [Event::Timeout]);
}
