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
    component::{ArgsOf, Component, ComponentView, Part, PartList},
    composition,
    driver::Driver,
    frunk_core::{HList, hlist, hlist::HNil, hlist_pat},
    id::Numbered,
    need::{Clock, Mut, Pos, View, WakerOf, Wakes},
    structure::{KeyAddress, NodeKind, Share},
};
use nitori_driver_timer::TimerTable;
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
    type Children = HNil;
}

#[derive(Numbered)]
struct Work {
    events: Vec<Event>,
    deadline: Duration,
    reset_to: Option<Duration>,
}

impl<L: PartList<L>> nitori_driver::component::Build<TestPart, L, Root> for Work {
    fn build<P: Pos>(
        _: &mut (),
        reset_to: &Option<Duration>,
        _: &ArgsOf<L>,
        _: View<'_, HNil, P>,
    ) -> Self {
        Self {
            events: Vec::new(),
            deadline: FIRST,
            reset_to: *reset_to,
        }
    }
}

impl<L: PartList<L>> Component<TestPart, L, Root> for Work {
    fn wake<P: Pos>(view: ComponentView<'_, Self, HNil, P>) {
        let hlist_pat![work] = view;
        work.events.push(Event::Ordinary);
    }
}

type Table = TimerTable<TestClock, ConnectionPriority>;

#[derive(Numbered)]
struct ReceivePacket;
impl<L: PartList<L>> nitori_driver::component::Build<TestPart, L, Root> for ReceivePacket {
    fn build<P: Pos>(
        _: &mut (),
        _: &Option<Duration>,
        _: &ArgsOf<L>,
        _: View<'_, HNil, P>,
    ) -> Self {
        Self
    }
}

impl<L: PartList<L>> Component<TestPart, L, Root> for ReceivePacket {
    type Needs = HList![Mut<Work>, Mut<Table>, WakerOf<Alarm>];

    fn wake<P: Pos>(view: ComponentView<'_, Self, Self::Needs, P>) {
        let hlist_pat![_, work, table, alarm] = view;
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
impl<L: PartList<L>> nitori_driver::component::Build<TestPart, L, Root> for Alarm {
    fn build<P: Pos>(
        _: &mut (),
        _: &Option<Duration>,
        _: &ArgsOf<L>,
        _: View<'_, HNil, P>,
    ) -> Self {
        Self
    }
}

impl<L: PartList<L>> Component<TestPart, L, Root> for Alarm {
    type Needs = HList![Mut<Work>, Clock<TestClock>];

    fn wake<P: Pos>(view: ComponentView<'_, Self, Self::Needs, P>) {
        let hlist_pat![_, work, clock] = view;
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
impl<L> Part<L> for TestPart {
    type Args = Option<Duration>;
    type Shares = HList![Share<Root, HList![Work, ReceivePacket, Alarm]>];
}

struct Q;
composition!(impl for Q: Root, HList![TestPart, nitori_driver_timer::Part<Q>], TestClock, ConnectionPriority);

fn poll(driver: &mut Driver<Q>) {
    assert_eq!(
        Pin::new(driver).poll(&mut Context::from_waker(Waker::noop())),
        Poll::Pending
    );
}

fn events(driver: &mut Driver<Q>) -> Vec<Event> {
    driver
        .operate::<Root, HList![Mut<Work>], _, _, _>(&KeyAddress::here(), |hlist_pat![work]| {
            std::mem::take(&mut work.events)
        })
        .unwrap()
        .unwrap()
}

#[test]
fn receive_runs_before_due_timers_and_ordinary_work() {
    let clock = TestClock::default();
    let mut driver = Driver::<Q>::new(clock.clone(), (), hlist![None, ()], Normal);
    type Arm = HList![Mut<Table>, WakerOf<Alarm>];
    driver
        .operate::<Root, Arm, _, _, _>(&KeyAddress::here(), |hlist_pat![table, alarm]| {
            table.set(FIRST, &alarm, Timer);
        })
        .unwrap()
        .unwrap();
    poll(&mut driver);

    clock.advance(FIRST);
    type Wake = HList![
        Wakes<ConnectionPriority>,
        WakerOf<Work>,
        WakerOf<ReceivePacket>
    ];
    driver
        .operate::<Root, Wake, _, _, _>(&KeyAddress::here(), |hlist_pat![wakes, work, receive]| {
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
    let mut driver = Driver::<Q>::new(clock.clone(), (), hlist![Some(RESET), ()], Normal);
    type Arm = HList![Mut<Table>, WakerOf<Alarm>];
    driver
        .operate::<Root, Arm, _, _, _>(&KeyAddress::here(), |hlist_pat![table, alarm]| {
            table.set(FIRST, &alarm, Timer);
        })
        .unwrap()
        .unwrap();
    poll(&mut driver);

    clock.advance(FIRST);
    type Wake = HList![
        Mut<Table>,
        Wakes<ConnectionPriority>,
        WakerOf<Alarm>,
        WakerOf<ReceivePacket>
    ];
    driver
        .operate::<Root, Wake, _, _, _>(
            &KeyAddress::here(),
            |hlist_pat![table, wakes, alarm, receive]| {
                // A fired timer has left the table and queued a wake.
                table.clear(&alarm);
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
