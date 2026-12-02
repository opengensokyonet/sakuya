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
    __migration_composition as composition,
    call::{NoNeeds, PartsOf},
    component::{ArgsOf, Build, Component, ComponentView, Part, PartList, part_args},
    driver::Driver,
    id::Numbered,
    need::{Clock, ComponentWaker, EmptyPos, LentClock, Mut, Pos, View, WakerOf},
    structure::{KeyAddress, NodeKind, Share},
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::{List, list, list::List0, list_pat};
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
    type Children = List0;
}

#[derive(Numbered)]
struct Work {
    events: Vec<Event>,
    deadline: Duration,
    reset_to: Option<Duration>,
}

impl<L: PartList<L>> Build<TestPart, L, Root> for Work {
    type BuildNeeds = List0;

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

impl<L: PartList<L>> Component<TestPart, L, Root> for Work {
    type Needs = List0;

    fn wake<P: Pos>(ComponentView { state: work, .. }: ComponentView<'_, Self, Self::Needs, P>) {
        work.events.push(Event::Ordinary);
    }
}

type Table = TimerTable<TestClock, ConnectionPriority>;

#[derive(Numbered)]
struct ReceivePacket;
impl<L: PartList<L>> Build<TestPart, L, Root> for ReceivePacket {
    type BuildNeeds = List0;

    fn build<P: Pos>(
        _: &mut (),
        _: &Option<Duration>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        Self
    }
}

type ReceiveNeeds = List![Mut<Work>, Mut<Table>, WakerOf<Alarm>];

impl<L: PartList<L>> Component<TestPart, L, Root> for ReceivePacket {
    type Needs = ReceiveNeeds;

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
impl<L: PartList<L>> Build<TestPart, L, Root> for Alarm {
    type BuildNeeds = List0;

    fn build<P: Pos>(
        _: &mut (),
        _: &Option<Duration>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        Self
    }
}

type AlarmNeeds = List![Mut<Work>, Clock<TestClock>];

impl<L: PartList<L>> Component<TestPart, L, Root> for Alarm {
    type Needs = AlarmNeeds;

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
impl<L> Part<L> for TestPart {
    type Args = Option<Duration>;
    type Shares = List![Share<Root, List![Work, ReceivePacket, Alarm]>];
}

macro_rules! test_share {
    ([$($callback:tt)+] ($($state:tt)*) ()) => {
        $($callback)+! { $($state)* => [work: Work, receive: ReceivePacket, alarm: Alarm] }
    };
    (operations [$($callback:tt)+] ($($state:tt)*) ()) => {
        $($callback)+! {
            $($state)* => [
                build root [BuildRoot] on [Root] {
                    |start, args| {
                        let own = part_args::<TestPart, PartsOf<Q>>(args).unwrap();
                        let work = <Work as Build<TestPart, PartsOf<Q>, Root>>::build::<EmptyPos>(
                            start, own, args, List0,
                        );
                        let receive = <ReceivePacket as Build<TestPart, PartsOf<Q>, Root>>::build::<EmptyPos>(
                            start, own, args, List0,
                        );
                        let alarm = <Alarm as Build<TestPart, PartsOf<Q>, Root>>::build::<EmptyPos>(
                            start, own, args, List0,
                        );
                        RootStorage::from_fields(work, receive, alarm, Table::new())
                    }
                }
                component [WorkPlan] [WorkLoan] owner [TestPart] state [Work]
                    on [Root] from [RootView<'a>] output [list] {
                        lend WorkFields { mut work: Work }
                    }
                component [ReceivePlan] [ReceiveLoan] owner [TestPart] state [ReceivePacket]
                    on [Root] from [RootView<'a>] output [list] {
                        lend ReceiveFields {
                            mut receive: ReceivePacket,
                            mut work: Work,
                            mut timers: Table,
                            copy wakers.alarm as alarm: ComponentWaker,
                        }
                    }
                component [AlarmPlan] [AlarmLoan] owner [TestPart] state [Alarm]
                    on [Root] from [RootView<'a>] output [list] {
                        lend AlarmFields {
                            mut alarm: Alarm,
                            mut work: Work,
                            ref clock: LentClock<TestClock>,
                        }
                    }
                component [TimerPlan] [TimerLoan] owner [nitori_driver_timer::Part<Q>] state [Table]
                    on [Root] from [RootView<'a>] output [list] {
                        lend TimerFields { mut timers: Table }
                    }
            ]
        }
    };
}

struct Q;
composition! {
    impl for Q: Root, List![TestPart, nitori_driver_timer::Part<Q>], TestClock, ConnectionPriority;
    root_view RootView, RootWakers from RootStorage {
        [test_share](),
        [nitori_driver_timer::__migration_timer_root_view](Q),
    }
    operations RootOperations { [test_share](), [nitori_driver_timer::__migration_timer_operations](Q) }
    component_rows RootRows {
        RootStorage for [Root] { [test_share](), [nitori_driver_timer::__migration_timer_root_view](Q) }
    }
    kind_tables RootPack, RootTables {
        root: Root [(), ()] handler [NoNeeds] components [WorkPlan, ReceivePlan, AlarmPlan, TimerPlan],
    }
    root_build [BuildRoot]
}

fn poll(driver: &mut Driver<Q>) {
    assert_eq!(
        Pin::new(driver).poll(&mut Context::from_waker(Waker::noop())),
        Poll::Pending
    );
}

fn events(driver: &mut Driver<Q>) -> Vec<Event> {
    driver
        .operate(&KeyAddress::here(), |RootView { work, .. }| {
            std::mem::take(&mut work.events)
        })
        .unwrap()
        .unwrap()
}

#[test]
fn receive_runs_before_due_timers_and_ordinary_work() {
    let clock = TestClock::default();
    let mut driver = Driver::<Q>::new(clock.clone(), (), list![None, ()], Normal);
    driver
        .operate(
            &KeyAddress::here(),
            |RootView { timers, wakers, .. }| {
                timers.set(FIRST, &wakers.alarm, Timer);
            },
        )
        .unwrap()
        .unwrap();
    poll(&mut driver);

    clock.advance(FIRST);
    driver
        .operate(&KeyAddress::here(), |RootView { wakes, wakers, .. }| {
            wakes.wake(&wakers.work, Normal);
            wakes.wake(&wakers.receive, Receive);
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
        .operate(
            &KeyAddress::here(),
            |RootView { timers, wakers, .. }| {
                timers.set(FIRST, &wakers.alarm, Timer);
            },
        )
        .unwrap()
        .unwrap();
    poll(&mut driver);

    clock.advance(FIRST);
    driver
        .operate(
            &KeyAddress::here(),
            |RootView {
                 timers,
                 wakes,
                 wakers,
                 ..
             }| {
                // A fired timer has left the table and queued a wake.
                timers.clear(&wakers.alarm);
                wakes.wake(&wakers.alarm, Timer);
                wakes.wake(&wakers.receive, Receive);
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
