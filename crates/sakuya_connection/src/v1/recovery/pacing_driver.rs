//! The deadline of the link path's congestion control and pacer.

use core::marker::PhantomData;

use nitori_driver::{
    component::{ArgsOf, Build, Component, ComponentView, EndCause, PartList},
    id::Numbered,
    need::{Clock, Mut, Pos, Ref, View, WakerOf},
    react::{NodeStarted, Reaction, ReactionPoint},
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::list::List0;
use sakuya_link::Link;
use sakuya_recovery_v1::{factory::LendCongestion, pmtu::PmtuPolicy, rtt::RttEstimator};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    kind::{self, ConnectionPriority},
    part::DriverPart,
    share::{LogicalPathKeys, PathKey},
    v1::{
        Choices, DriverConnectionArgs, Part, component_events::CongestionChanged, link::LinkClone,
    },
};

use super::{
    CongestionPartOf, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf,
    congestion_driver::{CongestionNeeds, RecoveryMember, lend_congestion},
    driver::{ConnectionRecoveryFactory, RecoveryCongestion, RecoveryRtt},
    max_datagram_size_in_use,
    pmtu_driver::RecoveryPmtu,
    refill,
};

/// Tracks the armed deadline of a recovery's congestion controller and pacer.
pub struct CongestionTimer<I> {
    armed: Option<Armed<I>>,
}

#[derive(Clone, Copy)]
struct Armed<I> {
    at: I,
    peer_max_udp_payload: Option<usize>,
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct CongestionTimer;

    #[derive(nitori_driver::id::Numbered)]
    pub struct CongestionChanged;

    #[derive(nitori_driver::id::Numbered)]
    pub struct CongestionDeadlineChanged;
}

impl<I> Numbered for CongestionTimer<I> {
    type Number = <number::CongestionTimer as Numbered>::Number;
}

impl Numbered for CongestionChanged {
    type Number = <number::CongestionChanged as Numbered>::Number;
}

impl ReactionPoint for CongestionChanged {
    type Payload<'a> = ();
}

/// The congestion deadline may have changed. The payload is the peer's UDP payload limit, if known.
pub struct CongestionDeadlineChanged;

impl Numbered for CongestionDeadlineChanged {
    type Number = <number::CongestionDeadlineChanged as Numbered>::Number;
}

impl ReactionPoint for CongestionDeadlineChanged {
    type Payload<'a> = Option<usize>;
}

type Ck<T> = <T as ConnectionChoices>::Clock;
type Table<T> = TimerTable<Ck<T>, ConnectionPriority>;
type Factory<T, P> = ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>;
type PartState<T, P> = RecoveryCongestion<CongestionPartOf<T, P>>;
/// The timer registration and congestion state used to read and arm the next deadline.
pub type Update<T, P> = ::nitori_driver::nitori_hetero::List![
    Mut<Table<T>>,
    WakerOf<CongestionTimer<InstantOf<T>>>,
    Ref<Factory<T, P>>,
    Ref<PartState<T, P>>,
    Clock<Ck<T>>,
];
/// The congestion access, RTT, PMTU policy, and underlying link used to refill the pacer.
pub type Refill<T, P> = ::nitori_driver::nitori_hetero::List![
    CongestionNeeds<T, P>,
    Ref<RecoveryRtt<RttOf<T, P>>>,
    Ref<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
    Ref<LinkClone<<T as ConnectionChoices>::Link>>,
];

pub type TimerInputs<T> = nitori_hetero::List![
    Mut<Table<T>>,
    WakerOf<CongestionTimer<InstantOf<T>>>,
    Clock<Ck<T>>
];
/// The wake and refill inputs, with a flag for reporting a change after the timer is rearmed.
pub type PacingWakeNeeds<T, P> = nitori_hetero::List![TimerInputs<T>,Refill<T,P>,Mut<bool>];
/// The selected recovery's congestion timer and the fields borrowed for its pacing wake.
pub type PacingState<T, P> =
    nitori_hetero::List![Mut<CongestionTimer<InstantOf<T>>>,TimerInputs<T>,Refill<T,P>];

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::Recovery<T, P>>
    for CongestionTimer<InstantOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut kind::RecoveryBuildStart<T::Link>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self { armed: None }
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Recovery<T, P>>
    for CongestionTimer<InstantOf<T>>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = PacingWakeNeeds<T, P>;

    fn wake<I: Pos>(view: ComponentView<'_, Self, Self::Needs, I>) {
        let ComponentView {
            state: timer,
            needs: nitori_hetero::list_pat![timer_inputs, refill_inputs, changed],
        } = view;
        let Some(armed) = timer.armed else {
            return;
        };
        let nitori_hetero::list_pat![table, waker, clock] = timer_inputs;
        if table.get(&waker).is_some() {
            return;
        }
        let now = clock.now().max(armed.at);
        let nitori_hetero::list_pat![
            nitori_hetero::list_pat![factory, path, link, mut members],
            rtt,
            pmtu,
            link_value
        ] = refill_inputs;
        let due =
            next_deadline::<T, P>(factory, &path, &link, &members).is_some_and(|at| at <= now);
        if due {
            let size = max_datagram_size_in_use(
                pmtu.policy.conclusion(),
                armed.peer_max_udp_payload,
                link_value.0.max_datagram_size().ok(),
            );
            *changed =
                lend_congestion::<T, P, _>(factory, &path, &link, &mut members, |mut access| {
                    refill(&mut access, now, &rtt.0.estimate(), size)
                });
        }
        timer.set_deadline::<T>(
            table,
            waker,
            next_deadline::<T, P>(factory, &path, &link, &members),
            armed.peer_max_udp_payload,
        );
    }

    fn end<I: Pos>(view: ComponentView<'_, Self, Self::Needs, I>, _: EndCause<'_, ()>) {
        let nitori_hetero::list_pat![nitori_hetero::list_pat![table, waker, _], _, _] = view.needs;
        table.clear(&waker);
    }
}

fn next_deadline<T, P>(
    factory: &Factory<T, P>,
    path: &PathKey<P>,
    link: &LinkIdOf<T>,
    members: &[RecoveryMember<'_, T, P>],
) -> Option<InstantOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    let part = members
        .iter()
        .find(|member| &member.0 == path && &member.1 == link)
        .expect("the selected recovery is in the root's recovery rows");
    factory.0.next_deadline(&part.2.0)
}

fn update<T, P>(
    timer: &mut CongestionTimer<InstantOf<T>>,
    ::nitori_driver::nitori_hetero::list_pat![table, waker, factory, part, _]: View<
        '_,
        Update<T, P>,
        nitori_driver::need::EmptyPos,
    >,
    peer_max_udp_payload: Option<usize>,
) where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    timer.set_deadline::<T>(
        table,
        waker,
        factory.0.next_deadline(&part.0),
        peer_max_udp_payload,
    );
}

impl<I: Copy + 'static> CongestionTimer<I> {
    fn set_deadline<T>(
        &mut self,
        table: &mut Table<T>,
        waker: nitori_driver::need::ComponentWaker,
        at: Option<I>,
        peer_max_udp_payload: Option<usize>,
    ) where
        T: Choices<Clock: crate::clock::MonotonicClock<Instant = I> + 'static>,
    {
        self.armed = at.map(|at| Armed {
            at,
            peer_max_udp_payload,
        });
        if let Some(armed) = self.armed {
            table.set(armed.at, &waker, ConnectionPriority::Timer);
        } else {
            table.clear(&waker);
        }
    }
}

/// Update the pacing timer when recovery starts or the congestion deadline changes.
pub struct RefreshCongestionTimer<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P> Reaction<NodeStarted<kind::Recovery<T, P>>> for RefreshCongestionTimer<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Needs =
        ::nitori_driver::nitori_hetero::List![Mut<CongestionTimer<InstantOf<T>>>, Update<T, P>];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![timer, needs]: View<'_, Self::Needs, I>,
        (): (),
    ) {
        update::<T, P>(timer, needs, None);
    }
}

impl<T, P> Reaction<CongestionDeadlineChanged> for RefreshCongestionTimer<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Needs =
        ::nitori_driver::nitori_hetero::List![Mut<CongestionTimer<InstantOf<T>>>, Update<T, P>];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![timer, needs]: View<'_, Self::Needs, I>,
        peer_max_udp_payload: Option<usize>,
    ) {
        update::<T, P>(timer, needs, peer_max_udp_payload);
    }
}
