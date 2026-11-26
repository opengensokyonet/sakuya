//! Schedule the earliest pending time threshold in the recovery layer.

use core::marker::PhantomData;

use frunk_core::{HList, hlist::HNil, hlist_pat};
use nitori_driver::{
    component::{ArgsOf, Build, Component, ComponentView, EndCause, PartList},
    id::Numbered,
    need::{Cap, Clock, EmptyPos, Mut, Plus, Pos, Ref, View, WakerOf},
    react::{Reaction, ReactionPoint},
};
use nitori_driver_timer::TimerTable;
use sakuya_recovery_v1::factory::LendCongestion;

use crate::{
    clock::{ConnectionChoices, InstantOf},
    kind::{self, ConnectionPriority},
    part::DriverPart,
    share::LogicalPathKeys,
    v1::{
        Choices, DriverConnectionArgs, Part,
        pto::driver::ProbeTimeoutInputsChanged,
        recovery::{
            CongestionPartOf, OthersOf, RecoveryFactoryOf,
            timeout_driver::{LossExpiry, LossTimeExpired, RecoveryPeerLimits},
        },
    },
};

use super::driver::RecoveryLossDetection;

pub struct LossTimer<I> {
    armed: Option<Armed<I>>,
}

#[derive(Clone, Copy)]
struct Armed<I> {
    at: I,
    peer: RecoveryPeerLimits,
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct LossTimer;
    #[derive(nitori_driver::id::Numbered)]
    pub struct LossTimeChanged;
}

impl<I> Numbered for LossTimer<I> {
    type Number = <number::LossTimer as Numbered>::Number;
}

pub struct LossTimeChanged;

impl Numbered for LossTimeChanged {
    type Number = <number::LossTimeChanged as Numbered>::Number;
}

impl ReactionPoint for LossTimeChanged {
    type Payload<'a> = RecoveryPeerLimits;
}

type ClockOf<T> = <T as ConnectionChoices>::Clock;
type Table<T> = TimerTable<ClockOf<T>, ConnectionPriority>;
type Update<T, P> = HList![
    Mut<Table<T>>,
    WakerOf<LossTimer<InstantOf<T>>>,
    Clock<ClockOf<T>>,
    Ref<RecoveryLossDetection<T, P>>
];
type Expire<T> = Cap<LossTimeExpired<InstantOf<T>>>;

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::Recovery<T, P>> for LossTimer<InstantOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut kind::RecoveryStart,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, HNil, I>,
    ) -> Self {
        Self { armed: None }
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Recovery<T, P>> for LossTimer<InstantOf<T>>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Needs = Plus<HList![Update<T, P>, Expire<T>, Cap<ProbeTimeoutInputsChanged>]>;

    fn wake<I: Pos>(view: ComponentView<'_, Self, Self::Needs, I>) {
        let frunk_core::hlist::HCons {
            head: timer,
            tail: mut needs,
        } = view;
        let Some(armed) = timer.armed else {
            return;
        };
        let due = {
            let hlist_pat![table, waker, clock, losses] = needs.take::<Update<T, P>, _>();
            if table.get(&waker).is_some() {
                return;
            }
            let at = clock.now().max(armed.at);
            deadline::<T, P>(losses)
                .filter(|due| *due <= at)
                .map(|_| at)
        };
        if let Some(at) = due {
            needs.take::<Expire<T>, _>().fire(LossExpiry {
                at,
                peer: armed.peer,
            });
            needs
                .take::<Cap<ProbeTimeoutInputsChanged>, _>()
                .fire(armed.peer);
        }
        update::<T, P>(timer, needs.take::<Update<T, P>, _>(), armed.peer);
    }

    fn end<I: Pos>(view: ComponentView<'_, Self, Self::Needs, I>, _: EndCause<'_, ()>) {
        let frunk_core::hlist::HCons {
            tail: mut needs, ..
        } = view;
        let hlist_pat![table, waker, _, _] = needs.take::<Update<T, P>, _>();
        table.clear(&waker);
    }
}

fn deadline<T, P>(losses: &RecoveryLossDetection<T, P>) -> Option<InstantOf<T>>
where
    T: Choices,
    P: LogicalPathKeys,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    losses
        .0
        .iter()
        .filter_map(|(_, loss)| loss.loss_time())
        .min()
}

fn update<T, P>(
    timer: &mut LossTimer<InstantOf<T>>,
    hlist_pat![table, waker, _, losses]: View<'_, Update<T, P>, EmptyPos>,
    peer: RecoveryPeerLimits,
) where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    timer.armed = deadline::<T, P>(losses).map(|at| Armed { at, peer });
    if let Some(armed) = timer.armed {
        table.set(armed.at, &waker, ConnectionPriority::Timer);
    } else {
        table.clear(&waker);
    }
}

pub struct RefreshLossTimer<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P> Reaction<LossTimeChanged> for RefreshLossTimer<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Needs = HList![Mut<LossTimer<InstantOf<T>>>, Update<T, P>];

    fn run<I: Pos>(hlist_pat![timer, needs]: View<'_, Self::Needs, I>, peer: RecoveryPeerLimits) {
        update::<T, P>(timer, needs, peer);
    }
}
