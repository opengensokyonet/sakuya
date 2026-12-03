//! Schedule the earliest pending time threshold in the recovery layer.

use crate::v1::{
    pto::driver::ProbeTimeoutInputsChanged, recovery::timeout_driver::LossTimeExpired,
};
use nitori_driver::need::{Fire, SequentialNeeds};

use core::marker::PhantomData;

use nitori_driver::{
    call::Composition,
    component::{ArgsOf, Build, Component, EndCause, PartList},
    id::Numbered,
    need::{Clock, EmptyPos, Mut, Pos, Ref, View, WakerOf},
    react::{Reaction, ReactionPoint},
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::{list, list::List0, list_pat};
use sakuya_recovery_v1::factory::LendCongestion;

use crate::{
    clock::{ConnectionChoices, InstantOf},
    kind::{self, ConnectionPriority},
    part::DriverPart,
    share::LogicalPathKeys,
    v1::{
        Choices, DriverConnectionArgs, Part,
        recovery::{
            CongestionPartOf, OthersOf, RecoveryFactoryOf,
            timeout_driver::{LossExpiry, RecoveryPeerLimits},
        },
    },
};

use super::driver::RecoveryLossDetection;

/// The earliest armed time-threshold loss deadline of a recovery.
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

/// The earliest loss deadline may have changed.
pub struct LossTimeChanged;

impl Numbered for LossTimeChanged {
    type Number = <number::LossTimeChanged as Numbered>::Number;
}

impl ReactionPoint for LossTimeChanged {
    type Payload<'a> = RecoveryPeerLimits;
}

type Update<T, P> = ::nitori_driver::nitori_hetero::List![
    Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
    WakerOf<LossTimer<InstantOf<T>>>,
    Clock<<T as ConnectionChoices>::Clock>,
    Ref<RecoveryLossDetection<T, P>>
];
#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Recovery<T, P>>
    for LossTimer<InstantOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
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

#[nitori_driver::export_needs(export)]
impl<T, P, L, Q, Own, Tokens, EarlyKeys, H, R, S, Ack, Gather, Mode, Extra, EarlyFeedback>
    Component<
        DriverPart<
            Part,
            T,
            P,
            crate::v1::driver_declarations::FormalLayout<
                Q,
                Own,
                Tokens,
                EarlyKeys,
                H,
                R,
                S,
                Ack,
                Gather,
                Mode,
                Extra,
                EarlyFeedback,
            >,
        >,
        L,
        kind::Recovery<T, P>,
    > for LossTimer<InstantOf<T>>
where
    Q: 'static,
    Own: 'static,
    Tokens: 'static,
    EarlyKeys: 'static,
    H: 'static,
    R: 'static,
    S: 'static,
    Ack: 'static,
    Gather: 'static,
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<
        Part,
        T,
        P,
        crate::v1::driver_declarations::FormalLayout<
            Q,
            Own,
            Tokens,
            EarlyKeys,
            H,
            R,
            S,
            Ack,
            Gather,
            Mode,
            Extra,
            EarlyFeedback,
        >,
    >: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Needs = SequentialNeeds<
        ::nitori_hetero::List![
            ::nitori_hetero::List![
                Mut<Self>,
                Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
                WakerOf<Self>,
                Clock<<T as ConnectionChoices>::Clock>,
                Ref<RecoveryLossDetection<T, P>>
            ],
            Fire<LossTimeExpired<InstantOf<T>>>,
            Fire<ProbeTimeoutInputsChanged>,
        ],
    >;
    fn wake<I: Pos>(mut steps: View<'_, Self::Needs, I>) {
        let (wake, next) =
            steps
                .reborrow()
                .next(|list_pat![timer, table, waker, clock, losses]| {
                    let armed = timer.armed?;
                    if table.get(&waker).is_some() {
                        return None;
                    }
                    let at = clock.now().max(armed.at);
                    let expiry =
                        deadline::<T, P>(losses)
                            .filter(|due| *due <= at)
                            .map(|_| LossExpiry {
                                at,
                                peer: armed.peer,
                            });
                    Some((armed.peer, expiry))
                });
        let Some((peer, expiry)) = wake else {
            return;
        };
        if let Some(expiry) = expiry {
            let ((), next) = next.next(|mut firing| firing.fire(expiry));
            next.next(|mut firing| firing.fire(peer));
        } else {
            drop(next);
        }
        steps.next(|list_pat![timer, table, waker, clock, losses]| {
            update::<T, P>(timer, list![table, waker, clock, losses], peer);
        });
    }
    fn end<I: Pos>(steps: View<'_, Self::Needs, I>, _: EndCause<'_, ()>) {
        steps.next(|list_pat![_, table, waker, _, _]| table.clear(&waker));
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
    ::nitori_driver::nitori_hetero::list_pat![table, waker, _, losses]: View<
        '_,
        Update<T, P>,
        EmptyPos,
    >,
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

type RefreshLossTypes<T, P, Q> = fn() -> (T, P, Q);

/// Rearms recovery after an outstanding packet changes the loss deadline.
pub struct RefreshLossTimer<T, P, Q>(PhantomData<RefreshLossTypes<T, P, Q>>);

#[nitori_driver::export_needs(export)]
impl<T, P, Q> Reaction<LossTimeChanged> for RefreshLossTimer<T, P, Q>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    #[rustfmt::skip]
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<LossTimer<InstantOf<T>>>,
        ::nitori_driver::nitori_hetero::List![
            Mut<
                nitori_driver_timer::TimerTable<
                    nitori_driver::call::ClockOf<Q>,
                    nitori_driver::call::PriorityOf<Q>
                >,
            >,
            WakerOf<LossTimer<InstantOf<T>>>,
            Clock<nitori_driver::call::ClockOf<Q>>,
            Ref<RecoveryLossDetection<T, P>>,
        ],
    ];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![timer, needs]: View<'_, Self::Needs, I>,
        peer: RecoveryPeerLimits,
    ) {
        update::<T, P>(timer, needs, peer);
    }
}
