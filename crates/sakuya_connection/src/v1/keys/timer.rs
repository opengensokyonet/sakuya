//! Retire the previous generation of 1-RTT receiving keys.

use core::{marker::PhantomData, time::Duration};

use nitori_driver::{
    call::Composition,
    component::{Component, EndCause, PartList},
    id::Numbered,
    need::{Clock, Fire, Members, Mut, Pos, Ref, SequentialNeeds, Under, View, WakerOf},
    react::{Reaction, ReactionPoint},
};
use nitori_driver_timer::TimerTable;
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind,
    pto::probe_timeout,
    rtt::{RttEstimate, RttEstimator},
};

use crate::{
    clock::{ConnectionChoices, InstantOf},
    kind::{self, ConnectionPriority},
    part::DriverPart,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, DriverConnectionArgs, Part,
        confirmation::HandshakeConfirmation,
        idle::IdleTimeout,
        pto::driver::RecoveryThresholds,
        recovery::{RttOf, driver::RecoveryRtt},
        spaces::DEFAULT_MAX_ACK_DELAY,
        state_choices::StateMakerChoices,
    },
};

use super::OneRttKeys;

/// The 1-RTT keys moved to a new generation. The payload supplies the
/// peer's maximum ACK delay for timing the retirement of the previous keys.
pub struct OneRttGenerationChanged;

/// The previous generation of 1-RTT receiving keys was discarded.
pub struct PreviousKeyDiscarded<I>(PhantomData<fn() -> I>);

/// The previous receiving generation discarded when its retirement timer expired.
#[derive(Clone, Copy)]
pub struct DiscardedPreviousKey<I> {
    /// The effective retirement time, at or after the armed deadline.
    pub at: I,
    /// The number of the generation whose receiving keys were discarded.
    pub generation: u64,
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct OneRttGenerationChanged;
    #[derive(nitori_driver::id::Numbered)]
    pub struct PreviousKeyDiscarded;
}

impl Numbered for OneRttGenerationChanged {
    type Number = <number::OneRttGenerationChanged as Numbered>::Number;
}

impl ReactionPoint for OneRttGenerationChanged {
    type Payload<'a> = Option<Duration>;
}

impl<I> Numbered for PreviousKeyDiscarded<I> {
    type Number = <number::PreviousKeyDiscarded as Numbered>::Number;
}

impl<I: Copy + 'static> ReactionPoint for PreviousKeyDiscarded<I> {
    type Payload<'a> = DiscardedPreviousKey<I>;
}

type ClockOf<T> = <T as ConnectionChoices>::Clock;
type Table<T> = TimerTable<ClockOf<T>, ConnectionPriority>;
type Keys<T> = OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>;

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>> for Keys<T>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = SequentialNeeds<
        ::nitori_hetero::List![
            ::nitori_hetero::List![Mut<Self>, Mut<Table<T>>, WakerOf<Self>, Clock<ClockOf<T>>],
            Fire<PreviousKeyDiscarded<InstantOf<T>>>,
        ],
    >;

    fn wake<I: Pos>(view: View<'_, Self::Needs, I>) {
        let (retired, next) =
            view.next(|::nitori_hetero::list_pat![keys, timers, waker, clock]| {
                if timers.get(&waker).is_some() {
                    return None;
                }
                let deadline = keys.previous_deadline()?;
                let generation = keys.previous_generation();
                keys.discard_previous();
                generation.map(|generation| DiscardedPreviousKey {
                    at: clock.now().max(deadline),
                    generation,
                })
            });
        if let Some(retired) = retired {
            next.next(|mut firing| firing.fire(retired));
        }
    }

    fn end<I: Pos>(view: View<'_, Self::Needs, I>, _: EndCause<'_, ()>) {
        view.next(|::nitori_hetero::list_pat![_, timers, waker, _]| {
            timers.clear(&waker);
        });
    }
}

/// Bind the key timers at the root.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_key_timer {
    ($plan:ident, $q:ty, $choices:ty, $parts:ty, one_rtt $(,)?) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            pub $plan on Root: [SequentialNeeds<List![
                List![
                    Mut<OneRttKeys<Crypto, InstantOf<Choices>>>,
                    Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
                    WakerOf<OneRttKeys<Crypto, InstantOf<Choices>>>, Clock<ClockOf<Q>>,
                ],
                Fire<$crate::v1::keys::PreviousKeyDiscarded<InstantOf<Choices>>>,
            ]>];
        }
    };
    ($plan:ident, $q:ty, $choices:ty, $parts:ty, server_zero_rtt, $runner:ty) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            ServerEarlyKeyTimerInputs on Root: [List![
                Mut<OwnZeroRttKeysOf<Choices>>,
                Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
                WakerOf<OwnZeroRttKeysOf<Choices>>, Clock<ClockOf<Q>>,
            ]];
        }
        #[doc(hidden)]
        pub type $plan = $crate::v1::keys::ZeroRttRetirementPlan<$choices, $parts>;
        $crate::__v1_bind_loan_scope! {
            @plan $q, $crate::kind::Connection<$choices, $parts>, $crate::kind::Connection<$choices, $parts>;
            $plan, pub ServerEarlyKeyTimerLoan;
            depth [0]
        }
        impl $crate::v1::keys::ZeroRttRetirementPhases<$choices> for ServerEarlyKeyTimerLoan<'_> {
            fn retire(&mut self) -> Option<$crate::clock::InstantOf<$choices>> {
                use ::nitori_driver::driver::{ScopedOperation, expect_live_plan};
                type Root = $crate::kind::Connection<$choices, $parts>;
                let result = <ServerEarlyKeyTimerInputs as ScopedOperation<$q, Root>>::lend(
                    self.root.reborrow(), &self.at, self.context,
                    $crate::v1::keys::retire_zero_rtt::<$choices>,
                );
                expect_live_plan::<Root, ServerEarlyKeyTimerInputs, _>(result, "0-RTT retirement")
            }

            fn notify_retired(&mut self, at: $crate::clock::InstantOf<$choices>) {
                use ::nitori_driver::{driver::{ScopedOperation, expect_live_plan}, nitori_hetero::list_pat};
                type Root = $crate::kind::Connection<$choices, $parts>;
                let report = <HandshakeEvents as ScopedOperation<$q, Root>>::lend(
                    self.root.reborrow(), &self.at, self.context, |list_pat![events, _]| {
                        $crate::v1::keys::report_zero_rtt_discarded::<$choices, $parts>(events, at);
                    },
                );
                expect_live_plan::<Root, HandshakeEvents, _>(report, "0-RTT retirement report");
                <$runner as ScopedOperation<$q, Root>>::lend(
                    self.root.reborrow(), &self.at, self.context, |mut firing| firing.fire(()),
                ).flatten().expect("the root must lend its retired-key reaction");
            }

            fn clear(&mut self) {
                use ::nitori_driver::{driver::{ScopedOperation, expect_live_plan}, nitori_hetero::list_pat};
                type Root = $crate::kind::Connection<$choices, $parts>;
                let result = <ServerEarlyKeyTimerInputs as ScopedOperation<$q, Root>>::lend(
                    self.root.reborrow(), &self.at, self.context,
                    |list_pat![_, timers, waker, _]| { timers.clear(&waker); },
                );
                expect_live_plan::<Root, ServerEarlyKeyTimerInputs, _>(result, "0-RTT timer end");
            }
        }
    };
}

type KeyRetirementTypes<T, P, Q> = fn() -> (T, P, Q);

/// Reconcile the previous receiving generation's timer after a key update.
/// A new deadline uses the longest current PTO, or the idle fallback when
/// there is no recovery layer.
pub struct UpdateKeyRetirement<T, P, Q>(PhantomData<KeyRetirementTypes<T, P, Q>>);

#[nitori_driver::export_needs(export)]
impl<T, P, Q> Reaction<OneRttGenerationChanged> for UpdateKeyRetirement<T, P, Q>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
{
    #[rustfmt::skip]
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
        Ref<RecoveryThresholds>,
        Ref<IdleTimeout<InstantOf<T>>>,
        Under<HandshakeConfirmation, Ref<RecoveryRtt<RttOf<T, P>>>>,
        Mut<nitori_driver_timer::TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
        WakerOf<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
        Clock<nitori_driver::call::ClockOf<Q>>,
    ];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![
            keys, thresholds, idle, rtts, timers, waker, clock
        ]: View<'_, Self::Needs, I>,
        peer_max_ack_delay: Option<Duration>,
    ) {
        if keys.previous_awaits_deadline() {
            let delay = retirement_delay(
                rtts.iter().map(|(_, rtt)| rtt.0.estimate()),
                thresholds.0.granularity(),
                peer_max_ack_delay,
                idle.probe_timeout(),
            );
            let now = clock.now();
            let at = clock.checked_add(now, delay).unwrap_or(now);
            keys.set_previous_deadline(at);
        }
        if let Some(at) = keys.previous_deadline() {
            timers.set(at, &waker, ConnectionPriority::Timer);
        } else {
            timers.clear(&waker);
        }
    }
}

pub(in crate::v1) fn retirement_delay(
    rtts: impl Iterator<Item = RttEstimate>,
    granularity: Duration,
    peer_max_ack_delay: Option<Duration>,
    fallback: Duration,
) -> Duration {
    longest_pto(rtts, granularity, peer_max_ack_delay, fallback).saturating_mul(3)
}

pub(in crate::v1) fn longest_pto(
    rtts: impl Iterator<Item = RttEstimate>,
    granularity: Duration,
    peer_max_ack_delay: Option<Duration>,
    fallback: Duration,
) -> Duration {
    let peer_max_ack_delay = peer_max_ack_delay.unwrap_or(DEFAULT_MAX_ACK_DELAY);
    rtts.map(|rtt| {
        probe_timeout(
            &rtt,
            granularity,
            PacketNumberSpaceKind::ApplicationData,
            peer_max_ack_delay,
            0,
        )
    })
    .max()
    .unwrap_or(fallback)
}
