//! Retire the previous generation of 1-RTT receiving keys.

use core::{marker::PhantomData, time::Duration};

use nitori_driver::{
    call::Composition,
    component::{Component, ComponentView, EndCause, PartList},
    id::Numbered,
    need::{Clock, ComponentWaker, LentClock, Members, Mut, Need, Pos, Ref, Under, View, WakerOf},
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

/// The RTT estimators of existing recovery nodes, in storage order.
#[doc(hidden)]
pub struct RetirementRtts<T, P>(PhantomData<fn() -> (T, P)>);

impl<T: Choices, P: LogicalPathKeys + 'static> Need for RetirementRtts<T, P> {
    type View<'a, I: Pos> = Vec<&'a RecoveryRtt<RttOf<T, P>>>;
}

type ClockOf<T> = <T as ConnectionChoices>::Clock;
type Table<T> = TimerTable<ClockOf<T>, ConnectionPriority>;
type Keys<T> = OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>;

/// The key timer fields and the payload slot owned by its component binding.
#[doc(hidden)]
pub struct KeyRetirementFields<'a, T: Choices, D> {
    pub timers: &'a mut Table<T>,
    pub waker: ComponentWaker,
    pub clock: &'a LentClock<ClockOf<T>>,
    pub retired: &'a mut Option<D>,
}

#[doc(hidden)]
pub struct KeyRetirementNeeds<T, D>(PhantomData<fn() -> (T, D)>);

impl<T: Choices<Clock: 'static>, D: 'static> Need for KeyRetirementNeeds<T, D> {
    type View<'a, P: Pos> = KeyRetirementFields<'a, T, D>;
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>> for Keys<T>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = KeyRetirementNeeds<T, DiscardedPreviousKey<InstantOf<T>>>;

    fn wake<I: Pos>(ComponentView { state: keys, needs }: ComponentView<'_, Self, Self::Needs, I>) {
        if needs.timers.get(&needs.waker).is_some() {
            return;
        }
        let Some(deadline) = keys.previous_deadline() else {
            return;
        };
        let generation = keys.previous_generation();
        keys.discard_previous();
        *needs.retired = generation.map(|generation| DiscardedPreviousKey {
            at: needs.clock.now().max(deadline),
            generation,
        });
    }

    fn end<I: Pos>(
        ComponentView { needs, .. }: ComponentView<'_, Self, Self::Needs, I>,
        _: EndCause<'_, ()>,
    ) {
        needs.timers.clear(&needs.waker);
    }
}

/// Bind a key timer at the root, then report its completed retirement.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_key_timer {
    ($plan:ident, $q:ty, $choices:ty, $parts:ty, one_rtt, $runner:ty) => {
        $crate::__v1_bind_key_timer! {
            @bind [$plan, $q, $choices, $parts, $runner]
            keys [
                $crate::v1::keys::OneRttKeys<
                    <$choices as $crate::v1::state_choices::StateMakerChoices>::Crypto,
                    $crate::clock::InstantOf<$choices>,
                >
            ] [
                $crate::v1::keys::DiscardedPreviousKey<$crate::clock::InstantOf<$choices>>
            ]
        }
    };
    ($plan:ident, $q:ty, $choices:ty, $parts:ty, server_zero_rtt, $runner:ty) => {
        $crate::__v1_bind_key_timer! {
            @bind [$plan, $q, $choices, $parts, $runner]
            own_zero_rtt_keys [
                $crate::v1::keys::ZeroRttReceiving<
                    <$choices as $crate::v1::state_choices::StateMakerChoices>::Crypto,
                    $crate::clock::InstantOf<$choices>,
                >
            ] [$crate::clock::InstantOf<$choices>]
        }
    };
    (
        @bind [$plan:ident, $q:ty, $choices:ty, $parts:ty, $runner:ty]
        $field:ident [$keys:ty] [$payload:ty]
    ) => {
        $crate::__v1_bind_key_timer!(@inputs $field [$plan, $q, $choices, $parts]);

        impl ::nitori_driver::call::BindComponent<
            $q,
            $crate::kind::Connection<$choices, $parts>,
            $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>,
            $keys,
        > for $plan {
            fn bind<R>(
                mut root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>,
                    $crate::kind::Connection<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(
                    ::nitori_driver::component::ComponentView<
                        'a, $keys, $crate::v1::keys::KeyRetirementNeeds<$choices, $payload>,
                        ::nitori_driver::need::EmptyPos,
                    >,
                ) -> R,
            ) -> Option<R> {
                use ::nitori_driver::{driver::ScopedOperation, nitori_hetero::list_pat};
                type Kind = $crate::kind::Connection<$choices, $parts>;
                let mut retired = None;
                let result = <Self as ScopedOperation<$q, Kind>>::lend(
                    root.reborrow(), at, context,
                    |list_pat![state, timers, waker, clock]| {
                        f(::nitori_driver::component::ComponentView {
                            state,
                            needs: $crate::v1::keys::KeyRetirementFields {
                                timers, waker, clock, retired: &mut retired,
                            },
                        })
                    },
                )?;
                if let Some(retired) = retired {
                    $crate::__v1_bind_key_timer!(
                        @report $field [$q, Kind, $choices, $parts] [root, at, context, retired]
                    );
                    // The root remains live after the key timer callback.
                    <$runner as ScopedOperation<$q, Kind>>::lend(
                        root, at, context, |mut firing| {
                            firing.fire($crate::__v1_bind_key_timer!(@payload $field retired))
                        },
                    ).flatten().expect("the root must lend its retired-key reaction");
                }
                Some(result)
            }
        }
    };
    (@inputs keys [$plan:ident, $q:ty, $choices:ty, $parts:ty]) => {
        $crate::__v1_bind_key_timer! {
            @inputs [$plan, $q, $choices, $parts] [OneRttKeys<Crypto, InstantOf<Choices>>]
        }
    };
    (@inputs own_zero_rtt_keys [$plan:ident, $q:ty, $choices:ty, $parts:ty]) => {
        $crate::__v1_bind_key_timer! {
            @inputs [$plan, $q, $choices, $parts] [OwnZeroRttKeysOf<Choices>]
        }
    };
    (@inputs [$plan:ident, $q:ty, $choices:ty, $parts:ty] [$($keys:tt)*]) => {
        $crate::__v1_bind_handshake_inputs! { @bind $q, $choices, $parts;
            $plan: [List![
                Mut<$($keys)*>,
                Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Composition>, nitori_driver::call::PriorityOf<Composition>>>,
                WakerOf<$($keys)*>, Clock<ClockOf<Composition>>,
            ]];
        }
    };
    (@report keys [$q:ty, $kind:ty, $choices:ty, $parts:ty]
        [$root:ident, $at:ident, $context:ident, $retired:ident]
    ) => {};
    (@payload keys $retired:ident) => { $retired };
    (@payload own_zero_rtt_keys $retired:ident) => { () };
    (@report own_zero_rtt_keys [$q:ty, $kind:ty, $choices:ty, $parts:ty]
        [$root:ident, $at:ident, $context:ident, $retired:ident]
    ) => {{
        <HandshakeEvents as ScopedOperation<$q, $kind>>::lend(
            $root.reborrow(), $at, $context, |list_pat![events, _]| {
                $crate::v1::keys::report_zero_rtt_discarded::<$choices, $parts>(events, $retired);
            },
        )?;
    }};
}

type KeyRetirementTypes<T, P, Q> = fn() -> (T, P, Q);

/// Reconcile the previous receiving generation's timer after a key update.
/// A new deadline uses the longest current PTO, or the idle fallback when
/// there is no recovery layer.
pub struct UpdateKeyRetirement<T, P, Q>(PhantomData<KeyRetirementTypes<T, P, Q>>);

impl<T, P, Q> Reaction<OneRttGenerationChanged> for UpdateKeyRetirement<T, P, Q>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
{
    #[rustfmt::skip]
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<OneRttKeys<T::Crypto, InstantOf<T>>>,
        Ref<RecoveryThresholds>,
        Ref<IdleTimeout<InstantOf<T>>>,
        Under<HandshakeConfirmation, Ref<RecoveryRtt<RttOf<T, P>>>>,
        Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
        WakerOf<OneRttKeys<T::Crypto, InstantOf<T>>>,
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
