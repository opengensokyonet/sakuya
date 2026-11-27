//! Retire the previous generation of 1-RTT receiving keys.

use core::{marker::PhantomData, time::Duration};

use frunk_core::{HList, hlist_pat};
use nitori_driver::{
    component::{Component, ComponentView, EndCause, PartList},
    id::Numbered,
    need::{Cap, Clock, Members, Mut, Pos, Ref, Under, View, WakerOf},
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

pub struct OneRttGenerationChanged;
pub struct PreviousKeyDiscarded<I>(PhantomData<fn() -> I>);

#[derive(Clone, Copy)]
pub struct DiscardedPreviousKey<I> {
    pub at: I,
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
type TimerNeeds<T> = HList![Mut<Table<T>>, WakerOf<Keys<T>>, Clock<ClockOf<T>>];

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>> for Keys<T>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = HList![TimerNeeds<T>, Cap<PreviousKeyDiscarded<InstantOf<T>>>];

    fn wake<I: Pos>(
        hlist_pat![keys, hlist_pat![timers, waker, clock], mut report]: ComponentView<
            '_,
            Self,
            Self::Needs,
            I,
        >,
    ) {
        if timers.get(&waker).is_some() {
            return;
        }
        if let Some(deadline) = keys.previous_deadline() {
            let generation = keys.previous_generation();
            keys.discard_previous();
            if let Some(generation) = generation {
                report.fire(DiscardedPreviousKey {
                    at: clock.now().max(deadline),
                    generation,
                });
            }
        }
    }

    fn end<I: Pos>(
        hlist_pat![_, hlist_pat![timers, waker, _], _]: ComponentView<'_, Self, Self::Needs, I>,
        _: EndCause<'_, ()>,
    ) {
        timers.clear(&waker);
    }
}

pub struct UpdateKeyRetirement<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P> Reaction<OneRttGenerationChanged> for UpdateKeyRetirement<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
{
    type Needs = HList![
        Mut<Keys<T>>,
        Ref<RecoveryThresholds>,
        Ref<IdleTimeout<InstantOf<T>>>,
        Under<HandshakeConfirmation, Ref<RecoveryRtt<RttOf<T, P>>>>,
        TimerNeeds<T>,
    ];

    fn run<I: Pos>(
        hlist_pat![
            keys,
            thresholds,
            idle,
            rtts,
            hlist_pat![timers, waker, clock]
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
