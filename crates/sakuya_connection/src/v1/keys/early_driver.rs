//! Construct the 0-RTT keys and time the retirement of the receiving keys.

use core::marker::PhantomData;

use nitori_driver::{
    call::Composition,
    component::{ArgsOf, Build, Component, EndCause, PartList},
    driver::{ScopedNeed, ScopedOperation},
    id::Numbered,
    need::{Clock, Members, Mut, Pos, Ref, Under, View, WakerOf},
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::list::List0;
use sakuya_packet_protection_v1::backend::CryptoBackend;
use sakuya_recovery_v1::rtt::RttEstimator;
use sakuya_wire_v1::{encryption_level::EncryptionLevel, role::Role};

use crate::{
    clock::{ConnectionChoices, InstantOf},
    error::ConnectionErrorsOf,
    kind::{self, ConnectionPriority},
    part::{DriverComposition, DriverPart},
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, DriverConnectionArgs, EventsOf, Part,
        events::{ConnectionEventSink, ConnectionEvents, KeyChange},
        state_choices::StateMakerChoices,
    },
};

use super::timer::retirement_delay;
use crate::v1::{
    OwnZeroRttKeysOf,
    confirmation::HandshakeConfirmation,
    idle::IdleTimeout,
    pto::driver::RecoveryThresholds,
    recovery::{RttOf, driver::RecoveryRtt, timeout_driver::RecoveryPeerLimits},
};

use super::{ZeroRttReceiving, ZeroRttSending};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct ZeroRttReceiving;
    #[derive(nitori_driver::id::Numbered)]
    pub struct ZeroRttSending;
}

impl<B: CryptoBackend, I> Numbered for ZeroRttReceiving<B, I> {
    type Number = <number::ZeroRttReceiving as Numbered>::Number;
}

impl<B: CryptoBackend> Numbered for ZeroRttSending<B> {
    type Number = <number::ZeroRttSending as Numbered>::Number;
}

macro_rules! early_keys {
    ($keys:ty, $start:ident) => {
        impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>> for $keys
        where
            T: Choices,
            P: LogicalPathKeys + PartStarts<T, P> + 'static,
            L: PartList<L>,
            DriverPart<Part, T, P>:
                nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
        {
            fn build<I: Pos>(
                _: &mut ConnectionStartOf<T, P>,
                _: &DriverConnectionArgs<T, P>,
                _: &ArgsOf<L>,
                _: View<'_, List0, I>,
            ) -> Self {
                Self::$start
            }
        }
    };
}

early_keys!(ZeroRttSending<T::Crypto>, None);
early_keys!(ZeroRttReceiving<T::Crypto, InstantOf<T>>, NotYet);

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for ZeroRttSending<T::Crypto>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

type Table<T> = TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>;
type ReceiveKeys<T> = ZeroRttReceiving<<T as StateMakerChoices>::Crypto, InstantOf<T>>;
/// The short loans and existing reactions of the server's early key timer.
#[doc(hidden)]
pub struct ZeroRttRetirementPlan<T, P>(PhantomData<fn() -> (T, P)>);

/// Sequences server 0-RTT retirement and its notification.
#[doc(hidden)]
pub trait ZeroRttRetirementPhases<T: Choices> {
    fn retire(&mut self) -> Option<InstantOf<T>>;
    fn notify_retired(&mut self, at: InstantOf<T>);
    fn clear(&mut self);
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>> for ReceiveKeys<T>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L> + DriverComposition<Composition: Composition>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
    ZeroRttRetirementPlan<T, P>: ScopedOperation<L::Composition, kind::Connection<T, P>>,
    for<'a> <ZeroRttRetirementPlan<T, P> as ScopedOperation<L::Composition, kind::Connection<T, P>>>::View<
        'a,
    >: ZeroRttRetirementPhases<T>,
{
    type Needs = ScopedNeed<L::Composition, kind::Connection<T, P>, ZeroRttRetirementPlan<T, P>>;

    fn wake<I: Pos>(mut phases: View<'_, Self::Needs, I>) {
        if let Some(at) = phases.retire() {
            phases.notify_retired(at);
        }
    }

    fn end<I: Pos>(mut phases: View<'_, Self::Needs, I>, _: EndCause<'_, ()>) {
        phases.clear();
    }
}

type RetireZeroRttInputs<T> = nitori_hetero::List![
    Mut<ReceiveKeys<T>>,
    Mut<Table<T>>,
    WakerOf<ReceiveKeys<T>>,
    Clock<<T as ConnectionChoices>::Clock>,
];

/// Retire a due set of 0-RTT receiving keys.
#[doc(hidden)]
pub fn retire_zero_rtt<T: Choices<Clock: 'static>>(
    nitori_hetero::list_pat![keys, timers, waker, clock]: View<
        '_,
        RetireZeroRttInputs<T>,
        nitori_driver::need::EmptyPos,
    >,
) -> Option<InstantOf<T>> {
    let deadline = keys.deadline()?;
    if timers.get(&waker).is_some() {
        return None;
    }
    let at = clock.now().max(deadline);
    keys.discard().map(|_| at)
}

/// Report retirement of the server's 0-RTT receiving keys before notifying reactors.
#[doc(hidden)]
pub fn report_zero_rtt_discarded<T, P>(
    sink: &mut ConnectionEventSink<EventsOf<T, P>>,
    at: InstantOf<T>,
) where
    T: Choices,
    P: ConnectionErrorsOf,
{
    if let Some(events) = sink.active() {
        events.key_discarded(at, KeyChange::new(EncryptionLevel::ZeroRtt, Role::Client));
    }
}

/// How one side's early keys react to opening a 1-RTT packet.
pub trait RetireEarlyKeys<I> {
    /// Calculate and set the deadline if this side received 0-RTT and its
    /// keys have not begun retiring.
    fn begin_retirement(&mut self, deadline: impl FnOnce() -> I) -> Option<I>;
}

impl<B: CryptoBackend, I: Copy + Ord> RetireEarlyKeys<I> for ZeroRttReceiving<B, I> {
    fn begin_retirement(&mut self, deadline: impl FnOnce() -> I) -> Option<I> {
        let _ = self.retire()?;
        let at = deadline();
        self.set_deadline(at);
        Some(at)
    }
}

impl<B: CryptoBackend, I> RetireEarlyKeys<I> for ZeroRttSending<B> {
    fn begin_retirement(&mut self, _: impl FnOnce() -> I) -> Option<I> {
        None
    }
}

/// The keys and the current PTO of each recovery layer.
pub type BeginZeroRttRetirement<T, P> = ::nitori_driver::nitori_hetero::List![
    Mut<OwnZeroRttKeysOf<T>>,
    Ref<RecoveryThresholds>,
    Ref<RecoveryPeerLimits>,
    Ref<IdleTimeout<InstantOf<T>>>,
    Under<HandshakeConfirmation, Ref<RecoveryRtt<RttOf<T, P>>>>,
    Mut<Table<T>>,
    WakerOf<OwnZeroRttKeysOf<T>>,
    Clock<<T as ConnectionChoices>::Clock>,
];

/// On the first opened 1-RTT packet, keep the server's 0-RTT receive keys
/// for three current PTOs (RFC 9001 §4.9.3).
pub fn begin_zero_rtt_retirement<T, P, I>(
    ::nitori_driver::nitori_hetero::list_pat![
        keys, thresholds, peer, idle, rtts, table, waker, clock
    ]: View<'_, BeginZeroRttRetirement<T, P>, I>,
) where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    OwnZeroRttKeysOf<T>: RetireEarlyKeys<InstantOf<T>>,
    I: Pos,
{
    let deadline = keys.begin_retirement(|| {
        let now = clock.now();
        let delay = retirement_delay(
            rtts.iter().map(|(_, rtt)| rtt.0.estimate()),
            thresholds.0.granularity(),
            peer.max_ack_delay,
            idle.probe_timeout(),
        );
        clock.checked_add(now, delay).unwrap_or(now)
    });
    if let Some(at) = deadline {
        table.set(at, &waker, ConnectionPriority::Timer);
    }
}

/// Lends the keys and RTT estimators for starting 0-RTT retirement.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_early_retirement {
    ($q:ty, $choices:ty, $parts:ty; $vis:vis $plan:ident on $kind:ident) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            $vis $plan on $kind: [List![
                Mut<OwnZeroRttKeysOf<Choices>>, Ref<RecoveryThresholds>, Ref<RecoveryPeerLimits>,
                Ref<IdleTimeout<InstantOf<Choices>>>,
                Under<HandshakeConfirmation, Ref<RecoveryRtt<RttOf<Choices, Protocol>>>>,
                Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
                WakerOf<OwnZeroRttKeysOf<Choices>>, Clock<ClockOf<Q>>,
            ]];
        }
    };
}
