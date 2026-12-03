//! Construct the 0-RTT keys and time the retirement of the receiving keys.

use nitori_driver::{
    component::{ArgsOf, Build, Component, EndCause, PartList},
    id::Numbered,
    need::{Clock, Fire, Members, Mut, Pos, Ref, SequentialNeeds, Under, View, WakerOf},
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::{List, list::List0, list_pat};
use sakuya_packet_protection_v1::backend::CryptoBackend;
use sakuya_recovery_v1::rtt::RttEstimator;
use sakuya_wire_v1::{encryption_level::EncryptionLevel, role::Role};

use crate::{
    clock::{ConnectionChoices, InstantOf},
    error::ConnectionErrorsOf,
    kind::{self, ConnectionPriority},
    part::DriverPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, DriverConnectionArgs, EventsOf, Part,
        component_events::{KeysDiscarded, level::ZeroRtt},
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
    ($keys:ident [$($arguments:tt)+], $start:ident) => {
        #[nitori_driver::export_needs(export)]
        impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>> for $keys<$($arguments)+>
        where
            T: Choices,
            P: LogicalPathKeys + PartStarts<T, P> + 'static,
            L: PartList<L>,
            DriverPart<Part, T, P, Layout>:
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

early_keys!(ZeroRttSending[T::Crypto], None);
early_keys!(ZeroRttReceiving [T::Crypto, InstantOf<T>], NotYet);

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for ZeroRttSending<T::Crypto>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

type ReceiveKeys<T> = ZeroRttReceiving<<T as StateMakerChoices>::Crypto, InstantOf<T>>;

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for ReceiveKeys<T>
where
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf + LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Mut<Self>,
                Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
                WakerOf<Self>,
                Clock<<T as ConnectionChoices>::Clock>
            ],
            Mut<ConnectionEventSink<EventsOf<T, P>>>,
            Fire<KeysDiscarded<ZeroRtt>>,
        ],
    >;

    fn wake<I: Pos>(view: View<'_, Self::Needs, I>) {
        let (retired, next) = view.next(|list_pat![keys, timers, waker, clock]| {
            let deadline = keys.deadline()?;
            if timers.get(&waker).is_some() {
                return None;
            }
            let at = clock.now().max(deadline);
            keys.discard().map(|_| at)
        });
        if let Some(at) = retired {
            let (_, next) = next.next(|sink| {
                if let Some(events) = sink.active() {
                    events
                        .key_discarded(at, KeyChange::new(EncryptionLevel::ZeroRtt, Role::Client));
                }
            });
            next.next(|mut firing| firing.fire(()));
        }
    }

    fn end<I: Pos>(view: View<'_, Self::Needs, I>, _: EndCause<'_, ()>) {
        view.next(|list_pat![_, timers, waker, _]| {
            timers.clear(&waker);
        });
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
pub type BeginZeroRttRetirement<T, P> = EarlyRetirementFields<T, P, OwnZeroRttKeysOf<T>>;

type EarlyRetirementFields<T, P, Keys> = ::nitori_driver::nitori_hetero::List![
    Mut<Keys>,
    Ref<RecoveryThresholds>,
    Ref<RecoveryPeerLimits>,
    Ref<IdleTimeout<InstantOf<T>>>,
    Under<HandshakeConfirmation, Ref<RecoveryRtt<RttOf<T, P>>>>,
    Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
    WakerOf<Keys>,
    Clock<<T as ConnectionChoices>::Clock>,
];

/// On the first opened 1-RTT packet, keep the server's 0-RTT receive keys
/// for three current PTOs (RFC 9001 §4.9.3).
pub fn begin_zero_rtt_retirement<T, P, I>(fields: View<'_, BeginZeroRttRetirement<T, P>, I>)
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    OwnZeroRttKeysOf<T>: RetireEarlyKeys<InstantOf<T>>,
    I: Pos,
{
    begin_key_retirement::<T, P, OwnZeroRttKeysOf<T>, I>(fields);
}

pub(in crate::v1) fn begin_key_retirement<T, P, Keys, I>(
    ::nitori_driver::nitori_hetero::list_pat![
        keys, thresholds, peer, idle, rtts, table, waker, clock
    ]: View<'_, EarlyRetirementFields<T, P, Keys>, I>,
) where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    Keys: RetireEarlyKeys<InstantOf<T>> + 'static,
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
