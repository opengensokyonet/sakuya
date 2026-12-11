//! Construct the 0-RTT keys and time the retirement of the receiving keys.

use nitori_driver::{
    component::{ArgsOf, Build, Component, EndCause, PartList},
    id::Numbered,
    need::{Clock, Fire, Members, Mut, Pos, Ref, SequentialNeeds, Under, View, WakerOf},
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::{List, list::List0, list_pat};
use sakuya_packet_protection_v1::{backend::CryptoBackend, version::VersionProtection};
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

impl<B: CryptoBackend, I, V: VersionProtection<B>> Numbered for ZeroRttReceiving<B, I, V> {
    type Number = <number::ZeroRttReceiving as Numbered>::Number;
}

impl<B: CryptoBackend, V: VersionProtection<B>> Numbered for ZeroRttSending<B, V> {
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

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for ZeroRttReceiving<<T as StateMakerChoices>::Crypto, InstantOf<T>>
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

impl<B: CryptoBackend, V: VersionProtection<B>, I: Copy + Ord> RetireEarlyKeys<I>
    for ZeroRttReceiving<B, I, V>
{
    fn begin_retirement(&mut self, deadline: impl FnOnce() -> I) -> Option<I> {
        let _ = self.retire()?;
        let at = deadline();
        self.set_deadline(at);
        Some(at)
    }
}

impl<B: CryptoBackend, V: VersionProtection<B>, I> RetireEarlyKeys<I> for ZeroRttSending<B, V> {
    fn begin_retirement(&mut self, _: impl FnOnce() -> I) -> Option<I> {
        None
    }
}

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
