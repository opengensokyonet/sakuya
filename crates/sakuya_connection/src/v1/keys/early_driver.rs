//! Construct the 0-RTT keys and time the retirement of the receiving keys.

use frunk_core::{HList, hlist::HNil, hlist_pat};
use nitori_driver::{
    component::{ArgsOf, Build, Component, ComponentView, EndCause, PartList},
    id::Numbered,
    need::{Cap, Clock, Mut, Plus, Pos, View, WakerOf},
};
use nitori_driver_timer::TimerTable;
use sakuya_packet_protection_v1::backend::CryptoBackend;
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

#[cfg(feature = "test-util")]
use super::timer::retirement_delay;
#[cfg(feature = "test-util")]
use crate::v1::{
    OwnZeroRttKeysOf,
    confirmation::HandshakeConfirmation,
    idle::IdleTimeout,
    pto::driver::RecoveryThresholds,
    recovery::{RttOf, driver::RecoveryRtt, timeout_driver::RecoveryPeerLimits},
};
#[cfg(feature = "test-util")]
use nitori_driver::need::{Members, Ref, Under};
#[cfg(feature = "test-util")]
use sakuya_recovery_v1::rtt::RttEstimator;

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
                _: View<'_, HNil, I>,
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
type Time<T> = HList![
    Mut<Table<T>>,
    WakerOf<ReceiveKeys<T>>,
    Clock<<T as ConnectionChoices>::Clock>
];

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>> for ReceiveKeys<T>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
    EventsOf<T, P>: 'static,
{
    type Needs = Plus<
        HList![
            Time<T>,
            Mut<ConnectionEventSink<EventsOf<T, P>>>,
            Cap<KeysDiscarded<ZeroRtt>>,
        ],
    >;

    fn wake<I: Pos>(view: ComponentView<'_, Self, Self::Needs, I>) {
        let frunk_core::hlist::HCons {
            head: keys,
            tail: mut needs,
        } = view;
        let Some(deadline) = keys.deadline() else {
            return;
        };
        let at = {
            let hlist_pat![table, waker, clock] = needs.take::<Time<T>, _>();
            if table.get(&waker).is_some() {
                return;
            }
            clock.now().max(deadline)
        };
        if keys.discard().is_some() {
            let sink = needs.take::<Mut<ConnectionEventSink<EventsOf<T, P>>>, _>();
            if let Some(events) = sink.active() {
                events.key_discarded(at, KeyChange::new(EncryptionLevel::ZeroRtt, Role::Client));
            }
            needs.take::<Cap<KeysDiscarded<ZeroRtt>>, _>().fire(());
        }
    }

    fn end<I: Pos>(view: ComponentView<'_, Self, Self::Needs, I>, _: EndCause<'_, ()>) {
        let frunk_core::hlist::HCons {
            tail: mut needs, ..
        } = view;
        let hlist_pat![table, waker, _] = needs.take::<Time<T>, _>();
        table.clear(&waker);
    }
}

/// How one side's early keys react to opening a 1-RTT packet.
#[cfg(feature = "test-util")]
pub trait RetireEarlyKeys<I> {
    /// Calculate and set the deadline if this side received 0-RTT and its
    /// keys have not begun retiring.
    fn begin_retirement(&mut self, deadline: impl FnOnce() -> I) -> Option<I>;
}

#[cfg(feature = "test-util")]
impl<B: CryptoBackend, I: Copy + Ord> RetireEarlyKeys<I> for ZeroRttReceiving<B, I> {
    fn begin_retirement(&mut self, deadline: impl FnOnce() -> I) -> Option<I> {
        let _ = self.retire()?;
        let at = deadline();
        self.set_deadline(at);
        Some(at)
    }
}

#[cfg(feature = "test-util")]
impl<B: CryptoBackend, I> RetireEarlyKeys<I> for ZeroRttSending<B> {
    fn begin_retirement(&mut self, _: impl FnOnce() -> I) -> Option<I> {
        None
    }
}

/// The keys and the current PTO of each recovery layer.
#[cfg(feature = "test-util")]
pub type BeginZeroRttRetirement<T, P> = HList![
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
#[cfg(feature = "test-util")]
pub fn begin_zero_rtt_retirement<T, P, I>(
    hlist_pat![keys, thresholds, peer, idle, rtts, table, waker, clock]: View<
        '_,
        BeginZeroRttRetirement<T, P>,
        I,
    >,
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
