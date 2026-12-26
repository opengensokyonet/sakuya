//! Retire discarded packet number spaces in the connection driver.

use crate::kind::PathEntryKey;
use core::marker::PhantomData;

use nitori_driver::{
    call::Composition,
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{ComponentWaker, Defer, EachChild, Fire, Mut, Pos, Ref, SequentialNeeds, View, WakerOf},
    react::{Reaction, ReactionPoint},
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::list::List0;
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_recovery_v1::packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaces};

use crate::{
    clock::{ConnectionChoices, InstantOf},
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    kind::{self, ConnectionPriority},
    part::DriverPart,
    protocol::{InitialKeysOf, ProtocolList, VersionOf},
    share::LogicalPathKeys,
    start::PartStarts,
    v1::send::PendingProbePings,
    v1::{
        Choices, DriverConnectionArgs, Part,
        close_request::DatagramAcceptance,
        component_events::{
            AckPendingChanged, KeysDiscarded, ZeroRttRejected,
            level::{Handshake, Initial},
        },
        keys::{HandshakeKeys, InitialKeySlot},
        pto::driver::ProbeTimeoutInputsChanged,
        recovery::{
            RttOf, driver::RecoveryRtt, retirement_driver::RetireRecoverySpace,
            timeout_driver::RecoveryPeerLimits,
        },
        space_retirement::PacketNumberSpaceRetirement,
        state_choices::StateMakerChoices,
        zero_rtt_rejection::ZeroRttRejection,
    },
};

use super::{
    ack_driver::PathAckObligationsOf, driver::PacketNumbers,
    receive_journals_driver::PathReceiveJournals, send_journals_driver::PathSendJournalsOf,
};

/// The two packet number spaces that can be retired.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetiringSpace {
    /// The space retired when the Initial keys are fully discarded.
    Initial,
    /// The space retired when the Handshake keys are fully discarded.
    Handshake,
}

impl RetiringSpace {
    /// The corresponding packet number space.
    pub fn kind(self) -> PacketNumberSpaceKind {
        match self {
            Self::Initial => PacketNumberSpaceKind::Initial,
            Self::Handshake => PacketNumberSpaceKind::Handshake,
        }
    }

    pub(in crate::v1) fn take<X>(self, spaces: &mut PacketNumberSpaces<X>) -> Option<X> {
        match self {
            Self::Initial => spaces.initial.take(),
            Self::Handshake => spaces.handshake.take(),
        }
    }
}

/// Retire one packet number space on this logical path, using the
/// peer recovery limits carried by the firing.
#[derive(Numbered)]
pub struct RetirePathSpace;

impl ReactionPoint for RetirePathSpace {
    type Payload<'a> = (RetiringSpace, RecoveryPeerLimits);
}

type SpaceRetirementTypes<T, P, Q> = fn() -> (T, P, Q);

macro_rules! retire_discarded_space {
    ($reaction:ident, $level:ty, $space:ident, $key_ty:ty, $is_discarded:expr) => {
        /// Retire the packet number space on every logical path when its keys are fully discarded.
        #[doc(hidden)]
        pub struct $reaction<T, P>(PhantomData<fn() -> (T, P)>);

        #[nitori_driver::export_needs(export)]
        impl<T, P> Reaction<KeysDiscarded<$level>> for $reaction<T, P>
        where
            T: Choices,
            P: LogicalPathKeys + ProtocolList + PartStarts<T, P> + 'static,
            VersionOf<P>: VersionProtection<T::Crypto>,
        {
            type Needs = SequentialNeeds<
                nitori_driver::nitori_hetero::List![
                    nitori_driver::nitori_hetero::List![
                        Ref<$key_ty>,
                        Ref<RecoveryPeerLimits>,
                    ],
                    EachChild<DatagramAcceptance, PathEntryKey<P>, EachChild<PathEntryKey<P>, PacketNumbers, Fire<RetirePathSpace>>>,
                ],
            >;

            fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
                let (peer, steps) =
                    steps.next(|nitori_driver::nitori_hetero::list_pat![keys, peer]| {
                        ($is_discarded)(keys).then_some(*peer)
                    });
                if let Some(peer) = peer {
                    steps.next(|mut paths| {
                        paths.for_each_mut(|_, mut children| {
                            children.for_each_mut(|_, mut firing| {
                                firing.fire((RetiringSpace::$space, peer));
                            });
                        })
                    });
                }
            }
        }
    };
}

retire_discarded_space!(
    RetireDiscardedInitialSpace,
    Initial,
    Initial,
    InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>,
    |keys: &InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>| {
        keys.send_keys().is_none() && !keys.has_receive_keys()
    }
);
retire_discarded_space!(
    RetireDiscardedHandshakeSpace,
    Handshake,
    Handshake,
    HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>,
    |keys: &HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>| {
        matches!(keys, HandshakeKeys::Discarded)
    }
);

/// The fields cleared together when a packet number space retires.
struct RetiredSpaceFields<'a, T, P>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf,
    FeedbackSummaryOf<T, P>: 'static,
{
    numbers: &'a mut PacketNumbers,
    received: &'a mut PathReceiveJournals<InstantOf<T>>,
    sent: &'a mut PathSendJournalsOf<T, P>,
    acks: &'a mut PathAckObligationsOf<T>,
    timers: &'a mut TimerTable<T::Clock, ConnectionPriority>,
    ack_waker: ComponentWaker,
}

impl<T, P> RetiredSpaceFields<'_, T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + FeedbackSummariesOf,
    FeedbackSummaryOf<T, P>: 'static,
{
    /// Clear the retired space from the logical path and update the ACK deadline.
    fn clear(self, space: RetiringSpace) {
        space.take(&mut self.numbers.0);
        space.take(&mut self.received.0);
        space.take(&mut self.sent.spaces);
        self.sent.early.clear_space(space.kind());
        space.take(&mut self.acks.spaces);
        self.acks
            .update_timer::<T::Clock>(::nitori_driver::nitori_hetero::list![
                self.timers,
                self.ack_waker
            ]);
    }
}

/// Retire a logical path's recovery state and packet number space.
#[doc(hidden)]
pub struct RemovePathSpace<T, P, Q>(PhantomData<SpaceRetirementTypes<T, P, Q>>);

#[nitori_driver::export_needs(export)]
impl<T, P, Q> Reaction<RetirePathSpace> for RemovePathSpace<T, P, Q>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + FeedbackSummariesOf + 'static,
    Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
    FeedbackSummaryOf<T, P>: 'static,
{
    type Needs = SequentialNeeds<
        nitori_driver::nitori_hetero::List![
            Ref<PacketNumbers>,
            EachChild<PacketNumbers, PendingProbePings,
                EachChild<PendingProbePings, RecoveryRtt<RttOf<T, P>>, Fire<RetireRecoverySpace>>>,
            nitori_driver::nitori_hetero::List![
                Mut<PacketNumbers>,
                Mut<PathReceiveJournals<InstantOf<T>>>,
                Mut<PathSendJournalsOf<T, P>>,
                Mut<PathAckObligationsOf<T>>,
                Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
                WakerOf<PathAckObligationsOf<T>>,
            ],
            EachChild<PacketNumbers, PendingProbePings,
                EachChild<PendingProbePings, RecoveryRtt<RttOf<T, P>>, Defer<ProbeTimeoutInputsChanged>>>,
            Defer<AckPendingChanged>,
        ],
    >;

    fn run<I: Pos>(
        steps: View<'_, Self::Needs, I>,
        (space, peer): (RetiringSpace, RecoveryPeerLimits),
    ) {
        use nitori_driver::nitori_hetero::list_pat;
        let (exists, steps) = steps.next(|numbers| numbers.0.get(space.kind()).is_some());
        if !exists {
            return;
        }
        let ((), steps) = steps.next(|mut links| {
            links.for_each_mut(|_, mut recovery| {
                recovery.for_each_mut(|_, mut firing| firing.fire((space, peer)));
            });
        });
        let ((), steps) = steps.next(
            |list_pat![numbers, received, sent, acks, timers, ack_waker]| {
                RetiredSpaceFields::<T, P> {
                    numbers,
                    received,
                    sent,
                    acks,
                    timers,
                    ack_waker,
                }
                .clear(space);
            },
        );
        let ((), steps) = steps.next(|mut links| {
            links.for_each_mut(|_, mut recovery| {
                recovery.for_each_mut(|_, firing| firing.defer());
            });
        });
        steps.next(|firing| firing.defer());
    }
}

/// Declares the local phases of space retirement. The composition chooses the
mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct PacketNumberSpaceRetirement;
    #[derive(nitori_driver::id::Numbered)]
    pub struct ZeroRttRejection;
    #[derive(nitori_driver::id::Numbered)]
    pub struct ZeroRttRejected;
}

impl Numbered for ZeroRttRejected {
    type Number = <number::ZeroRttRejected as Numbered>::Number;
}

impl ReactionPoint for ZeroRttRejected {
    type Payload<'a> = ();
}

impl Numbered for PacketNumberSpaceRetirement {
    type Number = <number::PacketNumberSpaceRetirement as Numbered>::Number;
}

impl Numbered for ZeroRttRejection {
    type Number = <number::ZeroRttRejection as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for PacketNumberSpaceRetirement
where
    T: Choices,
    P: LogicalPathKeys + crate::start::PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut crate::start::InitialPathStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for PacketNumberSpaceRetirement
where
    T: Choices,
    P: LogicalPathKeys + crate::start::PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for ZeroRttRejection
where
    T: Choices,
    P: LogicalPathKeys + crate::start::PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut crate::start::InitialPathStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self::NotRejected
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for ZeroRttRejection
where
    T: Choices,
    P: crate::start::PartStarts<T, P> + LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
