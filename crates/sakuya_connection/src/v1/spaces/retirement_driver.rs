//! Retire discarded packet number spaces in the connection driver.

use core::marker::PhantomData;

use nitori_driver::{
    call::Composition,
    component::{ArgsOf, Build, Component, PartList},
    driver::{ScopedNeed, ScopedOperation},
    id::Numbered,
    need::{ComponentWaker, Pos, View},
    react::{Reaction, ReactionPoint},
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::list::List0;
use sakuya_recovery_v1::packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaces};

use crate::{
    clock::InstantOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    kind::{self, ConnectionPriority},
    part::DriverPart,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, DriverConnectionArgs, Part,
        component_events::{
            KeysDiscarded, ZeroRttRejected,
            level::{Handshake, Initial},
        },
        keys::{HandshakeKeys, InitialKeys},
        recovery::timeout_driver::RecoveryPeerLimits,
        space_retirement::PacketNumberSpaceRetirement,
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

/// The root's packet space retirement phases.
#[doc(hidden)]
pub trait RetireDiscardedSpacePhases {
    /// Read peer limits if the keys are fully discarded.
    fn discarded_peer(&mut self, space: RetiringSpace) -> Option<RecoveryPeerLimits>;

    /// Fire the retirement point on each logical path in storage order.
    fn retire_paths(&mut self, space: RetiringSpace, peer: RecoveryPeerLimits);
}

/// Read peer limits if the level has no keys left, including receiving keys.
#[doc(hidden)]
pub fn discarded_space_peer<T: Choices>(
    initial: &InitialKeys<T::Crypto>,
    handshake: &HandshakeKeys<T::Crypto>,
    peer: &RecoveryPeerLimits,
    space: RetiringSpace,
) -> Option<RecoveryPeerLimits> {
    let discarded = match space {
        RetiringSpace::Initial => matches!(initial, InitialKeys::Discarded),
        RetiringSpace::Handshake => matches!(handshake, HandshakeKeys::Discarded),
    };
    discarded.then_some(*peer)
}

/// The composition's declared plans for packet-space retirement.
#[doc(hidden)]
pub trait SpaceRetirementPlans<T, P>: Composition
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type RootPlan: for<'a> ScopedOperation<Self, kind::Connection<T, P>, View<'a>: RetireDiscardedSpacePhases>
        + 'static;
    type PathPlan: for<'a> ScopedOperation<Self, kind::LogicalPath<T, P>, View<'a>: RemovePathSpacePhases>
        + 'static;
}

type SpaceRetirementTypes<T, P, Q> = fn() -> (T, P, Q);

/// Retire a space on every logical path when its keys are fully discarded.
#[doc(hidden)]
pub struct RetireDiscardedSpace<T, P, Q>(PhantomData<SpaceRetirementTypes<T, P, Q>>);

macro_rules! retire_discarded_space {
    ($level:ty, $space:ident) => {
        impl<T, P, Q> Reaction<KeysDiscarded<$level>> for RetireDiscardedSpace<T, P, Q>
        where
            T: Choices,
            P: LogicalPathKeys + PartStarts<T, P> + 'static,
            Q: SpaceRetirementPlans<T, P>,
        {
            type Needs = ScopedNeed<Q, kind::Connection<T, P>, Q::RootPlan>;

            fn run<I: Pos>(mut phases: View<'_, Self::Needs, I>, _: ()) {
                let space = RetiringSpace::$space;
                if let Some(peer) = phases.discarded_peer(space) {
                    phases.retire_paths(space, peer);
                }
            }
        }
    };
}

retire_discarded_space!(Initial, Initial);
retire_discarded_space!(Handshake, Handshake);

/// The fields cleared together when a packet number space retires.
#[doc(hidden)]
pub struct RetiredSpaceFields<'a, T, P>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf,
    FeedbackSummaryOf<T, P>: 'static,
{
    pub numbers: &'a mut PacketNumbers,
    pub received: &'a mut PathReceiveJournals<InstantOf<T>>,
    pub sent: &'a mut PathSendJournalsOf<T, P>,
    pub acks: &'a mut PathAckObligationsOf<T>,
    pub timers: &'a mut TimerTable<T::Clock, ConnectionPriority>,
    pub ack_waker: ComponentWaker,
}

impl<T, P> RetiredSpaceFields<'_, T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + FeedbackSummariesOf,
    FeedbackSummaryOf<T, P>: 'static,
{
    /// Clear the retired space from the logical path and update the ACK deadline.
    pub fn clear(self, space: RetiringSpace) {
        space.take(&mut self.numbers.0);
        space.take(&mut self.received.0);
        space.take(&mut self.sent.0);
        space.take(&mut self.acks.spaces);
        self.acks
            .update_timer::<T::Clock>(::nitori_driver::nitori_hetero::list![
                self.timers,
                self.ack_waker
            ]);
    }
}

/// The independently borrowed stages of retiring a space on one logical path.
#[doc(hidden)]
pub trait RemovePathSpacePhases {
    /// Check that the packet number space still exists.
    fn space_exists(&mut self, space: RetiringSpace) -> bool;

    /// Fire RetireRecoverySpace in link-path storage order for present recovery nodes.
    fn retire_recoveries(&mut self, space: RetiringSpace, peer: RecoveryPeerLimits);

    /// Clear the space and update the ACK timer through RetiredSpaceFields.
    fn clear_space(&mut self, space: RetiringSpace);

    /// Fire ProbeTimeoutInputsChanged in link-path storage order for present recovery nodes.
    fn refresh_probe_timeouts(&mut self, peer: RecoveryPeerLimits);

    /// Fire AckPendingChanged after the ACK fields have been released.
    fn ack_pending_changed(&mut self);
}

/// Retire a logical path's recovery state and packet number space.
#[doc(hidden)]
pub struct RemovePathSpace<T, P, Q>(PhantomData<SpaceRetirementTypes<T, P, Q>>);

impl<T, P, Q> Reaction<RetirePathSpace> for RemovePathSpace<T, P, Q>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    Q: SpaceRetirementPlans<T, P>,
{
    type Needs = ScopedNeed<Q, kind::LogicalPath<T, P>, Q::PathPlan>;

    fn run<I: Pos>(
        mut phases: View<'_, Self::Needs, I>,
        (space, peer): (RetiringSpace, RecoveryPeerLimits),
    ) {
        if !phases.space_exists(space) {
            return;
        }
        phases.retire_recoveries(space, peer);
        phases.clear_space(space);
        phases.refresh_probe_timeouts(peer);
        phases.ack_pending_changed();
    }
}

/// Declares the local phases of space retirement. The composition chooses the
/// separately fired recovery and ACK reaction plans.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_retiring_space_fields {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty, $row:ty, $check:ident, $clear:ident)
    ) => {
        $($callback)+! {
            $($state)* => [
                scoped [$check] [&'a <$row as
                    $crate::v1::LogicalPathSlots>::packet_numbers]
                    on [$crate::kind::LogicalPath<$choices, $parts>] {
                        |root, at, context| {
                            let view = <$q as ::nitori_driver::driver::OperationView<
                                $crate::kind::LogicalPath<$choices, $parts>
                            >>::view(root, at, context)?;
                            Some(&*view.packet_numbers)
                        }
                    }
                scoped [$clear] [$crate::v1::spaces::RetiredSpaceFields<'a, $choices, $parts>]
                    on [$crate::kind::LogicalPath<$choices, $parts>] {
                        |root, at, context| {
                            let view = <$q as ::nitori_driver::driver::OperationView<
                                $crate::kind::LogicalPath<$choices, $parts>
                            >>::view(root, at, context)?;
                            Some($crate::v1::spaces::RetiredSpaceFields {
                                numbers: view.packet_numbers,
                                received: view.receive_journals,
                                sent: view.send_journals,
                                acks: view.ack_obligations,
                                timers: view.parent.timers,
                                ack_waker: view.wakers.ack_obligations,
                            })
                        }
                    }
            ]
        }
    };
}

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

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::LogicalPath<T, P>>
    for PacketNumberSpaceRetirement
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut (),
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::LogicalPath<T, P>>
    for PacketNumberSpaceRetirement
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::LogicalPath<T, P>> for ZeroRttRejection
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut (),
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self::NotRejected
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::LogicalPath<T, P>> for ZeroRttRejection
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
