//! Retire discarded packet number spaces in the connection driver.

use core::marker::PhantomData;

use frunk_core::{HList, hlist::HNil, hlist_pat};
use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{At, Cap, Mut, OneAtATime, Plus, Pos, Ref, Under, View, WakerOf},
    react::{Reaction, ReactionPoint},
};
use nitori_driver_timer::TimerTable;
use sakuya_recovery_v1::{
    factory::LendCongestion,
    packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaces},
};

use crate::{
    clock::{ConnectionChoices, InstantOf},
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    kind::{self, ConnectionPriority},
    part::DriverPart,
    share::LogicalPathKeys,
    v1::{
        Choices, DriverConnectionArgs, Part,
        component_events::{
            AckPendingChanged, KeysDiscarded, ZeroRttRejected,
            level::{Handshake, Initial},
        },
        confirmation::HandshakeConfirmation,
        keys::{HandshakeKeys, InitialKeys},
        pto::driver::ProbeTimeoutInputsChanged,
        recovery::{
            CongestionPartOf, OthersOf, RecoveryFactoryOf, RttOf, driver::RecoveryRtt,
            retirement_driver::RetireRecoverySpace, timeout_driver::RecoveryPeerLimits,
        },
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
    Initial,
    Handshake,
}

impl RetiringSpace {
    pub(in crate::v1) fn kind(self) -> PacketNumberSpaceKind {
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

#[derive(Numbered)]
pub struct RetirePathSpace;

impl ReactionPoint for RetirePathSpace {
    type Payload<'a> = (RetiringSpace, RecoveryPeerLimits);
}

/// Retire a space on every logical path when its keys are fully discarded.
pub struct RetireDiscardedSpace<T>(PhantomData<fn() -> T>);

type EachPath = Under<HandshakeConfirmation, OneAtATime<At<PacketNumbers, Cap<RetirePathSpace>>>>;

impl<T: Choices> Reaction<KeysDiscarded<Initial>> for RetireDiscardedSpace<T> {
    type Needs = HList![
        Ref<InitialKeys<T::Crypto>>,
        Ref<RecoveryPeerLimits>,
        EachPath
    ];

    fn run<I: Pos>(hlist_pat![keys, peer, mut paths]: View<'_, Self::Needs, I>, _: ()) {
        if matches!(keys, InitialKeys::Discarded) {
            paths.for_each_mut(|_, mut retire| retire.fire((RetiringSpace::Initial, *peer)));
        }
    }
}

impl<T: Choices> Reaction<KeysDiscarded<Handshake>> for RetireDiscardedSpace<T> {
    type Needs = HList![
        Ref<HandshakeKeys<T::Crypto>>,
        Ref<RecoveryPeerLimits>,
        EachPath
    ];

    fn run<I: Pos>(hlist_pat![keys, peer, mut paths]: View<'_, Self::Needs, I>, _: ()) {
        if matches!(keys, HandshakeKeys::Discarded) {
            paths.for_each_mut(|_, mut retire| retire.fire((RetiringSpace::Handshake, *peer)));
        }
    }
}

pub struct RemovePathSpace<T, P>(PhantomData<fn() -> (T, P)>);

type Recoveries<T, P, N> = Under<PacketNumbers, OneAtATime<At<RecoveryRtt<RttOf<T, P>>, Cap<N>>>>;

type PathSpaces<T, P> = HList![
    Mut<PacketNumbers>,
    Mut<PathReceiveJournals<InstantOf<T>>>,
    Mut<PathSendJournalsOf<T, P>>,
    Mut<PathAckObligationsOf<T>>,
    HList![
        Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
        WakerOf<PathAckObligationsOf<T>>
    ],
];

impl<T, P> Reaction<RetirePathSpace> for RemovePathSpace<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Needs = Plus<
        HList![
            Ref<PacketNumbers>,
            Recoveries<T, P, RetireRecoverySpace>,
            PathSpaces<T, P>,
            Recoveries<T, P, ProbeTimeoutInputsChanged>,
            Cap<AckPendingChanged>,
        ],
    >;

    fn run<I: Pos>(
        mut needs: View<'_, Self::Needs, I>,
        (space, peer): (RetiringSpace, RecoveryPeerLimits),
    ) {
        if needs
            .take::<Ref<PacketNumbers>, _>()
            .0
            .get(space.kind())
            .is_none()
        {
            return;
        }
        needs
            .take::<Recoveries<T, P, RetireRecoverySpace>, _>()
            .for_each_mut(|_, mut retire| retire.fire((space, peer)));
        {
            let hlist_pat![numbers, received, sent, acks, timer] =
                needs.take::<PathSpaces<T, P>, _>();
            space.take(&mut numbers.0);
            space.take(&mut received.0);
            space.take(&mut sent.0);
            space.take(&mut acks.spaces);
            acks.update_timer::<<T as ConnectionChoices>::Clock>(timer);
        }
        needs
            .take::<Recoveries<T, P, ProbeTimeoutInputsChanged>, _>()
            .for_each_mut(|_, mut refresh| refresh.fire(peer));
        needs.take::<Cap<AckPendingChanged>, _>().fire(());
    }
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
        _: View<'_, HNil, I>,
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
        _: View<'_, HNil, I>,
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
