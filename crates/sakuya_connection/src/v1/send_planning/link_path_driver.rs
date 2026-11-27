//! Create and end a planner with its link path in the driver.

use core::{
    marker::PhantomData,
    task::{Context, Poll},
};

use frunk_core::{HList, hlist_pat};
use nitori_driver::{
    capability::{EachPiece, PieceList, PiecesOf},
    component::{ArgsOf, Build, Component, ComponentView, EndCause, PartList},
    id::Numbered,
    need::{At, AtTarget, Cap, ExactlyOne, Mut, OwnKey, Plus, Pos, Ref, View},
    react::{Reaction, ReactionPoint},
};

#[cfg(feature = "test-util")]
use nitori_driver::capability::Contributed;
#[cfg(feature = "test-util")]
use nitori_driver::need::{OneAtATime, Under};

use crate::{
    clock::{InstantOf, LinkIdOf},
    kind,
    part::DriverPart,
    role::{LinkPathRole, LinkPathRoleChanged},
    send_strategy::{
        DatagramLimits, DriverContent, LinkPathSendPlanner, Observe, PacketOverheads,
        PlannedDatagram, SendStrategy, SendStrategyTypes,
    },
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    v1::{
        Choices, DriverConnectionArgs, Part,
        send::{SendTypes, pending_driver::DriverContents},
        spaces::driver::PacketNumbers,
    },
};

use super::{
    HostSendStrategyTypes, LinkPathPlanner, LinkPathSendPlannerOf, PublisherOf, SendStrategyCore,
    SendStrategyOf, SendStrategyPublisher,
};

#[cfg(feature = "test-util")]
use super::{SendKeyLevels, link_path_packet_overheads};
#[cfg(feature = "test-util")]
use crate::{
    feedback::FeedbackSummariesOf,
    v1::{
        OwnZeroRttKeysOf, Side,
        common_choices::V1Choices,
        connection_ids::ConnectionIdsOf,
        keys::{HandshakeKeys, InitialKeys, OneRttKeys},
        spaces::send_journals_driver::PathSendJournalsOf,
        state_choices::{StateMakerChoices, StateSide},
    },
};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct LinkPathPlanner;
    #[derive(nitori_driver::id::Numbered)]
    pub struct SendIntentsUnfulfilled;
}

/// The live planner. Its end hook moves it out to return its intents.
pub struct DriverLinkPathPlanner<P, J>(Option<LinkPathPlanner<P, J>>);

impl<P, J> DriverLinkPathPlanner<P, J> {
    pub(super) fn wake(&mut self) {
        if let Some(planner) = &mut self.0 {
            planner.wake();
        }
    }

    #[cfg(feature = "test-util")]
    pub(in crate::v1) fn live_mut(&mut self) -> Option<&mut LinkPathPlanner<P, J>> {
        self.0.as_mut()
    }
}

impl<P, J> Numbered for DriverLinkPathPlanner<P, J> {
    type Number = <number::LinkPathPlanner as Numbered>::Number;
}

impl<P, J> AtTarget for DriverLinkPathPlanner<P, J> {
    type Count = ExactlyOne;
}

type Intents<T, P> = <SendTypes<T, P> as SendStrategyTypes>::SendIntents;
type Core<T, P> = SendStrategyCore<SendStrategyOf<T, P>>;
/// The planner of the choices and protocol parts, as the driver holds it.
pub type DriverLinkPathPlannerOf<T, P> =
    DriverLinkPathPlanner<LinkPathSendPlannerOf<T, P>, Intents<T, P>>;

#[cfg(feature = "test-util")]
type Contents<T, P, Q> = HList![Mut<DriverLinkPathPlannerOf<T, P>>, Contributed<DriverContents, Q>];

#[cfg(feature = "test-util")]
fn observe_contents<T, P, Q>(
    planner: &mut DriverLinkPathPlannerOf<T, P>,
    mut pieces: PiecesOf<'_, Q, DriverContents>,
) where
    T: Choices,
    SendTypes<T, P>: HostSendStrategyTypes,
    <SendTypes<T, P> as SendStrategyTypes>::FrameSourceId: PartialEq,
    Q: PieceList<DriverContents>,
    for<'t> PiecesOf<'t, Q, DriverContents>:
        EachPiece<DriverContents, DriverContent<Intents<T, P>>>,
{
    let Some(planner) = planner.live_mut() else {
        return;
    };
    let mut content = core::mem::take(&mut planner.driver);
    content.clear();
    pieces.each_piece(&mut content);
    let (role, limits, overheads) = (planner.role, planner.limits, planner.overheads);
    planner.observe_contents::<SendTypes<T, P>>(content, role, limits.as_ref(), overheads.as_ref());
}

/// Observe a change in ready frames shared by all link paths below a node.
#[cfg(feature = "test-util")]
#[allow(clippy::type_complexity)]
pub struct ObserveDescendantContents<T, P, Q, A>(PhantomData<fn() -> (T, P, Q, A)>);

#[cfg(feature = "test-util")]
impl<T, P, Q, A, E> Reaction<E> for ObserveDescendantContents<T, P, Q, A>
where
    T: Choices,
    P: 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    <SendTypes<T, P> as SendStrategyTypes>::FrameSourceId: PartialEq,
    DriverLinkPathPlannerOf<T, P>: 'static,
    Q: PieceList<DriverContents> + 'static,
    A: 'static,
    E: for<'a> ReactionPoint<Payload<'a> = ()>,
    for<'t> PiecesOf<'t, Q, DriverContents>:
        EachPiece<DriverContents, DriverContent<Intents<T, P>>>,
{
    type Needs = HList![Under<A, OneAtATime<At<DriverLinkPathPlannerOf<T, P>, Contents<T, P, Q>>>>];

    fn run<I: Pos>(hlist_pat![mut paths]: View<'_, Self::Needs, I>, _: ()) {
        paths.for_each_mut(|_, hlist_pat![planner, pieces]| {
            observe_contents::<T, P, Q>(planner, pieces)
        });
    }
}

/// A datagram plan lent by this connection's planner and strategy core.
pub type DatagramPlanOf<'a, T, P> =
    <LinkPathSendPlannerOf<T, P> as LinkPathSendPlanner<SendTypes<T, P>>>::Plan<'a>;

/// The live header state read from a link path before planning.
#[cfg(feature = "test-util")]
pub type PathOverheadNeeds<T, P> = HList![
    Ref<ConnectionIdsOf<T>>,
    Ref<PacketNumbers>,
    Ref<PathSendJournalsOf<T, P>>,
    Ref<InitialKeys<<T as StateMakerChoices>::Crypto>>,
    Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto>>,
    Ref<OwnZeroRttKeysOf<T>>,
    Ref<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
    Ref<<<T as V1Choices>::Side as Side>::Own>,
    OwnKey<LinkIdOf<T>>,
];

/// Measure the packet overheads at the current keys, numbers, path IDs and
/// Initial token. No key or packet number is consumed in the calculation.
#[cfg(feature = "test-util")]
pub fn path_packet_overheads<T, P, I: Pos>(
    hlist_pat![
        ids, numbers, journals, initial, handshake, early, one_rtt, own, link
    ]: View<'_, PathOverheadNeeds<T, P>, I>,
    max_len: usize,
) -> (Option<usize>, PacketOverheads)
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + 'static,
{
    link_path_packet_overheads::<T, P>(
        ids,
        &link,
        &numbers.0,
        &journals.0,
        SendKeyLevels {
            initial: initial.send().is_some(),
            handshake: handshake.send().is_some(),
            zero_rtt: <T::Side as StateSide>::zero_rtt_send_keys(early).is_some(),
            one_rtt: one_rtt.send().is_some(),
        },
        <T::Side as Side>::initial_token(own).len(),
        max_len,
    )
}

/// Gather the driver's pending frames and ask this link path for a plan.
/// The plan borrows the planner and core. The component reads and the
/// publisher used for planning are released before the plan is filled.
pub fn poll_datagram_plan<'a, T, P, Q>(
    planner: &'a mut DriverLinkPathPlannerOf<T, P>,
    core: &'a mut Core<T, P>,
    publisher: &mut SendStrategyPublisher<PublisherOf<T, P>>,
    mut pieces: PiecesOf<'_, Q, DriverContents>,
    limits: DatagramLimits,
    overheads: PacketOverheads,
    cx: &mut Context<'_>,
) -> Poll<PlannedDatagram<DatagramPlanOf<'a, T, P>>>
where
    T: Choices,
    SendTypes<T, P>: HostSendStrategyTypes,
    LinkPathSendPlannerOf<T, P>: Observe<DatagramLimits> + Observe<PacketOverheads>,
    Q: PieceList<DriverContents>,
    for<'p> PiecesOf<'p, Q, DriverContents>:
        EachPiece<DriverContents, DriverContent<Intents<T, P>>>,
{
    let Some(planner) = planner.0.as_mut() else {
        return Poll::Pending;
    };
    let Some(core) = core.strategy_mut() else {
        planner.keep_waker(cx.waker());
        return Poll::Pending;
    };
    planner.observe_conditions(limits, overheads);
    let (planner, content) = planner.planner_and_driver_content();
    pieces.each_piece(content);
    planner.poll_plan(core, publisher.publisher_mut(), content, cx)
}

/// The intents which a link path returned as ended after a change or removal.
pub struct SendIntentsUnfulfilled<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P> Numbered for SendIntentsUnfulfilled<T, P> {
    type Number = <number::SendIntentsUnfulfilled as Numbered>::Number;
}

impl<T: Choices, P: 'static> ReactionPoint for SendIntentsUnfulfilled<T, P>
where
    SendTypes<T, P>: SendStrategyTypes,
    Intents<T, P>: 'static,
{
    type Payload<'a> = &'a [Intents<T, P>];
}

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::LinkPath<T, P>>
    for DriverLinkPathPlannerOf<T, P>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    SendTypes<T, P>:
        HostSendStrategyTypes + SendStrategyTypes<LinkPathIdentifier = LinkPathIdentifierOf<T, P>>,
    SendStrategyOf<T, P>: 'static,
    LinkPathSendPlannerOf<T, P>: 'static,
    Intents<T, P>: 'static,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type BuildNeeds =
        HList![Mut<Core<T, P>>, At<PacketNumbers, OwnKey<PathKey<P>>>, OwnKey<LinkIdOf<T>>];

    fn build<I: Pos>(
        start: &mut kind::LinkPathStart<T::Link, InstantOf<T>>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        hlist_pat![core, path, link]: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        let role = start.role.kind();
        let identifier = P::link_path_identifier(&path, &link);
        let planner = match core.strategy_mut() {
            Some(strategy) => strategy.add_link_path(identifier, role),
            None => SendStrategyOf::<T, P>::default().add_link_path(identifier, role),
        };
        Self(Some(LinkPathPlanner::new(planner, role)))
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::LinkPath<T, P>>
    for DriverLinkPathPlannerOf<T, P>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    SendTypes<T, P>: HostSendStrategyTypes,
    SendStrategyOf<T, P>: 'static,
    LinkPathSendPlannerOf<T, P>: 'static,
    Intents<T, P>: 'static,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = Plus<HList![Mut<Core<T, P>>, Cap<SendIntentsUnfulfilled<T, P>>]>;

    fn end<I: Pos>(
        frunk_core::hlist::HCons {
            head: planner,
            tail: mut needs,
        }: ComponentView<'_, Self, Self::Needs, I>,
        _: EndCause<'_, ()>,
    ) {
        let planner = planner.0.take().expect("a link path's planner ends once");
        let mut intents = Vec::new();
        if let Some(strategy) = needs.take::<Mut<Core<T, P>>, _>().strategy_mut() {
            planner.planner.ended(strategy, &mut intents);
        }
        if !intents.is_empty() {
            needs
                .take::<Cap<SendIntentsUnfulfilled<T, P>>, _>()
                .fire(&intents);
        }
    }
}

type RoleNeeds<T, P> = HList![
    Mut<DriverLinkPathPlannerOf<T, P>>,
    Ref<LinkPathRole<InstantOf<T>>>,
    Mut<Core<T, P>>
];

/// Tell the planner that its link path's role changed.
pub struct UpdatePlannerRole<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P> Reaction<LinkPathRoleChanged> for UpdatePlannerRole<T, P>
where
    T: Choices,
    P: 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    SendStrategyOf<T, P>: 'static,
    LinkPathSendPlannerOf<T, P>: 'static,
    Intents<T, P>: 'static,
{
    type Needs = Plus<HList![RoleNeeds<T, P>, Cap<SendIntentsUnfulfilled<T, P>>]>;

    fn run<I: Pos>(mut needs: View<'_, Self::Needs, I>, _: ()) {
        let hlist_pat![planner, role, core] = needs.take::<RoleNeeds<T, P>, _>();
        let planner = planner
            .0
            .as_mut()
            .expect("a live link path has its planner");
        let role = role.kind();
        if role == planner.role {
            return;
        }
        planner.role = role;
        let mut intents = Vec::new();
        if let Some(strategy) = core.strategy_mut() {
            let changed = planner.planner.role_changed(strategy, role, &mut intents);
            planner.wake_if(changed);
        }
        planner.told_anew();
        if !intents.is_empty() {
            needs
                .take::<Cap<SendIntentsUnfulfilled<T, P>>, _>()
                .fire(&intents);
        }
    }
}
