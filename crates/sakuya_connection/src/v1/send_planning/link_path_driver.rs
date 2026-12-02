//! Create and end a planner with its link path in the driver.

use core::{
    marker::PhantomData,
    task::{Context, Poll},
};

use nitori_driver::{
    capability::EachByPart,
    component::{ArgsOf, Build, Component, ComponentView, EndCause, PartList},
    id::Numbered,
    need::{AtTarget, ExactlyOne, Mut, Need, OwnKey, Pos, Ref, View},
    react::{Reaction, ReactionPoint},
};

use crate::{
    clock::{InstantOf, LinkIdOf},
    kind,
    part::DriverPart,
    role::LinkPathRoleChanged,
    send_strategy::{
        DatagramLimits, LinkPathSendPlanner, Observe, PacketOverheads, PlannedDatagram,
        SendStrategy, SendStrategyTypes,
    },
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    v1::{
        Choices, DriverConnectionArgs, Part,
        send::{SendTypes, pending_driver::DriverContentPlans},
        spaces::driver::PacketNumbers,
    },
};

use super::{
    HostSendStrategyTypes, LinkPathPlanner, LinkPathSendPlannerOf, PublisherOf, SendStrategyCore,
    SendStrategyOf, SendStrategyPublisher,
};

use super::{SendKeyLevels, link_path_packet_overheads};
use crate::v1::recovery::projection::{ComponentInputs, ComponentProjection};
use crate::v1::sending::planned_batch::{DescendantContentPhases, PlannerRolePhases};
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

fn observe_contents<T, P, Q>(planner: &mut DriverLinkPathPlannerOf<T, P>, mut contents: Q::Loan<'_>)
where
    T: Choices,
    SendTypes<T, P>: HostSendStrategyTypes,
    <SendTypes<T, P> as SendStrategyTypes>::FrameSourceId: PartialEq,
    Q: DriverContentPlans<Intents<T, P>>,
{
    let Some(planner) = planner.0.as_mut() else {
        return;
    };
    let mut content = core::mem::take(&mut planner.driver);
    content.clear();
    Q::Branches::each(&mut contents, &mut content);
    let (role, limits, overheads) = (planner.role, planner.limits, planner.overheads);
    planner.observe_contents::<SendTypes<T, P>>(content, role, limits.as_ref(), overheads.as_ref());
}

type ContentObservationTypes<T, P, Q> = fn() -> (T, P, Q);

/// Observe a change in ready frames shared by all link paths below a node.
pub struct ObserveDescendantContents<T, P, Q>(PhantomData<ContentObservationTypes<T, P, Q>>);

impl<T, P, Q, E> Reaction<E> for ObserveDescendantContents<T, P, Q>
where
    T: Choices,
    P: 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    <SendTypes<T, P> as SendStrategyTypes>::FrameSourceId: PartialEq,
    DriverLinkPathPlannerOf<T, P>: 'static,
    Q: DriverContentPlans<Intents<T, P>> + ComponentProjection<Self>,
    for<'a> <Q as ComponentProjection<Self>>::Loan<'a>: DescendantContentPhases<T, P, Q>,
    Intents<T, P>: 'static,
    E: for<'a> ReactionPoint<Payload<'a> = ()>,
{
    type Needs = ComponentInputs<Q, Self>;
    fn run<I: Pos>(mut paths: View<'_, Self::Needs, I>, _: ()) {
        paths.for_each_planner(observe_contents::<T, P, Q>);
    }
}

/// A datagram plan lent by this connection's planner and strategy core.
pub type DatagramPlanOf<'a, T, P> =
    <LinkPathSendPlannerOf<T, P> as LinkPathSendPlanner<SendTypes<T, P>>>::Plan<'a>;

/// The live header state read from a link path before planning.
pub type PathOverheadNeeds<T, P> = ::nitori_driver::nitori_hetero::List![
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
pub fn path_packet_overheads<T, P, I: Pos>(
    ::nitori_driver::nitori_hetero::list_pat![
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
    mut contents: Q::Loan<'_>,
    limits: DatagramLimits,
    overheads: PacketOverheads,
    cx: &mut Context<'_>,
) -> Poll<PlannedDatagram<DatagramPlanOf<'a, T, P>>>
where
    T: Choices,
    SendTypes<T, P>: HostSendStrategyTypes,
    LinkPathSendPlannerOf<T, P>: Observe<DatagramLimits> + Observe<PacketOverheads>,
    Q: DriverContentPlans<Intents<T, P>>,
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
    Q::Branches::each(&mut contents, content);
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
    type BuildNeeds = ::nitori_driver::nitori_hetero::List![
        Mut<Core<T, P>>,
        OwnKey<PathKey<P>>,
        OwnKey<LinkIdOf<T>>
    ];

    fn build<I: Pos>(
        start: &mut kind::LinkPathStart<T::Link, InstantOf<T>>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![core, path, link]: View<'_, Self::BuildNeeds, I>,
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

/// The core borrowed by an ending planner and the intents it returns to the binding.
pub struct PlannerEndFields<'a, S, J> {
    /// The connection's send strategy used to retire this link path's planner.
    pub core: &'a mut SendStrategyCore<S>,
    /// Intents the binding reports after the planner releases the strategy.
    pub unfulfilled: &'a mut Vec<J>,
}

/// The local borrow for a link path's planner callback.
pub struct PlannerEndNeeds<S, J>(PhantomData<fn() -> (S, J)>);

impl<S: 'static, J: 'static> Need for PlannerEndNeeds<S, J> {
    type View<'a, I: Pos> = PlannerEndFields<'a, S, J>;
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
    type Needs = PlannerEndNeeds<SendStrategyOf<T, P>, Intents<T, P>>;

    fn end<I: Pos>(
        ComponentView {
            state: planner,
            needs: PlannerEndFields { core, unfulfilled },
        }: ComponentView<'_, Self, Self::Needs, I>,
        _: EndCause<'_, ()>,
    ) {
        let planner = planner.0.take().expect("a link path's planner ends once");
        if let Some(strategy) = core.strategy_mut() {
            planner.planner.ended(strategy, unfulfilled);
        }
    }
}

type PlannerRoleTypes<T, P, Q> = fn() -> (T, P, Q);

/// Tell the planner that its link path's role changed.
pub struct UpdatePlannerRole<T, P, Q>(PhantomData<PlannerRoleTypes<T, P, Q>>);

impl<T, P, Q> Reaction<LinkPathRoleChanged> for UpdatePlannerRole<T, P, Q>
where
    T: Choices,
    P: 'static,
    Q: ComponentProjection<Self>,
    for<'a> Q::Loan<'a>: PlannerRolePhases<T, P>,
    SendTypes<T, P>: HostSendStrategyTypes,
    SendStrategyOf<T, P>: 'static,
    LinkPathSendPlannerOf<T, P>: 'static,
    Intents<T, P>: 'static,
{
    type Needs = ComponentInputs<Q, Self>;

    fn run<I: Pos>(mut needs: View<'_, Self::Needs, I>, _: ()) {
        let ::nitori_hetero::list_pat![planner, role, core] = needs.fields();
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
            needs.unfulfilled(&intents);
        }
    }
}

/// Bind a link path's planner and run its unfulfilled-intents reactions
/// after the planner and core are released, in the same driver batch.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_link_path_planner {
    ($plan:ident, $q:ty, $choices:ty, $parts:ty, $runner:ty) => {
        struct $plan;

        impl ::nitori_driver::call::BindComponent<
            $q,
            $crate::kind::LinkPath<$choices, $parts>,
            $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>,
            $crate::v1::send_planning::DriverLinkPathPlannerOf<$choices, $parts>,
        > for $plan {
            fn bind<R>(
                mut root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>,
                    $crate::kind::LinkPath<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(
                    ::nitori_driver::component::ComponentView<
                        'a,
                        $crate::v1::send_planning::DriverLinkPathPlannerOf<$choices, $parts>,
                        <$crate::v1::send_planning::DriverLinkPathPlannerOf<$choices, $parts> as
                            ::nitori_driver::component::Component<
                                $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>,
                                ::nitori_driver::call::PartsOf<$q>,
                                $crate::kind::LinkPath<$choices, $parts>,
                            >>::Needs,
                        ::nitori_driver::need::EmptyPos,
                    >,
                ) -> R,
            ) -> Option<R> {
                use ::nitori_driver::{
                    component::ComponentView,
                    driver::{OperationView, ScopedOperation},
                };
                type Kind = $crate::kind::LinkPath<$choices, $parts>;

                let mut unfulfilled = Vec::new();
                let result = {
                    let view = <$q as OperationView<Kind>>::view(root.reborrow(), at, context)?;
                    f(ComponentView {
                        state: view.planner,
                        needs: $crate::v1::sending::planned_batch::PlannerEndFields {
                            core: view.parent.parent.send_strategy,
                            unfulfilled: &mut unfulfilled,
                        },
                    })
                };
                if !unfulfilled.is_empty() {
                    <$runner as ScopedOperation<$q, Kind>>::lend(root, at, context, |mut firing| {
                        firing.fire(&unfulfilled)
                    }).flatten()?;
                }
                Some(result)
            }
        }
    };
}
