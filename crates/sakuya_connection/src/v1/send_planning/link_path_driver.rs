//! Create and end a planner with its link path in the driver.

use core::{
    marker::PhantomData,
    task::{Context, Poll},
};

use nitori_driver::{
    capability::EachByPart,
    component::{ArgsOf, Build, Component, EndCause, PartList},
    id::Numbered,
    need::{
        AtTarget, Cap, EachChild, ExactlyOne, Fire, Members, Mut, OwnKey, Pos, Ref,
        SequentialNeeds, Under, View,
    },
    nitori_hetero::List,
    react::{Reaction, ReactionPoint},
};

use crate::{
    clock::{InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    kind,
    part::DriverPart,
    role::{LinkPathRole, LinkPathRoleChanged},
    send_strategy::{
        DatagramLimits, DriverContent, LinkPathRoleKind, LinkPathSendPlanner, Observe,
        PacketOverheads, PlannedDatagram, SendIntentsOf, SendStrategy, SendStrategyTypes,
    },
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    v1::{
        Choices, CloseCauseOf, DriverConnectionArgs, Part,
        close::CloseReasonRecord,
        component_events::{CryptoOutputChanged, SendIntentsChanged},
        confirmation::HandshakeConfirmation,
        key_phase::KeyPhaseNumbers,
        send::{
            SendTypes,
            pending_driver::{DriverContentPlans, GatherDriverContents},
        },
        spaces::driver::PacketNumbers,
    },
};

use super::{
    HostSendStrategyTypes, LinkPathPlanner, LinkPathSendPlannerOf, PublisherOf, SendStrategyCore,
    SendStrategyOf, SendStrategyPublisher,
};

use super::{SendKeyLevels, link_path_packet_overheads};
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
    /// Keep the sender's waker while its link is holding a batch.
    #[doc(hidden)]
    pub fn keep_send_waker(&mut self, waker: &core::task::Waker) {
        let planner = self.0.as_mut().expect("a live link path has its planner");
        planner.keep_waker(waker);
    }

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

fn take_contents<T: Choices, P>(
    planner: &mut DriverLinkPathPlannerOf<T, P>,
) -> Option<DriverContent<Intents<T, P>>>
where
    SendTypes<T, P>: HostSendStrategyTypes,
{
    let planner = planner.0.as_mut()?;
    let mut content = core::mem::take(&mut planner.driver);
    content.clear();
    Some(content)
}

fn publish_contents<T: Choices, P>(
    planner: &mut DriverLinkPathPlannerOf<T, P>,
    content: DriverContent<Intents<T, P>>,
) where
    SendTypes<T, P>: HostSendStrategyTypes,
    <SendTypes<T, P> as SendStrategyTypes>::FrameSourceId: PartialEq,
{
    let Some(planner) = planner.0.as_mut() else {
        return;
    };
    let (role, limits, overheads) = (planner.role, planner.limits, planner.overheads);
    planner.observe_contents::<SendTypes<T, P>>(content, role, limits.as_ref(), overheads.as_ref());
}

type LinkContentsSteps<I> = <<<I as Pos>::Inner as Pos>::Inner as Pos>::Inner;
type GatherContentsPosition<I> = <<<LinkContentsSteps<I> as Pos>::Tail as Pos>::Head as Pos>::Inner;
type ContentObservationTypes<T, P, Q, Gather> = fn() -> (T, P, Q, Gather);

/// Observe ready CRYPTO and the other pending contents of each link path in order.
#[doc(hidden)]
pub struct ObserveDescendantContentsWithNeeds<T, P, Q, Gather>(
    PhantomData<ContentObservationTypes<T, P, Q, Gather>>,
);

#[nitori_driver::export_needs(export)]
impl<T, P, Q: 'static, Gather> Reaction<CryptoOutputChanged>
    for ObserveDescendantContentsWithNeeds<T, P, Q, Gather>
where
    T: Choices,
    P: SendIntentsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes + SendStrategyTypes<SendIntents = P::SendIntents>,
    <SendTypes<T, P> as SendStrategyTypes>::FrameSourceId: PartialEq,
    DriverLinkPathPlannerOf<T, P>: 'static,
    Intents<T, P>: 'static,
    Gather: GatherDriverContents<P::SendIntents, Q>,
{
    type Needs = EachChild<
        HandshakeConfirmation,
        KeyPhaseNumbers,
        EachChild<
            KeyPhaseNumbers,
            LinkPathRole<InstantOf<T>>,
            SequentialNeeds<List![Mut<DriverLinkPathPlannerOf<T, P>>, Cap<Gather>,]>,
        >,
    >;

    fn run<I: Pos>(mut paths: View<'_, Self::Needs, I>, _: ()) {
        paths.for_each_mut(|_, mut links| {
            links.for_each_mut(|_, mut steps| {
                let (content, gather) = steps.reborrow().next(take_contents::<T, P>);
                let Some(mut content) = content else { return };
                gather.next(|loan| Gather::gather::<GatherContentsPosition<I>>(loan, &mut content));
                steps.next(|planner| publish_contents::<T, P>(planner, content));
            });
        });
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
    let _ = planner.intents_changed(publisher.publisher_mut());
    Q::Branches::each(&mut contents, content);
    planner.poll_plan(core, publisher.publisher_mut(), content, cx)
}

/// Deliver publisher changes to each link path's planner.
#[doc(hidden)]
pub struct NotifySendIntents<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<SendIntentsChanged> for NotifySendIntents<T, P>
where
    T: Choices,
    P: 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    LinkPathSendPlannerOf<T, P>: 'static,
    PublisherOf<T, P>: 'static,
    Intents<T, P>: 'static,
{
    type Needs = EachChild<
        HandshakeConfirmation,
        PacketNumbers,
        EachChild<
            PacketNumbers,
            LinkPathRole<InstantOf<T>>,
            List![
                Mut<DriverLinkPathPlannerOf<T, P>>,
                Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
            ],
        >,
    >;

    fn run<I: Pos>(mut paths: View<'_, Self::Needs, I>, _: ()) {
        paths.for_each_mut(|_, mut links| {
            links.for_each_mut(
                |_, ::nitori_driver::nitori_hetero::list_pat![planner, publisher]| {
                    notify_intents_changed::<T, P>(planner, publisher);
                },
            );
        });
    }
}

pub(in crate::v1) fn notify_intents_changed<T, P>(
    planner: &mut DriverLinkPathPlannerOf<T, P>,
    publisher: &mut SendStrategyPublisher<PublisherOf<T, P>>,
) where
    T: Choices,
    SendTypes<T, P>: HostSendStrategyTypes,
{
    if let Some(planner) = planner
        .0
        .as_mut()
        .filter(|planner| planner.role != LinkPathRoleKind::Draining)
    {
        let change = planner.planner.intents_changed(publisher.publisher_mut());
        planner.wake_if(change);
    }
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

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::LinkPath<T, P>>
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
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type BuildNeeds = ::nitori_driver::nitori_hetero::List![
        Mut<SendStrategyCore<SendStrategyOf<T, P>>>,
        OwnKey<LinkIdOf<T>>
    ];

    fn build<I: Pos>(
        start: &mut kind::LinkPathBuildStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![core, link]: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        let role = start.initial.role.kind();
        let identifier = P::link_path_identifier(start.path(), &link);
        let planner = match core.strategy_mut() {
            Some(strategy) => strategy.add_link_path(identifier, role),
            None => SendStrategyOf::<T, P>::default().add_link_path(identifier, role),
        };
        Self(Some(LinkPathPlanner::new(planner, role)))
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LinkPath<T, P>>
    for DriverLinkPathPlannerOf<T, P>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    SendTypes<T, P>: HostSendStrategyTypes,
    SendStrategyOf<T, P>: 'static,
    LinkPathSendPlannerOf<T, P>: 'static,
    Intents<T, P>: 'static,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = SequentialNeeds<
        nitori_hetero::List![
            nitori_hetero::List![Mut<Self>, Mut<SendStrategyCore<SendStrategyOf<T, P>>>],
            Fire<SendIntentsUnfulfilled<T, P>>,
        ],
    >;

    fn end<I: Pos>(needs: View<'_, Self::Needs, I>, _: EndCause<'_, ()>) {
        let (unfulfilled, notify) = needs.next(|::nitori_hetero::list_pat![planner, core]| {
            let planner = planner.0.take().expect("a link path's planner ends once");
            let mut unfulfilled = Vec::new();
            if let Some(strategy) = core.strategy_mut() {
                planner.planner.ended(strategy, &mut unfulfilled);
            }
            unfulfilled
        });
        if !unfulfilled.is_empty() {
            notify.next(|mut firing| firing.fire(&unfulfilled));
        }
    }
}

type PlannerRoleTypes<T, P, Q> = fn() -> (T, P, Q);

/// Tell the planner that its link path's role changed.
pub struct UpdatePlannerRole<T, P, Q>(PhantomData<PlannerRoleTypes<T, P, Q>>);

#[nitori_driver::export_needs(export)]
impl<T, P, Q> Reaction<LinkPathRoleChanged> for UpdatePlannerRole<T, P, Q>
where
    T: Choices,
    P: ConnectionErrorsOf + 'static,
    Q: 'static,
    SendTypes<T, P>: HostSendStrategyTypes + SendStrategyTypes<CloseCause = CloseCauseOf<T, P>>,
    PublisherOf<T, P>: 'static,
    SendStrategyOf<T, P>: 'static,
    LinkPathSendPlannerOf<T, P>: 'static,
    Intents<T, P>: 'static,
{
    type Needs = SequentialNeeds<
        nitori_driver::nitori_hetero::List![
            nitori_driver::nitori_hetero::List![
                Mut<DriverLinkPathPlannerOf<T, P>>,
                Ref<LinkPathRole<InstantOf<T>>>,
                Mut<SendStrategyCore<SendStrategyOf<T, P>>>,
                Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
            ],
            Fire<SendIntentsUnfulfilled<T, P>>,
            nitori_driver::nitori_hetero::List![
                Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
                Under<HandshakeConfirmation, Ref<DriverLinkPathPlannerOf<T, P>>>,
                Mut<SendStrategyCore<SendStrategyOf<T, P>>>,
                Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
            ],
        ],
    >;

    fn run<I: Pos>(needs: View<'_, Self::Needs, I>, _: ()) {
        let ((intents, draining), notify) = needs.next(
            |::nitori_hetero::list_pat![planner, role, core, publisher]| {
                let planner = planner
                    .0
                    .as_mut()
                    .expect("a live link path has its planner");
                let role = role.kind();
                let mut intents = Vec::new();
                if role != planner.role {
                    planner.role = role;
                    if let Some(strategy) = core.strategy_mut() {
                        let _ = planner.planner.role_changed(strategy, role, &mut intents);
                        let _ = planner.planner.intents_changed(publisher.publisher_mut());
                    }
                    planner.told_anew();
                    // The send call itself handles closing and draining.
                    planner.wake();
                }
                (intents, role == LinkPathRoleKind::Draining)
            },
        );
        let finish = if intents.is_empty() {
            notify.skip()
        } else {
            notify.next(|mut firing| firing.fire(&intents)).1
        };
        if draining {
            finish.next(
                |::nitori_hetero::list_pat![record, planners, core, publisher]| {
                    if core.strategy().is_some()
                        && planners.iter().all(|(_, planner)| {
                            planner
                                .0
                                .as_ref()
                                .is_none_or(|planner| planner.role == LinkPathRoleKind::Draining)
                        })
                    {
                        core.drop_strategy::<SendTypes<T, P>>(record.reason().cloned());
                        *publisher.publisher_mut() = PublisherOf::<T, P>::default();
                    }
                },
            );
        }
    }
}
