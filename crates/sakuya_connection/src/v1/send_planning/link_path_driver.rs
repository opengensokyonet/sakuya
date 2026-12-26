//! Create and end a planner with its link path in the driver.

mod send_side_end;
#[nitori_driver::reexport_declarations(Reaction)]
pub use send_side_end::UpdatePlannersOnSendSideEnd;

use crate::kind::PathEntryKey;
use core::{
    marker::PhantomData,
    task::{Context, Poll},
};

use nitori_driver::{
    capability::EachByPart,
    component::{ArgsOf, Build, Component, EndCause, PartList},
    id::Numbered,
    need::{
        AtTarget, BranchSource, Cap, EachChild, ExactlyOne, Fire, Members, Mut, OwnKey, Pos, Ref,
        Sequential, SequentialNeeds, Under, View,
    },
    nitori_hetero::{List, list_pat},
    react::{NodeEnding, Reaction, ReactionPoint},
};

use crate::{
    clock::{InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    kind,
    part::DriverPart,
    role::{ActiveLinkPath, ActiveLinkPathChanged, derive_link_path_role, driver::LinkPathExpiry},
    send_strategy::{
        DatagramLimits, DriverContent, LinkPathRoleKind, LinkPathSendPlanner, Observe,
        PacketOverheads, PlannedDatagram, SendIntentsOf, SendStrategy, SendStrategyTypes,
    },
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, DriverConnectionArgs, Part,
        advancing::cancel_driver::HandshakeCancellation,
        close::{
            CloseReasonRecord,
            roles_driver::{CloseMode, Disposition, disposition},
        },
        close_request::DatagramAcceptance,
        component_events::{CryptoOutputChanged, SendIntentsChanged},
        key_phase::KeyPhaseNumbers,
        recovery::{RttOf, driver::RecoveryRtt},
        send::{
            PendingProbePings, SendTypes,
            pending_driver::{DriverContentPlans, GatherDriverContents},
        },
        sending::LinkPathSendingLimits,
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
    protocol::{InitialKeysOf, OneRttKeyOf, ProtocolList, VersionOf},
    v1::{
        OwnZeroRttKeysOf, Side,
        common_choices::V1Choices,
        connection_ids::{LocalHandshakeConnectionId, PathDestinationConnectionIdsOf},
        keys::{HandshakeKeys, InitialKeySlot, OneRttKeys},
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
    /// The role the live planner was last told, if still open.
    pub fn role(&self) -> Option<LinkPathRoleKind> {
        self.0.as_ref().map(LinkPathPlanner::role)
    }

    /// Keep the sender's waker while its link is holding a batch.
    #[doc(hidden)]
    pub fn keep_send_waker(&mut self, waker: &core::task::Waker) {
        let planner = self.0.as_mut().expect("a live link path has its planner");
        planner.keep_waker(waker);
    }

    pub(in crate::v1) fn wake(&mut self) {
        if let Some(planner) = &mut self.0 {
            planner.wake();
        }
    }

    pub(super) fn take_for_end(&mut self) -> Option<LinkPathPlanner<P, J>> {
        self.0.take()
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

type LinkContentsSteps<I> = <<<<I as Pos>::Inner as Pos>::Inner as Pos>::Inner as Pos>::Inner;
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
    P: LogicalPathKeys + SendIntentsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes + SendStrategyTypes<SendIntents = P::SendIntents>,
    <SendTypes<T, P> as SendStrategyTypes>::FrameSourceId: PartialEq,
    DriverLinkPathPlannerOf<T, P>: 'static,
    Intents<T, P>: 'static,
    Gather: GatherDriverContents<P::SendIntents, Q>,
{
    type Needs = EachChild<
        DatagramAcceptance,
        PathEntryKey<P>,
        EachChild<
            PathEntryKey<P>,
            KeyPhaseNumbers,
            EachChild<
                KeyPhaseNumbers,
                PendingProbePings,
                SequentialNeeds<List![Mut<DriverLinkPathPlannerOf<T, P>>, Cap<Gather>,]>,
            >,
        >,
    >;

    fn run<I: Pos>(mut paths: View<'_, Self::Needs, I>, _: ()) {
        paths.for_each_mut(|_, mut children| {
            children.for_each_mut(|_, mut links| {
                links.for_each_mut(|_, mut steps| {
                    let (content, gather) = steps.reborrow().next(take_contents::<T, P>);
                    let Some(mut content) = content else { return };
                    gather.next(|loan| {
                        Gather::gather::<GatherContentsPosition<I>>(loan, &mut content)
                    });
                    steps.next(|planner| publish_contents::<T, P>(planner, content));
                });
            })
        });
    }
}

/// A datagram plan lent by this connection's planner and strategy core.
pub type DatagramPlanOf<'a, T, P> =
    <LinkPathSendPlannerOf<T, P> as LinkPathSendPlanner<SendTypes<T, P>>>::Plan<'a>;

/// The live header state read from a link path before planning, beside
/// the connection IDs of its send side.
pub type PathOverheadNeeds<T, P> = ::nitori_driver::nitori_hetero::List![
    Ref<PacketNumbers>,
    Ref<PathSendJournalsOf<T, P>>,
    Ref<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
    Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>,
    Ref<OwnZeroRttKeysOf<T, P>>,
    Ref<
        OneRttKeys<
            <T as StateMakerChoices>::Crypto,
            InstantOf<T>,
            VersionOf<P>,
            OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>,
        >,
    >,
    Ref<<<T as V1Choices>::Side as Side>::Own>,
    Ref<LocalHandshakeConnectionId>,
    OwnKey<LinkIdOf<T>>,
];

/// Measure the packet overheads at the current keys, numbers, path IDs and
/// Initial token. No key or packet number is consumed in the calculation.
/// Without a send side, no connection ID is offered; with one, `side` has
/// its connection IDs and its active link path.
pub fn path_packet_overheads<T, P, I: Pos>(
    side: Option<(&PathDestinationConnectionIdsOf<T>, Option<&LinkIdOf<T>>)>,
    ::nitori_driver::nitori_hetero::list_pat![
        numbers, journals, initial, handshake, early, one_rtt, own, local, link
    ]: View<'_, PathOverheadNeeds<T, P>, I>,
    max_len: usize,
) -> (Option<usize>, PacketOverheads)
where
    T: Choices,
    P: ProtocolList + LogicalPathKeys + FeedbackSummariesOf + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
{
    link_path_packet_overheads::<T, P>(
        side,
        local.get(),
        &link,
        &numbers.0,
        &journals.spaces,
        SendKeyLevels {
            initial: initial.send_keys().is_some(),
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
    poll_with_contents::<T, P>(
        planner,
        core,
        publisher,
        |content| Q::Branches::each(&mut contents, content),
        limits,
        overheads,
        cx,
    )
}

/// Gather from the live loan just before planning each datagram.
pub(in crate::v1) fn poll_with_contents<'a, T, P>(
    planner: &'a mut DriverLinkPathPlannerOf<T, P>,
    core: &'a mut Core<T, P>,
    publisher: &mut SendStrategyPublisher<PublisherOf<T, P>>,
    gather: impl FnOnce(&mut DriverContent<Intents<T, P>>),
    limits: DatagramLimits,
    overheads: PacketOverheads,
    cx: &mut Context<'_>,
) -> Poll<PlannedDatagram<DatagramPlanOf<'a, T, P>>>
where
    T: Choices,
    SendTypes<T, P>: HostSendStrategyTypes,
    LinkPathSendPlannerOf<T, P>: Observe<DatagramLimits> + Observe<PacketOverheads>,
{
    let Some(planner) = planner.0.as_mut() else {
        return Poll::Pending;
    };
    let core = core.strategy_mut();
    planner.observe_conditions(limits, overheads);
    let (planner, content) = planner.planner_and_driver_content();
    let _ = planner.intents_changed(publisher.publisher_mut());
    gather(content);
    planner.poll_plan(core, publisher.publisher_mut(), content, cx)
}

type IntentNotification<P, J, R> = List![
    Mut<DriverLinkPathPlanner<P, J>>,
    Under<DatagramAcceptance, Mut<SendStrategyPublisher<R>>>,
];

/// A handle can fire this point. Its external loan takes the planner
/// and the publisher on separate branches. Restore the same planner
/// even if its callback or waker unwinds through the notification.
struct NotifyingPlanner<'a, P: 'static, J: 'static, R: 'static, I: Pos, S: BranchSource> {
    planner: DriverLinkPathPlanner<P, J>,
    steps: Sequential<'a, IntentNotification<P, J, R>, I, S>,
}

impl<P, J, R, I: Pos, S: BranchSource> Drop for NotifyingPlanner<'_, P, J, R, I, S> {
    fn drop(&mut self) {
        // No tree edit can run between these branches.
        self.steps
            .reborrow()
            .next(|slot| slot.0 = self.planner.0.take());
    }
}

/// Deliver publisher changes to each link path's planner.
#[doc(hidden)]
pub struct NotifySendIntents<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<SendIntentsChanged> for NotifySendIntents<T, P>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    LinkPathSendPlannerOf<T, P>: 'static,
    PublisherOf<T, P>: 'static,
    Intents<T, P>: 'static,
{
    type Needs = EachChild<
        DatagramAcceptance,
        PathEntryKey<P>,
        EachChild<
            PathEntryKey<P>,
            PacketNumbers,
            EachChild<
                PacketNumbers,
                PendingProbePings,
                SequentialNeeds<
                    List![
                        Mut<DriverLinkPathPlannerOf<T, P>>,
                        Under<DatagramAcceptance, Mut<SendStrategyPublisher<PublisherOf<T, P>>>>,
                    ],
                >,
            >,
        >,
    >;

    fn run<I: Pos>(mut paths: View<'_, Self::Needs, I>, _: ()) {
        paths.for_each_mut(|_, mut children| {
            children.for_each_mut(|_, mut links| {
                links.for_each_mut(|_, mut steps| {
                    let (planner, _) = steps
                        .reborrow()
                        .next(|slot| DriverLinkPathPlanner(slot.0.take()));
                    let mut held = NotifyingPlanner { planner, steps };
                    held.steps.reborrow().skip().next(|mut publishers| {
                        if let Some((_, publisher)) = publishers.iter_mut().next() {
                            notify_intents_changed::<T, P>(&mut held.planner, publisher);
                        }
                    });
                });
            })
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
        Under<DatagramAcceptance, Mut<SendStrategyCore<SendStrategyOf<T, P>>>>,
        OwnKey<LinkIdOf<T>>
    ];

    fn build<I: Pos>(
        start: &mut kind::LinkPathBuildStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![mut cores, link]: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        let role = start.initial.role.initial_kind();
        let identifier = P::link_path_identifier(start.path(), &link);
        // Link paths are admitted only while the open node is present.
        let (_, core) = cores
            .iter_mut()
            .next()
            .expect("an admitted link path has a strategy");
        let planner = core.strategy_mut().add_link_path(identifier, role);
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
            nitori_hetero::List![Mut<Self>, Under<DatagramAcceptance, Mut<SendStrategyCore<SendStrategyOf<T, P>>>>],
            Fire<SendIntentsUnfulfilled<T, P>>,
        ],
    >;

    fn end<I: Pos>(needs: View<'_, Self::Needs, I>, _: EndCause<'_, ()>) {
        let (unfulfilled, notify) = needs.next(|::nitori_hetero::list_pat![planner, mut cores]| {
            let Some(planner) = planner.take_for_end() else {
                return Vec::new();
            };
            let mut unfulfilled = Vec::new();
            if let Some((_, core)) = cores.iter_mut().next() {
                planner.planner.ended(core.strategy_mut(), &mut unfulfilled);
            }
            unfulfilled
        });
        if !unfulfilled.is_empty() {
            notify.next(|mut firing| firing.fire(&unfulfilled));
        }
    }
}

type PlannerRoleTypes<T, P, Q> = fn() -> (T, P, Q);

/// Tell the planner that its link path's derived role changed during `Open`.
pub struct UpdatePlannerRole<T, P, Q>(PhantomData<PlannerRoleTypes<T, P, Q>>);

#[nitori_driver::export_needs(export)]
impl<T, P, Q> Reaction<ActiveLinkPathChanged> for UpdatePlannerRole<T, P, Q>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    Q: 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    PublisherOf<T, P>: 'static,
    SendStrategyOf<T, P>: 'static,
    LinkPathSendPlannerOf<T, P>: 'static,
    Intents<T, P>: 'static,
{
    type Needs = SequentialNeeds<
        nitori_driver::nitori_hetero::List![
            nitori_driver::nitori_hetero::List![
                OwnKey<LinkIdOf<T>>,
                Under<PathEntryKey<P>, Ref<ActiveLinkPath<LinkIdOf<T>>>>,
                Under<PendingProbePings, Ref<RecoveryRtt<RttOf<T, P>>>>,
                Ref<LinkPathExpiry<InstantOf<T>>>,
                Under<DatagramAcceptance, Ref<HandshakeCancellation>>,
                Under<DatagramAcceptance, Ref<LinkPathSendingLimits>>,
            ],
            nitori_driver::nitori_hetero::List![
                Mut<DriverLinkPathPlannerOf<T, P>>,
                Mut<PendingProbePings>,
                Under<DatagramAcceptance, List![
                    Mut<SendStrategyCore<SendStrategyOf<T, P>>>,
                    Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
                ]>,
            ],
            Fire<SendIntentsUnfulfilled<T, P>>,
        ],
    >;

    fn run<I: Pos>(needs: View<'_, Self::Needs, I>, _: ()) {
        let (role, next) = needs.next(|list_pat![link, sides, recovery, expiry, open, sending]| {
            let side = sides.iter().next();
            let has_send_side = side.is_some();
            let active_link = side.and_then(|(_, active)| active.link());
            derive_link_path_role(
                &link,
                active_link,
                has_send_side,
                !recovery.is_empty(),
                expiry.is_settling(),
                !open.is_empty(),
                !sending.is_empty(),
            )
        });
        let (intents, notify) = next.next(|list_pat![planner, pings, mut sending]| {
            let sending = sending
                .iter_mut()
                .next()
                .map(|(_, list_pat![core, publisher])| (&mut **core, &mut **publisher));
            apply_planner_role::<T, P>(planner, pings, sending, role)
        });
        if !intents.is_empty() {
            notify.next(|mut firing| firing.fire(&intents));
        }
    }
}

type LinkPlannerUpdateNeeds<T, P> = SequentialNeeds<
    List![
        List![
            Mut<DriverLinkPathPlannerOf<T, P>>,
            Mut<PendingProbePings>,
            Under<
                DatagramAcceptance,
                List![
                    Mut<SendStrategyCore<SendStrategyOf<T, P>>>,
                    Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
                ],
            >,
        ],
        Fire<SendIntentsUnfulfilled<T, P>>,
    ],
>;

type EntryPlannerNeeds<T, P> = EachChild<
    PathEntryKey<P>,
    PacketNumbers,
    EachChild<PacketNumbers, PendingProbePings, LinkPlannerUpdateNeeds<T, P>>,
>;

pub(super) fn close_wait_mode<T, P>(
    record: &CloseReasonRecord<CloseCauseOf<T, P>>,
    acceptance: DatagramAcceptance,
) -> Option<CloseMode>
where
    T: Choices,
    P: ConnectionErrorsOf,
{
    if !record.is_written() {
        return None;
    }
    match disposition::<T, P>(record, acceptance) {
        Some(Disposition::Wait(mode)) => Some(mode),
        Some(Disposition::End) | None => None,
    }
}

pub(super) fn update_entry_planners<T, P, I: Pos>(
    mut children: View<'_, EntryPlannerNeeds<T, P>, I>,
    role: LinkPathRoleKind,
) where
    T: Choices,
    P: LogicalPathKeys + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    PublisherOf<T, P>: 'static,
    SendStrategyOf<T, P>: 'static,
    LinkPathSendPlannerOf<T, P>: 'static,
    Intents<T, P>: 'static,
{
    children.for_each_mut(|_, mut links| {
        links.for_each_mut(|_, steps| {
            let (intents, notify) = steps.next(|list_pat![planner, pings, mut sending]| {
                let sending = sending
                    .iter_mut()
                    .next()
                    .map(|(_, list_pat![core, publisher])| (&mut **core, &mut **publisher));
                apply_planner_role::<T, P>(planner, pings, sending, role)
            });
            if !intents.is_empty() {
                notify.next(|mut firing| firing.fire(&intents));
            }
        });
    });
}

/// Update every surviving link path planner to `Closing` or `Draining` when
/// `Open` ends for a waiting close.
pub struct UpdatePlannersOnOpenEnd<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeEnding<kind::Open<T, P>>> for UpdatePlannersOnOpenEnd<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    PublisherOf<T, P>: 'static,
    SendStrategyOf<T, P>: 'static,
    LinkPathSendPlannerOf<T, P>: 'static,
    Intents<T, P>: 'static,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
                Ref<DatagramAcceptance>,
            ],
            EachChild<
                DatagramAcceptance,
                PathEntryKey<P>,
                SequentialNeeds<
                    List![
                        Under<PathEntryKey<P>, Ref<PathDestinationConnectionIdsOf<T>>>,
                        EachChild<
                            PathEntryKey<P>,
                            PacketNumbers,
                            EachChild<
                                PacketNumbers,
                                PendingProbePings,
                                SequentialNeeds<
                                    List![
                                        List![
                                            Mut<DriverLinkPathPlannerOf<T, P>>,
                                            Mut<PendingProbePings>,
                                            Under<
                                                DatagramAcceptance,
                                                List![
                                                    Mut<SendStrategyCore<SendStrategyOf<T, P>>>,
                                                    Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
                                                ],
                                            >,
                                        ],
                                        Fire<SendIntentsUnfulfilled<T, P>>,
                                    ],
                                >,
                            >,
                        >,
                    ],
                >,
            >,
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
        let (mode, next) = steps
            .next(|list_pat![record, acceptance]| close_wait_mode::<T, P>(record, *acceptance));
        let Some(mode) = mode else {
            return;
        };
        next.next(|mut entries| {
            entries.for_each_mut(|_, steps| {
                let (has_send_side, next) = steps.next(|sides| !sides.is_empty());
                let role = match mode {
                    CloseMode::Close if has_send_side => LinkPathRoleKind::Closing,
                    CloseMode::Close | CloseMode::Drain => LinkPathRoleKind::Draining,
                };
                next.next(|children| update_entry_planners::<T, P, _>(children, role));
            });
        });
    }
}

/// Update any remaining link path planner to `Draining` when `BeforeDraining`
/// ends for a waiting close.
pub struct UpdatePlannersOnBeforeDrainingEnd<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeEnding<kind::BeforeDraining<T, P>>>
    for UpdatePlannersOnBeforeDrainingEnd<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    PublisherOf<T, P>: 'static,
    SendStrategyOf<T, P>: 'static,
    LinkPathSendPlannerOf<T, P>: 'static,
    Intents<T, P>: 'static,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
                Ref<DatagramAcceptance>,
            ],
            EachChild<
                DatagramAcceptance,
                PathEntryKey<P>,
                EachChild<
                    PathEntryKey<P>,
                    PacketNumbers,
                    EachChild<
                        PacketNumbers,
                        PendingProbePings,
                        SequentialNeeds<
                            List![
                                List![
                                    Mut<DriverLinkPathPlannerOf<T, P>>,
                                    Mut<PendingProbePings>,
                                    Under<
                                        DatagramAcceptance,
                                        List![
                                            Mut<SendStrategyCore<SendStrategyOf<T, P>>>,
                                            Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
                                        ],
                                    >,
                                ],
                                Fire<SendIntentsUnfulfilled<T, P>>,
                            ],
                        >,
                    >,
                >,
            >,
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
        let (waiting, next) = steps.next(|list_pat![record, acceptance]| {
            close_wait_mode::<T, P>(record, *acceptance).is_some()
        });
        if !waiting {
            return;
        }
        next.next(|mut entries| {
            entries.for_each_mut(|_, children| {
                update_entry_planners::<T, P, _>(children, LinkPathRoleKind::Draining);
            });
        });
    }
}

type PlannerSending<'a, T, P> = (
    &'a mut SendStrategyCore<SendStrategyOf<T, P>>,
    &'a mut SendStrategyPublisher<PublisherOf<T, P>>,
);

fn apply_planner_role<T, P>(
    planner: &mut DriverLinkPathPlannerOf<T, P>,
    pings: &mut PendingProbePings,
    sending: Option<PlannerSending<'_, T, P>>,
    role: LinkPathRoleKind,
) -> Vec<Intents<T, P>>
where
    T: Choices,
    SendTypes<T, P>: HostSendStrategyTypes,
    PublisherOf<T, P>: 'static,
    SendStrategyOf<T, P>: 'static,
    LinkPathSendPlannerOf<T, P>: 'static,
    Intents<T, P>: 'static,
{
    if role != LinkPathRoleKind::Active {
        let _ = pings.set_requested(false);
    }
    let Some(planner) = planner.0.as_mut() else {
        return Vec::new();
    };
    let mut intents = Vec::new();
    if role != planner.role {
        planner.role = role;
        if let Some((core, publisher)) = sending {
            let _ = planner
                .planner
                .role_changed(core.strategy_mut(), role, &mut intents);
            let _ = planner.planner.intents_changed(publisher.publisher_mut());
        }
        planner.told_anew();
        // The send call itself handles closing and draining.
        planner.wake();
    }
    intents
}
