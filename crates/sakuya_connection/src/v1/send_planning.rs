//! The send strategy in the connection tree: its core and publisher until
//! draining, a send planner in each link path, and what each is
//! told when the components it follows change.
//!
//! Whoever changes a key, the handshake's confirmation, the record of why
//! the connection closed or a link path's role only changes its own
//! component and publishes what happened; the core and the planners
//! subscribe to those events and read the components again. Each remembers
//! what it told the strategy last, so the same fact is told once.

use crate::v1::common_choices::{CommonHostChoices, CommonSide};

use core::{fmt, task::Waker};

use sakuya_packet_protection_v1::{backend::AEAD_TAG_LEN, packet_number::TruncatedPacketNumber};
use sakuya_var_int::{VarInt, VarIntWidth};

use sakuya_wire_v1::connection_id::ConnectionId;
use sakuya_wire_v1::header::SAMPLE_DISTANCE;
use sakuya_wire_v1::{encryption_level::EncryptionLevel, packet_number::PacketNumber, role::Role};

use sakuya_recovery_v1::{
    packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaceState, PacketNumberSpaces},
    send_journals::SendJournals,
};

use sakuya_stream_v1::connection::CloseReason;

use super::{
    Choices,
    component_events::SendIntentsChanged,
    connection_ids::{PathDestinationConnectionIdsOf, ResetTokenRegistrarOf},
    send::SendTypes,
    spaces::SendJournalsOf,
};
use crate::v1::HostOf;
use crate::{
    clock::{InstantOf, LinkIdOf},
    component_event::Happened,
    connection_id::{DestinationConnectionIdStrategy, datagram::kept_for_active},
    feedback::FeedbackSummariesOf,
    send_strategy::{
        AnyActiveLinkPath, DatagramLimits, DriverContent, EmptyDatagramNeed, FrameSourceSet,
        HoldWakes, IntentPublisher, IntentState, IntentTicketChanges, IntentTicketRelease,
        IntentTicketResize, IntentTicketState, IntentTicketWithdraw, LinkPathRoleKind,
        MinimumLengths, Observe, PacketOverheads, PlacedPublisher, PlanChange, PlannedPacketKind,
        PublishOutcome, PublishTo, SendIntent, SendIntentHandle, SendIntentPublisher, SendStrategy,
        SendStrategyTypes, SharedPublishTo, SharedSendStrategy,
        congestion_window::AnswerCongestionWindow,
    },
};

pub(super) mod core_driver;
pub(super) mod driver;
#[doc(hidden)]
pub use driver::BuildSendStrategy;
pub(super) mod link_path_driver;
pub(super) mod unfulfilled_driver;
#[cfg(feature = "test-util")]
#[doc(hidden)]
pub use core_driver::SendKeysChanged;
#[doc(hidden)]
pub use link_path_driver::{DatagramPlanOf, DriverLinkPathPlannerOf, poll_datagram_plan};
#[doc(hidden)]
pub use link_path_driver::{PathOverheadNeeds, path_packet_overheads};

/// The core of the send strategy of the choices `T` and the list of parts
/// `L`.
pub type SendStrategyOf<T, L> = <SendTypes<T, L> as HostSendStrategyTypes>::Strategy;

/// Send strategy types that the send strategy of the host's choices runs
/// on: [`SendTypes<T, L>`] once the strategy of `T`'s host is a
/// [`SendStrategy`] over them, one that answers how many bytes of stream
/// data may be in flight ([`AnswerCongestionWindow`]) for the destination
/// any active link path, which its destination can be had from. One bound
/// stands for all of them, where each would otherwise be stated.
pub trait HostSendStrategyTypes: SendStrategyTypes + Sized {
    /// The send strategy of the host's choices over these types: the
    /// connection asks it for the congestion window the streams'
    /// send buffer limit follows.
    ///
    /// [`AnswerCongestionWindow::congestion_window`] takes the strategy's
    /// own destination, as
    /// [`AnswerDatagramRoom`](crate::send_strategy::datagram_room::AnswerDatagramRoom)
    /// does, and the connection asks for the destination of stream data,
    /// [`AnyActiveLinkPath`]: so the strategy's destination must be had
    /// from that one. A strategy that streams can be written to has the
    /// conversion already, since the stream writers publish to the same
    /// destination.
    type Strategy: SendStrategy<Self, Destination: From<AnyActiveLinkPath>>
        + AnswerCongestionWindow<Self>
        + Default;
}

impl<T: Choices, L> HostSendStrategyTypes for SendTypes<T, L>
where
    Self: SendStrategyTypes,
    <HostOf<T> as CommonHostChoices<T>>::SendStrategy<Self>:
        SendStrategy<Self, Destination: From<AnyActiveLinkPath>> + AnswerCongestionWindow<Self>,
{
    type Strategy = <HostOf<T> as CommonHostChoices<T>>::SendStrategy<Self>;
}

/// The send planner of one link path, as the core of `T` and `L` makes it.
pub type LinkPathSendPlannerOf<T, L> =
    <SendStrategyOf<T, L> as SendStrategy<SendTypes<T, L>>>::LinkPathSendPlanner;

/// The publisher of the send strategy of the choices `T` and the list of
/// parts `L`.
pub type PublisherOf<T, L> = <SendStrategyOf<T, L> as SendStrategy<SendTypes<T, L>>>::Publisher;

/// Where the send strategy of the choices `T` and the list of parts `L`
/// sends an intent.
pub type SendDestinationOf<T, L> =
    <SendStrategyOf<T, L> as SendStrategy<SendTypes<T, L>>>::Destination;

/// The publisher of the send strategy that the strategy types `I` of a
/// host run on.
pub type StrategyPublisherOf<I> =
    <<I as HostSendStrategyTypes>::Strategy as SendStrategy<I>>::Publisher;

/// Where the send strategy of the host strategy types `I` sends an intent.
pub type StrategyDestinationOf<I> =
    <<I as HostSendStrategyTypes>::Strategy as SendStrategy<I>>::Destination;

/// What the publisher of the send strategy that the strategy types `I` run
/// on gives back for an intent `J` for destination `D`: the ticket a
/// component keeps for it.
pub type PublishedTicketOf<I, J, D = AnyActiveLinkPath> =
    <StrategyPublisherOf<I> as PublishOutcome<J, D>>::Outcome;

/// `R: StrategyPublisherFor<J, Idx, D>`: `R`, the publisher of a send
/// strategy, takes intents `J` for destination `D` at the place `Idx`
/// through `&mut`, and resizes, withdraws and lets go the tickets it gives
/// back for them. A component lent the publisher publishes through it
/// placed ([`PlacedPublisher`]); this bound is what that asks of it.
pub trait StrategyPublisherFor<J: SendIntent, Idx, D = AnyActiveLinkPath>:
    PublishTo<J, D, Idx> + IntentTicketChanges<<Self as PublishOutcome<J, D>>::Outcome>
{
}

impl<R, J, Idx, D> StrategyPublisherFor<J, Idx, D> for R
where
    J: SendIntent,
    R: PublishTo<J, D, Idx> + IntentTicketChanges<<R as PublishOutcome<J, D>>::Outcome>,
{
}

/// `R: StrategyPublisherForTicket<J, Idx, K, D>`: as
/// [`StrategyPublisherFor<J, Idx, D>`], with the ticket `R` gives back for
/// `J` named `K`. A trait method that is lent the publisher states this
/// one with `K` a parameter of its own, which its callers infer: a bound
/// of a trait method that names the ticket through an associated type of
/// the trait cannot be met by an implementation.
pub trait StrategyPublisherForTicket<J: SendIntent, Idx, K, D = AnyActiveLinkPath>:
    PublishTo<J, D, Idx> + PublishOutcome<J, D, Outcome = K> + IntentTicketChanges<K>
{
}

impl<R, J, Idx, K, D> StrategyPublisherForTicket<J, Idx, K, D> for R
where
    J: SendIntent,
    R: PublishTo<J, D, Idx> + PublishOutcome<J, D, Outcome = K> + IntentTicketChanges<K>,
{
}

/// `F: ComponentPublishing<I, J>`: what a component of the kind `F`, such
/// as a kind of stream set, made over the strategy types `I`, publishes its
/// intents `J` through, and the ticket it keeps for each.
///
/// A component held only through the shared connection publishes through
/// the strategy's publisher it is lent, and keeps that publisher's tickets
/// ([`PublishedTicketOf`]); its kind gives every `I`. A component that can
/// also be held apart from the connection publishes through an intake of
/// its own, which it asks the core for when it is built, and keeps the
/// intake's tickets on both ways ([`IntakeTicketOf`]): its kind gives the
/// strategy types whose strategy gives intakes ([`SharedSendStrategy`]).
pub trait ComponentPublishing<I: HostSendStrategyTypes, J: SendIntent> {
    /// The ticket the component keeps for an intent.
    type Ticket;
    /// What the component publishes through apart from the publisher it is
    /// lent: `()` for one that publishes through that publisher.
    type Intake;
}

/// `F: ComponentIntake<I, J, Idx>`: the component of the kind `F` gets what
/// it publishes through apart from the publisher ([`ComponentPublishing`])
/// from the core when it is built, with `Idx` the place of `J` in the sum
/// of intents, which the compiler infers there.
pub trait ComponentIntake<I: HostSendStrategyTypes, J: SendIntent, Idx>:
    ComponentPublishing<I, J>
{
    /// What the component publishes through apart from the publisher.
    fn intake(strategy: &mut I::Strategy) -> Self::Intake;
}

/// A handle of an intake `K` for intents `J` for the destination `D`,
/// giving back `T` (`PlacedIntakeHandle`): the place of `J` in the sum of
/// intents is fixed in the function it publishes with, chosen where the
/// handle is made, so that its type does not name it. A component made
/// over strategy types it cannot name the place in keeps this.
pub struct PlacedIntakeHandle<K, J, D, T> {
    intake: K,
    publish: fn(&K, J, D) -> T,
}

impl<K, J, D, T> PlacedIntakeHandle<K, J, D, T> {
    /// The handle publishing intents `J` at the place `Idx` through
    /// `intake`.
    pub fn new<Idx>(intake: K) -> Self
    where
        K: SharedPublishTo<J, D, Idx> + PublishOutcome<J, D, Outcome = T>,
        J: SendIntent,
    {
        Self {
            intake,
            publish: <K as SharedPublishTo<J, D, Idx>>::publish_to,
        }
    }

    /// The intake.
    pub fn intake(&self) -> &K {
        &self.intake
    }
}

impl<K: Clone, J, D, T> Clone for PlacedIntakeHandle<K, J, D, T> {
    fn clone(&self) -> Self {
        Self {
            intake: self.intake.clone(),
            publish: self.publish,
        }
    }
}

impl<K, J, D, T> fmt::Debug for PlacedIntakeHandle<K, J, D, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlacedIntakeHandle").finish_non_exhaustive()
    }
}

impl<K: HoldWakes, J, D, T> HoldWakes for PlacedIntakeHandle<K, J, D, T> {
    type Hold = K::Hold;

    fn hold_wakes(&self) -> Self::Hold {
        self.intake.hold_wakes()
    }
}

impl<K: Clone, J: SendIntent, D, T> SendIntentHandle<J, D> for PlacedIntakeHandle<K, J, D, T> {
    type Outcome = T;

    fn publish_to(&self, intent: J, destination: D) -> T {
        (self.publish)(&self.intake, intent, destination)
    }
}

/// A handle of the intake publishes as a component's publisher: its tickets
/// resize, withdraw and tell their state themselves.
impl<K, J, D, T> IntentPublisher<J, D> for PlacedIntakeHandle<K, J, D, T>
where
    J: SendIntent,
    T: IntentTicketResize + IntentTicketWithdraw + IntentTicketRelease + IntentTicketState,
{
    type Ticket = T;

    fn publish_to(&mut self, intent: J, destination: D) -> T {
        (self.publish)(&self.intake, intent, destination)
    }

    fn resize(&mut self, ticket: &mut T, min: MinimumLengths) {
        ticket.resize(min);
    }

    fn set_ready_len(&mut self, ticket: &mut T, ready_len: usize) {
        ticket.set_ready_len(ready_len);
    }

    fn withdraw(&mut self, ticket: T) {
        let _ = ticket.withdraw();
    }

    fn release_written(&mut self, ticket: T) {
        ticket.release();
    }

    fn waits_too_large(&self, ticket: &T) -> bool {
        matches!(ticket.state(), IntentState::WaitingTooLarge)
    }
}

/// The intake the core of the strategy types `I` gives a component that
/// asks for one.
pub type IntakeOf<I> = <<I as HostSendStrategyTypes>::Strategy as SharedSendStrategy<I>>::Intake;

/// What the intake the core of the strategy types `I` gives back for an
/// intent `J` for destination `D`.
pub type IntakeTicketOf<I, J, D = AnyActiveLinkPath> =
    <IntakeOf<I> as PublishOutcome<J, D>>::Outcome;

/// The publisher of the send strategy, kept beside its core until
/// draining: what the components publish their
/// intents through `&mut`, also while the core is lent elsewhere, such as
/// the frame sources of the streams while a sending call has the core to
/// fill its packets. Whatever publishes through it hands on afterwards
/// whether that may change the plan of a link path
/// ([`take_changed`](Self::take_changed)).
pub struct SendStrategyPublisher<R>(R);

impl<R> nitori_driver::driver::ExternalAuthority for SendStrategyPublisher<R> {
    type Authority = crate::SakuyaAuth;
}

impl<R> fmt::Debug for SendStrategyPublisher<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendStrategyPublisher")
            .finish_non_exhaustive()
    }
}

impl<R: SendIntentPublisher> SendStrategyPublisher<R> {
    /// The component of `publisher`, as a test lends it alone.
    ///
    /// Only for tests: compiled with the feature `test-util`.
    #[cfg(any(test, feature = "test-util"))]
    pub fn new(publisher: R) -> Self {
        Self(publisher)
    }

    /// The publisher.
    #[allow(dead_code)]
    pub(crate) fn publisher(&self) -> &R {
        &self.0
    }

    /// The publisher, to publish through.
    pub fn publisher_mut(&mut self) -> &mut R {
        &mut self.0
    }

    /// The publisher with the kind of intent `J` and its place `Idx` fixed,
    /// to publish through.
    pub fn placed<J, Idx>(&mut self) -> PlacedPublisher<'_, R, J, Idx> {
        PlacedPublisher::new(&mut self.0)
    }

    /// Whether what was published, resized or withdrawn since this was last
    /// asked may change the plan of a link path: the event that tells the
    /// planners so, to publish at the connection.
    pub fn take_changed(&mut self) -> Option<Happened<SendIntentsChanged>> {
        self.0.take_plan_change().is_possible().then(Happened::new)
    }
}

struct StrategyComponents<T: Choices, L>
where
    SendTypes<T, L>: HostSendStrategyTypes,
{
    strategy: SendStrategyCore<SendStrategyOf<T, L>>,
    publisher: SendStrategyPublisher<PublisherOf<T, L>>,
}

fn make_strategy<T: Choices, L>() -> StrategyComponents<T, L>
where
    SendTypes<T, L>: HostSendStrategyTypes,
{
    StrategyComponents {
        strategy: SendStrategyCore::new(SendStrategyOf::<T, L>::default()),
        publisher: SendStrategyPublisher(PublisherOf::<T, L>::default()),
    }
}

// ---- the core ----

/// The connection's events the core has been told.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct ToldEvents {
    initial_keys: bool,
    handshake_keys: bool,
    zero_rtt_keys: bool,
    one_rtt_keys: bool,
    confirmed: bool,
    closed: bool,
}

/// The send strategy and the events it has observed. The core remains
/// available to resend close packets and ends when draining begins.
pub struct SendStrategyCore<S> {
    strategy: S,
    told: ToldEvents,
    // Installed by the first watch. Compositions whose strategy has no
    // such capability still deliver the same connection events.
    room_inputs_changed: Option<fn(&mut S)>,
}

impl<S> nitori_driver::driver::ExternalAuthority for SendStrategyCore<S> {
    type Authority = crate::SakuyaAuth;
}

impl<S> fmt::Debug for SendStrategyCore<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendStrategyCore")
            .field("told", &self.told)
            .finish_non_exhaustive()
    }
}

impl<S> SendStrategyCore<S> {
    /// The core `strategy`, told nothing yet.
    pub fn new(strategy: S) -> Self {
        Self {
            strategy,
            told: ToldEvents::default(),
            room_inputs_changed: None,
        }
    }

    /// Subscribe the strategy to changes to the link path readings and
    /// return its generation in the same loan, before the first read.
    #[doc(hidden)]
    pub fn watch_datagram_room<I>(&mut self) -> u64
    where
        I: SendStrategyTypes,
        S: crate::send_strategy::datagram_room::WatchDatagramRoom<I>,
    {
        self.room_inputs_changed = Some(S::datagram_room_inputs_changed);
        self.strategy.datagram_room_generation()
    }

    /// The strategy for the lifetime of this core.
    pub(crate) fn strategy(&self) -> &S {
        &self.strategy
    }

    /// The strategy to plan with.
    pub fn strategy_mut(&mut self) -> &mut S {
        &mut self.strategy
    }

    fn update<I>(
        &mut self,
        observed: ToldEvents,
        reason: Option<&CloseReason<I::CloseCause>>,
    ) -> PlanChange
    where
        I: SendStrategyTypes,
        S: SendStrategy<I>,
    {
        let strategy = &mut self.strategy;
        let mut change = PlanChange::None;
        for (told, available, level) in [
            (
                &mut self.told.initial_keys,
                observed.initial_keys,
                EncryptionLevel::Initial,
            ),
            (
                &mut self.told.handshake_keys,
                observed.handshake_keys,
                EncryptionLevel::Handshake,
            ),
            (
                &mut self.told.zero_rtt_keys,
                observed.zero_rtt_keys,
                EncryptionLevel::ZeroRtt,
            ),
            (
                &mut self.told.one_rtt_keys,
                observed.one_rtt_keys,
                EncryptionLevel::OneRtt,
            ),
        ] {
            if available && !*told {
                *told = true;
                change = change.or(strategy.send_keys_available(level));
            }
        }
        if observed.confirmed && !self.told.confirmed {
            self.told.confirmed = true;
            change = change.or(strategy.handshake_confirmed());
        }
        if observed.closed && !self.told.closed {
            self.told.closed = true;
            if let Some(reason) = reason {
                strategy.no_more_active_link_paths(reason.clone());
            }
        }
        change
    }
}

// ---- the planners ----

/// The send planner of the link paths of the choices `T` and the list of
/// parts `L`, as the link path's node holds it.
pub type LinkPathPlannerOf<T, L> = LinkPathPlanner<
    LinkPathSendPlannerOf<T, L>,
    <SendTypes<T, L> as SendStrategyTypes>::SendIntents,
>;

/// The send planner of a link path, in the link path's node, with the
/// role, the limits and the packet overheads it was last told, how the
/// sending call waits after a plan it could not fill, and what the driver's
/// own components have to send, of the sum of intents `J`: gathered for
/// each plan, and as the sending call last saw it.
pub struct LinkPathPlanner<P, J> {
    planner: P,
    role: LinkPathRoleKind,
    limits: Option<DatagramLimits>,
    overheads: Option<PacketOverheads>,
    blocked: BlockedFilling,
    /// What the driver's components have to send, as last gathered; kept
    /// for its room only.
    driver: DriverContent<J>,
    /// What the sending call last saw of the driver's content: what it
    /// planned with last, or was woken for.
    seen: DriverContent<J>,
    /// The waker of the sending call, kept when its filling ended because
    /// the planner had nothing to plan or the plan could not be filled: the
    /// one waker of the call, woken when its own content changes, when what
    /// the planner is told may change its plan, and when the blocked call
    /// waits for what the planner is told.
    waker: Option<Waker>,
}

/// Where the sending call of a link path stands after plans it could not
/// fill: content of a level without keys to send with, or that no
/// connection ID offered fits.
///
/// A planner that plans such content keeps no waker. The call wakes itself
/// once, so that the planner, told what the lend changed, plans again;
/// blocked again while nothing it is told has changed, the call waits,
/// with its waker kept beside, until something does.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum BlockedFilling {
    /// The last filling was not blocked, or the planner was told something
    /// new since.
    #[default]
    No,
    /// The last filling was blocked and the call woke itself.
    WokeItself,
    /// Blocked again: the call waits for what the planner is told to
    /// change.
    Waiting,
}

impl<P, J> fmt::Debug for LinkPathPlanner<P, J> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkPathPlanner")
            .field("role", &self.role)
            .field("limits", &self.limits)
            .field("overheads", &self.overheads)
            .field("blocked", &self.blocked)
            .field("seen", &self.seen.intents.len())
            .finish_non_exhaustive()
    }
}

impl<P, J> LinkPathPlanner<P, J> {
    fn new(planner: P, role: LinkPathRoleKind) -> Self {
        Self {
            planner,
            role,
            limits: None,
            overheads: None,
            blocked: BlockedFilling::No,
            driver: DriverContent::new(),
            seen: DriverContent::new(),
            waker: None,
        }
    }

    /// The role this planner was last told.
    pub fn role(&self) -> LinkPathRoleKind {
        self.role
    }

    /// The planner.
    pub fn planner(&self) -> &P {
        &self.planner
    }

    /// Tell the planner what the link path can send in its next new
    /// datagram and what each kind of packet takes beyond its frames, as
    /// they are now, as the sending call is about to ask it for a plan:
    /// whether that may change the plan is not asked.
    pub(super) fn observe_conditions(&mut self, limits: DatagramLimits, overheads: PacketOverheads)
    where
        P: Observe<DatagramLimits> + Observe<PacketOverheads>,
    {
        self.limits = Some(limits);
        self.overheads = Some(overheads);
        let _ = self.planner.observe(limits);
        let _ = self.planner.observe(overheads);
    }

    /// The planner, to tell of its send conditions or to plan with.
    pub fn planner_mut(&mut self) -> &mut P {
        &mut self.planner
    }

    /// The planner, to plan with, and the driver's content, cleared, for
    /// the sending call to gather what the driver's components have to send
    /// into before it asks for a plan.
    pub(super) fn planner_and_driver_content(&mut self) -> (&mut P, &mut DriverContent<J>) {
        self.driver.clear();
        (&mut self.planner, &mut self.driver)
    }

    /// A filling of the link path ended, `blocked` when by a plan it could
    /// not fill and with nothing to hand over, `waits` when it waits for
    /// content: the planner had nothing to plan, or the plan could not be
    /// filled. The driver's content last gathered is what the sending call
    /// saw; when it waits, its `waker` is kept, to wake it once that
    /// content changes. Returns whether the sending call wakes itself to
    /// plan again: the first time it is blocked; after that it waits with
    /// `waker` until the planner is told something new.
    pub(super) fn filling_ended(&mut self, blocked: bool, waits: bool, waker: &Waker) -> bool {
        core::mem::swap(&mut self.driver, &mut self.seen);
        if waits {
            self.keep_waker(waker);
        }
        if !blocked {
            self.blocked = BlockedFilling::No;
            return false;
        }
        match self.blocked {
            BlockedFilling::No => {
                self.blocked = BlockedFilling::WokeItself;
                true
            }
            BlockedFilling::WokeItself | BlockedFilling::Waiting => {
                self.blocked = BlockedFilling::Waiting;
                self.keep_waker(waker);
                false
            }
        }
    }

    pub(super) fn keep_waker(&mut self, waker: &Waker) {
        match &mut self.waker {
            Some(kept) => kept.clone_from(waker),
            None => self.waker = Some(waker.clone()),
        }
    }

    /// Wake the sending call, if it waits: what it may send changed.
    pub(super) fn wake(&mut self) {
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }

    /// Wake the sending call if `change` may change its plan.
    fn wake_if(&mut self, change: PlanChange) {
        if change.is_possible() {
            self.wake();
        }
    }

    /// The planner was told something new: a sending call waiting after a
    /// blocked filling plans again.
    fn told_anew(&mut self) {
        if core::mem::take(&mut self.blocked) == BlockedFilling::Waiting {
            self.wake();
        }
    }

    /// What the driver's components have to send changed from what the
    /// sending call saw, to `content`, in a way the call may send: it is
    /// woken, and `content` is what it saw.
    fn wake_for(&mut self, content: DriverContent<J>) {
        self.seen = content;
        self.wake();
    }

    /// The driver's components gathered `content` on an event, without the
    /// sending call: see what it changes for the call that waits.
    ///
    /// The preference is not among what they gather here: the frame writers
    /// know it, and the sending call gathers it with them. The call's own
    /// is kept, so that the event neither wakes it for a preference that
    /// is only missing nor makes it see the missing one.
    fn observe_contents<I: SendStrategyTypes<SendIntents = J>>(
        &mut self,
        mut content: DriverContent<J>,
        role: LinkPathRoleKind,
        limits: Option<&DatagramLimits>,
        overheads: Option<&PacketOverheads>,
    ) where
        I::FrameSourceId: PartialEq,
    {
        content.preference = self.seen.preference;
        let wakes = match limits.zip(overheads) {
            Some((limits, overheads)) => {
                driver_content_wakes::<I>(&content, &self.seen, role, limits, overheads)
            }
            None => content.close != self.seen.close,
        };
        if wakes {
            self.wake_for(content);
        } else {
            // Retain only the content that the call has already seen and
            // still exists; unread content can wake it once it fits.
            self.seen.intents.retain(|seen| {
                content
                    .intents
                    .iter()
                    .any(|now| same_content::<I>(seen, now))
            });
            self.driver = content;
        }
    }
}

/// The kinds of packet a link path in `role` sends, as the send strategy
/// sees them: the content of a role goes in packets of these kinds only.
fn kinds_of(role: LinkPathRoleKind) -> &'static [PlannedPacketKind] {
    match role {
        LinkPathRoleKind::Active => &[
            PlannedPacketKind::Initial,
            PlannedPacketKind::Handshake,
            PlannedPacketKind::OneRtt,
            PlannedPacketKind::ZeroRtt,
        ],
        LinkPathRoleKind::Candidate => &[PlannedPacketKind::OneRttProbe],
        LinkPathRoleKind::Settling => &[PlannedPacketKind::SettlingProbe],
        LinkPathRoleKind::Closing | LinkPathRoleKind::Draining => &[],
    }
}

/// Whether a packet of `kind` can carry `intent`.
fn carries<I: SendStrategyTypes>(kind: PlannedPacketKind, intent: &I::SendIntents) -> bool {
    match kind {
        PlannedPacketKind::Initial => I::InitialFrameSources::item(intent).is_some(),
        PlannedPacketKind::Handshake => I::HandshakeFrameSources::item(intent).is_some(),
        PlannedPacketKind::ZeroRtt => I::ZeroRttFrameSources::item(intent).is_some(),
        PlannedPacketKind::OneRtt => I::OneRttFrameSources::item(intent).is_some(),
        PlannedPacketKind::OneRttProbe => I::ProbeFrameSources::item(intent).is_some(),
        PlannedPacketKind::SettlingProbe => I::SettlingFrameSources::item(intent).is_some(),
    }
}

/// Whether `intent`, by the least room it gives, fits an empty datagram of
/// a link path in `role` that can send `limits`, with `overheads`: in the
/// first kind of packet of the role that can carry it and that the link
/// path can send now, with what expands that datagram
/// ([`EmptyDatagramNeed`]).
fn fits_empty_datagram<I: SendStrategyTypes>(
    intent: &I::SendIntents,
    role: LinkPathRoleKind,
    limits: &DatagramLimits,
    overheads: &PacketOverheads,
) -> bool {
    let Some((kind, overhead)) = kinds_of(role)
        .iter()
        .filter(|&&kind| carries::<I>(kind, intent))
        .find_map(|&kind| overheads.of(kind).map(|overhead| (kind, overhead)))
    else {
        return false;
    };
    EmptyDatagramNeed::of(
        kind,
        overhead,
        I::min_lengths(intent),
        I::flight_class(intent),
        I::path_validation(intent),
        limits,
        overheads,
    )
    .fits(limits)
}

/// Whether two intents are the same content to the sending call: of the
/// same frame source, needing the same least room, and both riding along or
/// neither: an ACK frame that rode along and is due now is new content.
fn same_content<I: SendStrategyTypes>(a: &I::SendIntents, b: &I::SendIntents) -> bool
where
    I::FrameSourceId: PartialEq,
{
    I::frame_source(a) == I::frame_source(b)
        && I::min_lengths(a) == I::min_lengths(b)
        && I::only_piggybacks(a) == I::only_piggybacks(b)
}

/// Whether the driver's content `now` wakes a sending call that saw `seen`:
/// the facts of the close packet changed, or one of the intents that does
/// not only ride along, by its frame source and least room, is not among
/// those seen and fits an empty datagram of the link path. The preference
/// is not compared: `now` is gathered without the frame writers that know
/// it ([`LinkPathPlanner::observe_contents`]).
fn driver_content_wakes<I: SendStrategyTypes>(
    now: &DriverContent<I::SendIntents>,
    seen: &DriverContent<I::SendIntents>,
    role: LinkPathRoleKind,
    limits: &DatagramLimits,
    overheads: &PacketOverheads,
) -> bool
where
    I::FrameSourceId: PartialEq,
{
    now.close != seen.close
        || now.intents.iter().any(|intent| {
            !I::only_piggybacks(intent)
                && !seen
                    .intents
                    .iter()
                    .any(|seen| same_content::<I>(intent, seen))
                && fits_empty_datagram::<I>(intent, role, limits, overheads)
        })
}

// ---- what a link path can send ----

// ---- what a packet takes beyond its frames ----

/// Which levels have keys to send packets with now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SendKeyLevels {
    pub(super) initial: bool,
    pub(super) handshake: bool,
    pub(super) zero_rtt: bool,
    pub(super) one_rtt: bool,
}

/// What each kind of packet takes beyond its frames on the link path over
/// `link` now, and the length of the shortest connection ID offered for
/// it, `None` when none is: from the destination connection IDs offered
/// for the link path, but for the one
/// [kept for the active link path](kept_for_active), as the connection IDs
/// and the active link path in `side` give them, `None` once the path has no
/// send side, this side's handshake connection ID `local`, which the
/// packets of a path without a send side do not count, the next packet
/// numbers of the spaces whose levels have keys in `keys`, as
/// `journals` and `numbers` give them, the length `initial_token_len` of
/// the token of this side's Initial packets, and `max_len`, the largest
/// datagram the link path can send now.
#[allow(clippy::too_many_arguments)] // each is a separate fact read elsewhere
pub(super) fn link_path_packet_overheads<T, L>(
    side: Option<(&PathDestinationConnectionIdsOf<T>, Option<&LinkIdOf<T>>)>,
    local: ConnectionId,
    link: &LinkIdOf<T>,
    numbers: &PacketNumberSpaces<PacketNumberSpaceState>,
    journals: &SendJournalsOf<T, L>,
    keys: SendKeyLevels,
    initial_token_len: usize,
    max_len: usize,
) -> (Option<usize>, PacketOverheads)
where
    T: Choices,
    L: crate::share::LogicalPathKeys + FeedbackSummariesOf,
{
    let shortest = side.and_then(|(ids, active)| {
        let kept = kept_for_active::<_, ResetTokenRegistrarOf<T>, _, InstantOf<T>>(
            ids.destination(),
            link,
            active,
        );
        match kept {
            None => DestinationConnectionIdStrategy::<
                LinkIdOf<T>,
                InstantOf<T>,
                ResetTokenRegistrarOf<T>,
            >::shortest_offered_len(ids.destination(), link),
            Some(kept) => DestinationConnectionIdStrategy::<
                LinkIdOf<T>,
                InstantOf<T>,
                ResetTokenRegistrarOf<T>,
            >::offer(ids.destination(), link)
            .filter(|offered| offered.sequence != kept)
            .map(|offered| offered.id.len())
            .min(),
        }
    });
    let next = |space, keys: bool| {
        let journals = journals.get(space).filter(|_| keys)?;
        Some(NextPacketNumber {
            next: journals.next_packet_number(),
            largest_acked: numbers
                .get(space)
                .and_then(PacketNumberSpaceState::largest_acked),
        })
    };
    let overheads = packet_overheads(
        shortest,
        side.map_or(0, |_| local.len()),
        initial_token_len,
        max_len,
        next(PacketNumberSpaceKind::Initial, keys.initial),
        next(PacketNumberSpaceKind::Handshake, keys.handshake),
        next(PacketNumberSpaceKind::ApplicationData, keys.zero_rtt),
        next(PacketNumberSpaceKind::ApplicationData, keys.one_rtt),
        <T::Side as CommonSide>::ROLE,
    );
    (shortest, overheads)
}

/// The bytes of the Version field of a long header (RFC 9000 §17.2).
const VERSION_LEN: usize = 4;

/// The packet number the next packet of a packet number space gets, and the
/// largest one acknowledged in that space: the length of its Packet Number
/// field follows from them (RFC 9000 §17.1, Appendix A.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct NextPacketNumber {
    pub(super) next: PacketNumber,
    pub(super) largest_acked: Option<PacketNumber>,
}

impl NextPacketNumber {
    /// The length of the Packet Number field of the next packet, as the
    /// packet writer encodes it; `None` when four bytes cannot cover the
    /// packets not acknowledged.
    fn encoded_len(self) -> Option<usize> {
        let truncated = TruncatedPacketNumber::encode(self.next, self.largest_acked).ok()?;
        Some(truncated.encoded_len().get())
    }
}

/// What a packet of each kind takes beyond its frames on a link path now,
/// from the fixed parts of its header and its AEAD tag, and the PADDING its
/// header protection sample needs: the Packet Number field and the payload
/// take at least [`SAMPLE_DISTANCE`] bytes together (RFC 9001 §5.4.2), and
/// the packet writer gives no room to frames shorter than what the Packet
/// Number field leaves of them.
///
/// `dcid_len` is the length of the shortest connection ID offered for the
/// link path, `None` when none is; `scid_len` the length of this side's
/// connection ID a long header carries; `initial_token_len` the length of
/// the token an Initial packet of this side carries, always 0 for a server
/// (RFC 9000 §17.2.2). `max_len` is the largest datagram
/// the link path can send now: the packet writer reserves a long header's
/// Length field wide enough for it. `initial`, `handshake`, `zero_rtt` and
/// `one_rtt` are the next packet numbers of the spaces whose levels have
/// keys to send with, `None` for one that has none; 0-RTT and 1-RTT
/// packets share the Application Data space.
#[allow(clippy::too_many_arguments)] // each is a separate fact of the packets
pub(super) fn packet_overheads(
    dcid_len: Option<usize>,
    scid_len: usize,
    initial_token_len: usize,
    max_len: usize,
    initial: Option<NextPacketNumber>,
    handshake: Option<NextPacketNumber>,
    zero_rtt: Option<NextPacketNumber>,
    one_rtt: Option<NextPacketNumber>,
    role: Role,
) -> PacketOverheads {
    let length_width =
        VarIntWidth::shortest(VarInt::try_from(max_len).unwrap_or(VarInt::MAX)).encoded_len();
    let initial_token =
        VarIntWidth::shortest(VarInt::try_from(initial_token_len).unwrap_or(VarInt::MAX))
            .encoded_len()
            + initial_token_len;
    // the Packet Number field, and what the sample needs of the payload
    let numbered = |pn_len: usize| pn_len + SAMPLE_DISTANCE.saturating_sub(pn_len);
    let long = |dcid_len: usize, numbers: Option<NextPacketNumber>, token: usize| {
        let pn_len = numbers?.encoded_len()?;
        Some(
            1 + VERSION_LEN
                + 1
                + dcid_len
                + 1
                + scid_len
                + token
                + length_width
                + numbered(pn_len)
                + AEAD_TAG_LEN,
        )
    };
    let Some(dcid_len) = dcid_len else {
        return PacketOverheads {
            expands_every_initial: role == Role::Client,
            ..PacketOverheads::default()
        };
    };
    PacketOverheads {
        initial: long(dcid_len, initial, initial_token),
        handshake: long(dcid_len, handshake, 0),
        zero_rtt: long(dcid_len, zero_rtt, 0),
        one_rtt: one_rtt
            .and_then(NextPacketNumber::encoded_len)
            .map(|pn_len| 1 + dcid_len + numbered(pn_len) + AEAD_TAG_LEN),
        expands_every_initial: role == Role::Client,
    }
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::{sync::Arc, task::Wake};

    use super::*;
    use crate::{
        send_strategy::{InjectSendIntent, LinkPathPreference, ranked::tests::TestTypes},
        v1::{path_response::PathResponseIntent, path_validation::PathChallengeIntent},
    };

    type TestIntents = <TestTypes as SendStrategyTypes>::SendIntents;

    struct Woken(AtomicUsize);
    impl Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn next(next: u64, largest_acked: Option<u64>) -> Option<NextPacketNumber> {
        Some(NextPacketNumber {
            next: PacketNumber::new(next).unwrap(),
            largest_acked: largest_acked.map(|largest| PacketNumber::new(largest).unwrap()),
        })
    }

    /// A sending call that gathered the standby preference of its link path
    /// while the driver's components, gathering on an event, know none: the
    /// event does not wake it, and the call's preference stays the one it
    /// saw.
    #[test]
    fn content_the_driver_gathers_on_an_event_keeps_the_preference_the_call_saw() {
        let woken = Arc::new(Woken(AtomicUsize::new(0)));
        let mut planner = LinkPathPlanner::<(), <TestTypes as SendStrategyTypes>::SendIntents>::new(
            (),
            LinkPathRoleKind::Active,
        );
        planner.seen.preference = LinkPathPreference::Standby;
        for _ in 0..2 {
            planner.keep_waker(&Waker::from(Arc::clone(&woken)));
            planner.observe_contents::<TestTypes>(
                DriverContent::new(),
                LinkPathRoleKind::Active,
                None,
                None,
            );
        }
        assert_eq!(woken.0.load(Ordering::SeqCst), 0, "nothing changed");
        assert_eq!(planner.seen.preference, LinkPathPreference::Standby);
    }

    // The datagram of a frame of path validation is expanded to 1200 bytes
    // (RFC 9000 §8.2.1, §8.2.2): in less room than that nothing is planned.
    #[test]
    fn path_validation_wakes_the_sending_call_once_its_expanded_datagram_fits() {
        let limits = |window| DatagramLimits {
            link_ceiling: Some(1500),
            peer_max_udp_payload: 65527,
            pmtu_conclusion: 1200,
            anti_amplification_credit: None,
            congestion_window_left: window,
            path_challenge_window_left: window,
            nothing_in_flight: false,
            pacing_allowance: usize::MAX,
            pacing_release_pending: false,
            probe_permits: 0,
            probe_timeout_backoff: 0,
        };
        let overheads = PacketOverheads {
            one_rtt: Some(30),
            ..PacketOverheads::default()
        };
        let frames: [TestIntents; 2] = [
            InjectSendIntent::inject(PathChallengeIntent),
            InjectSendIntent::inject(PathResponseIntent::new([7; 8])),
        ];
        for frame in frames {
            let woken = Arc::new(Woken(AtomicUsize::new(0)));
            let mut planner = LinkPathPlanner::<(), TestIntents>::new((), LinkPathRoleKind::Active);
            planner.keep_waker(&Waker::from(Arc::clone(&woken)));
            for (window, wakes) in [(500, 0), (1199, 0), (1200, 1)] {
                let mut content = DriverContent::new();
                content.intents.push(frame);
                planner.observe_contents::<TestTypes>(
                    content,
                    LinkPathRoleKind::Active,
                    Some(&limits(window)),
                    Some(&overheads),
                );
                assert_eq!(
                    woken.0.load(Ordering::SeqCst),
                    wakes,
                    "{frame:?} with {window} bytes left"
                );
            }
        }
    }

    #[test]
    fn a_packet_takes_its_header_with_the_shortest_connection_id_and_its_tag() {
        let overheads = packet_overheads(
            Some(8),
            4,
            0,
            1200,
            next(0, None),
            next(0, None),
            next(0, None),
            next(0, None),
            Role::Server,
        );
        // the first byte, the version, both connection IDs with their
        // lengths, an empty token's length, a Length field of two bytes for
        // 1200, a packet number of one byte, the three bytes of payload the
        // header protection sample needs after it, and the tag
        assert_eq!(
            overheads.initial,
            Some(1 + 4 + 1 + 8 + 1 + 4 + 1 + 2 + 1 + 3 + 16)
        );
        assert_eq!(
            overheads.handshake,
            Some(1 + 4 + 1 + 8 + 1 + 4 + 2 + 1 + 3 + 16)
        );
        assert_eq!(overheads.one_rtt, Some(1 + 8 + 1 + 3 + 16));
        // a 0-RTT packet's long header has no token
        assert_eq!(overheads.zero_rtt, overheads.handshake);
        assert!(!overheads.expands_every_initial);
    }

    #[test]
    fn the_packet_number_and_the_length_field_take_what_they_need() {
        // 301 packets not acknowledged take two bytes (RFC 9000 Appendix
        // A.2), and the sample two more of the payload; one past the
        // largest acknowledged, one byte and three of the payload
        let overheads = packet_overheads(
            Some(8),
            8,
            0,
            16384,
            next(300, None),
            next(300, Some(299)),
            None,
            None,
            Role::Client,
        );
        assert_eq!(
            overheads.initial,
            Some(1 + 4 + 1 + 8 + 1 + 8 + 1 + 4 + 2 + 2 + 16)
        );
        assert_eq!(
            overheads.handshake,
            Some(1 + 4 + 1 + 8 + 1 + 8 + 4 + 1 + 3 + 16)
        );
        assert_eq!(overheads.one_rtt, None, "no keys to send with");
        assert!(overheads.expands_every_initial);
    }

    #[test]
    fn a_clients_initial_takes_its_token_with_the_tokens_length() {
        let overheads = packet_overheads(
            Some(8),
            8,
            100,
            1200,
            next(0, None),
            None,
            None,
            None,
            Role::Client,
        );
        // a token of 100 bytes and its length of two bytes, where an empty
        // one takes one byte of length
        assert_eq!(
            overheads.initial,
            Some(1 + 4 + 1 + 8 + 1 + 8 + 2 + 100 + 2 + 1 + 3 + 16)
        );
    }

    #[test]
    fn the_header_protection_sample_takes_what_the_packet_number_leaves_of_four_bytes() {
        // a zero-length connection ID: the first byte, a packet number of
        // one byte, which leaves three bytes of the four to the payload
        // (RFC 9001 §5.4.2), and the tag; a packet number of four bytes
        // leaves none
        let short = packet_overheads(
            Some(0),
            0,
            0,
            1200,
            None,
            None,
            None,
            next(0, None),
            Role::Server,
        );
        assert_eq!(short.one_rtt, Some(1 + 1 + 3 + 16));
        let long = packet_overheads(
            Some(0),
            0,
            0,
            1200,
            None,
            None,
            None,
            next(1 << 24, Some(0)),
            Role::Server,
        );
        assert_eq!(long.one_rtt, Some(1 + 4 + 16));
    }

    #[test]
    fn nothing_is_sent_without_a_connection_id_to_send_with() {
        let overheads = packet_overheads(
            None,
            8,
            0,
            1200,
            next(0, None),
            next(0, None),
            None,
            next(0, None),
            Role::Client,
        );
        assert_eq!(
            overheads,
            PacketOverheads {
                expands_every_initial: true,
                ..PacketOverheads::default()
            }
        );
    }
}
