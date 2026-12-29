//! A send strategy that ranks content: acknowledgments first, then path
//! validation, the handshake, control frames, path MTU probes and
//! application data, and within a rank by encryption level.
//!
//! A plan orders content; whether an item fits is found when it is
//! written. Content that does not fit an empty datagram is not planned,
//! and leaves the least room it needs as a threshold: when it holds its
//! place, nothing ranked after it goes into the datagram, so it is not
//! starved by what comes later, unless it does not hold its place (a path
//! MTU probe, or content waiting for a larger datagram size). Each item
//! says whether it holds its place ([`PlannedItem::holds_place`]): one that
//! writes nothing ends the datagram when it does, and is passed over when it
//! does not. Content whose kind of packet the link path cannot send at all
//! now, as its keys are gone or no connection ID is offered, is passed over:
//! it holds no place and leaves no threshold, as no room would let it go. A
//! datagram's packets go in increasing encryption level: content of a lower
//! level than what is already planned yields, and with it everything after
//! it, to the next datagram.
//!
//! The core holds the intents published through the intake for any active
//! link path; what the driver's own components have to send comes with each
//! request for a plan ([`DriverContent`]), and the planner keeps none of
//! it. A planner with nothing to plan keeps, for each flight class, the
//! least room blocked content needs, and is woken when its observed
//! conditions reach it, when content is published, or when the keys or its
//! role change; the driver wakes the sending call when its own content
//! changes.
//!
//! Not every active link path takes those intents: a link path that is
//! regular and not stalled takes them, while one on standby
//! ([`LinkPathPreference::Standby`]) or stalled
//! ([`DatagramLimits::is_stalled`]) gives way as long as another does not
//! (module `carrying`). What the driver's own components have to send goes
//! out on every link path all the same.
//!
//! A closing link path sends its close packet again
//! ([`PlannedDatagram::ResendClose`]) once it is sealed, and then for the
//! first, second, fourth, eighth and every further power of two among the
//! datagrams it received since ([`CloseResendFacts`]): the rate falls as the
//! peer keeps sending (RFC 9000 §10.2.1). The planner keeps how many had
//! arrived when it last sent the close packet again; a draining link path
//! sends nothing.
//!
//! Application data goes by urgency ([`RankedIntent::urgency`]): a smaller
//! urgency always before a larger one, and within one urgency in turns,
//! each datagram starting after the intent that was given its turn last on
//! the link path. Application data that does not fit is passed over.
//!
//! An ordinary 1-RTT STREAM waits to open a datagram while pacing alone
//! limits its size and the pacer has a release scheduled. The target is
//! the smaller of the path capacity and the available congestion window.
//! A probe permit lifts the wait. Another eligible source may open the
//! datagram first, after which the STREAM can use the remaining room.
//!
//! It waits too while the congestion window leaves less than a full
//! datagram ([`DatagramLimits::capacity_for`] of
//! [`FlightClass::AckOnly`]), bytes are in flight
//! ([`DatagramLimits::nothing_in_flight`]) and no probe permit is held, if
//! the data its stream could write in one supply
//! ([`RankedIntent::ready_len`]) is more than the datagram the window
//! leaves could carry: what [`FlightClass::InFlight`] content may take
//! now, less the packet's overhead and the STREAM frame's header. The wait
//! ends once the window leaves a full datagram, once that data fits what
//! the window leaves, once nothing is in flight, or once a probe permit
//! comes. The count of data is the intent's value: a stream changes it
//! without waking a planner, and a planner reads it when it plans. While
//! a STREAM waits for the window, more data written only makes it wait
//! longer; what lowers the count, an acknowledgment of data waiting to be
//! sent again or a reset, comes with a change of the window or of the
//! intent, which wakes the planner.
//!
//! A path MTU probe ([`RankedIntent::exact_datagram_size`]) leads a
//! datagram of exactly its size, and nothing is planned after it: the
//! datagram carries its PING and the PADDING that brings it to the size.
//! Ranked after other content, it waits for a datagram that starts with
//! it; it goes when the whole size can go now
//! ([`DatagramLimits::pmtu_probe_capacity`]), past no permit, also while
//! the link path does not carry 1200 bytes and nothing else goes, and
//! leaves its size as a threshold when it cannot. While nothing else goes,
//! content that holds its place does not hold it against a probe.
//!
//! Content that only rides along ([`SendIntent::only_piggybacks`]), such as
//! an ACK frame the obligation wants in a packet sent anyway, opens no
//! packet and no datagram and leaves no threshold: once the rest of the
//! datagram is planned, it goes first into the packet of its kind, if the
//! plan has one, and after content that opens the datagram.
//!
//! A supply that writes something consumes its intent, except an intent
//! that stays after writing ([`RankedIntent::stays_after_writing`]), such as
//! a stream's data: its source wrote as much as it could and resized or
//! withdrew it, and the next plan takes it by the room it needs then. The
//! strategy does not order writing an intent against withdrawing it on
//! another thread: a frame source whose intents can be withdrawn so, such
//! as the DATAGRAM frames, orders the two by its own state.
//!
//! Intents published through the intake ([`RankedSendIntake`]), from the
//! application's threads, wait
//! in a zone the core shares with the intake and the tickets, under a lock
//! nothing else is taken under: the core takes them in when a planner
//! plans. A planner that waits for content leaves there, for its link
//! path, the room its next datagram has and its waker; an intent published
//! or resized that fits that room wakes it, one that does not is kept as a
//! threshold the link path's conditions are compared with. A planner waits
//! only if nothing was published, resized or withdrawn there since it began
//! to plan; otherwise it plans again, so no wake-up is lost. Withdrawing a
//! waiting intent wakes the planners that something blocks, as the intent
//! may have been what blocked them. A planner that gives out a plan leaves
//! its waker there as well, as one that something blocks: a sending call
//! that could not fill the plan waits without asking again, and what is
//! published after the plan wakes it. What changed there while the plan was
//! made found no waker, so the call is woken for it at once.
//!
//! A planner is woken once the zone's lock is let go; while a component
//! that publishes under a lock of its own holds the wakes
//! ([`RankedWakeHold`]), they are kept until it let its lock go too.

use core::{
    fmt,
    marker::PhantomData,
    sync::atomic::Ordering,
    task::{Context, Poll, Waker},
};
use std::sync::{Arc, OnceLock, PoisonError};

use smallvec::SmallVec;

use sakuya_stream_v1::{
    connection::{CloseReason, ConnectionClosedError},
    send_options::urgency::Urgency,
};
use sakuya_wire_v1::encryption_level::EncryptionLevel;

use super::{
    AnyActiveLinkPath, CloseResendFacts, DatagramFillPlan, DatagramLimits, DatagramRoomLimit,
    DriverContent, EmptyDatagramNeed, FrameSourceCursor, FrameSourceSet, HoldWakes,
    InjectSendIntent, IntakeSendIntentHandle, IntentState, IntentTicketChanges,
    IntentTicketRelease, IntentTicketResize, IntentTicketState, IntentTicketWithdraw,
    IntentWithdrawReport, LeadingContent, LinkPathPreference, LinkPathRoleKind,
    LinkPathSendPlanner, MinimumLengths, Observe, PacketOverheads, PathValidationFrame, PlanChange,
    PlannedDatagram, PlannedItem, PlannedPacket, PlannedPacketKind, PublishOutcome, PublishTo,
    SendIntent, SendIntentIntake, SendIntentPublisher, SendStrategy, SendStrategyTypes,
    SharedPublishTo, SharedSendStrategy, SupplyFeedback,
    congestion_window::AnswerCongestionWindow,
    datagram_room::{AnswerDatagramRoom, LinkPathDatagramRoom, WatchDatagramRoom},
};
use sakuya_wire_v1::frame::write::FlightClass;

mod carrying;
mod congestion_window;
mod held_wakes;
mod intake;
mod kept_order;
mod plan;
mod planner;
mod publisher;
mod rank;
mod room_watch;
mod selection;
mod sync;
mod tickets;

use held_wakes::HeldWakes;
pub use held_wakes::RankedWakeHold;
pub use intake::RankedSendIntake;
use kept_order::{Group, KeptIntents, OTHERS, Rest, StreamRoom, StreamsFound};
use plan::{Planned, PlannedContent, add_item};
pub use plan::{RankedCursor, RankedFeedback, RankedPlan};
pub use planner::RankedLinkPathSendPlanner;
use planner::{
    CloseResends, IntentOrder, Thresholds, URGENCIES, add_least, intent_order,
    pacing_limits_stream, whole_with, window_holds_stream, window_limits_stream,
};
use publisher::KeyChange;
#[cfg(any(test, feature = "test-util"))]
pub use publisher::PublisherChange;
pub use publisher::RankedSendPublisher;
pub use rank::{RankedIntent, SendPriority, SendRank};
use room_watch::RoomWatch;
use selection::{Held, PacketPlan, PacketPlans, Place, PlannedEntries, PlannedEntry, TooLarge};
use sync::{AtomicBool, AtomicU8, AtomicUsize, Mutex, MutexGuard};
use tickets::{CONSUMED, ContentChange, ENDED, IntentCell, LinkPathWait, Room, SyncZone, lock};
pub use tickets::{CellIntentTicket, KeyIntentTicket};

// ---- the core ----

/// The state of an intent the core took in from the publisher.
#[derive(Debug, Clone, Copy)]
struct Keyed {
    key: u64,
    min: MinimumLengths,
    /// What its frame source could write in one supply
    /// ([`RankedIntent::ready_len`]).
    ready_len: usize,
    class: FlightClass,
    /// Cleared once a plan consumed it.
    waiting: bool,
}

/// An intent the core holds, with the state its ticket `S` shares: a key's
/// ([`Keyed`]), or the cell of one published through the intake.
#[derive(Debug)]
struct Entry<J, S> {
    intent: J,
    state: S,
    /// When it was taken in, among the intents of the core.
    order: u64,
    /// Whether the intent stays after a supply that wrote something
    /// ([`RankedIntent::stays_after_writing`]).
    stays: bool,
    /// Whether the intent supplies STREAM frames ([`RankedIntent::is_stream`]).
    is_stream: bool,
    /// The serials of the active link paths that passed it over last as
    /// too large for them.
    too_large_on: SmallVec<[u64; 1]>,
}

/// An intent published through the intake, not yet taken in by the core.
#[derive(Debug)]
struct Published<J> {
    intent: J,
    cell: Arc<IntentCell>,
}

/// What the core knows of a link path: its role, as its planner told, and
/// what decides whether it carries the content of any active link path
/// (see the module `carrying`).
#[derive(Debug)]
struct LinkPathEntry<L> {
    serial: u64,
    id: L,
    role: LinkPathRoleKind,
    /// As the link path's planner last gathered it: regular until the
    /// planner first plans ([`add_link_path`](SendStrategy::add_link_path)).
    preference: LinkPathPreference,
    /// Whether the link path's limits last told it stalled
    /// ([`DatagramLimits::is_stalled`]): not stalled until the planner
    /// first plans.
    stalled: bool,
    /// Whether the link path carries the content of any active link path:
    /// kept as the core finds it, for the planner of the link path to read
    /// where it has no access to the core.
    carrying: Arc<AtomicBool>,
}

/// What the core shares once it is asked for an intake.
struct Shared<I: SendStrategyTypes> {
    published: Arc<Mutex<Vec<Published<I::SendIntents>>>>,
    zone: Arc<SyncZone<I::CloseCause>>,
}

/// The core of the ranked strategy, for the composition's types `I`.
pub struct RankedSendStrategy<I: SendStrategyTypes> {
    intents: KeptIntents<I::SendIntents>,
    /// Whether a link path may hold an intent as too large
    /// ([`Entry::too_large_on`]).
    any_too_large: bool,
    /// Plan no datagram by turns, for the tests that compare.
    #[cfg(test)]
    plans_whole: bool,
    /// Whether the last plan was made by turns, for the tests that count.
    #[cfg(test)]
    planned_by_turns: bool,
    link_paths: Vec<LinkPathEntry<I::LinkPathIdentifier>>,
    keys: [bool; 4],
    handshake_confirmed: bool,
    closed: Option<CloseReason<I::CloseCause>>,
    next_order: u64,
    next_serial: u64,
    /// `None` until a component asks for an intake.
    shared: Option<Shared<I>>,
    /// The changes that may change the datagram room, shared with the
    /// planners of the link paths.
    room_watch: Arc<RoomWatch>,
}

impl<I: SendStrategyTypes> fmt::Debug for RankedSendStrategy<I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RankedSendStrategy")
            .field("intents", &self.intents)
            .field("link_paths", &self.link_paths.len())
            .field("keys", &self.keys)
            .field("handshake_confirmed", &self.handshake_confirmed)
            .field("shared", &self.shared.is_some())
            .finish_non_exhaustive()
    }
}

impl<I: SendStrategyTypes> Default for RankedSendStrategy<I> {
    fn default() -> Self {
        Self::new()
    }
}

fn level_index(level: EncryptionLevel) -> usize {
    match level {
        EncryptionLevel::Initial => 0,
        EncryptionLevel::ZeroRtt => 1,
        EncryptionLevel::Handshake => 2,
        EncryptionLevel::OneRtt => 3,
    }
}

fn level_of(kind: PlannedPacketKind) -> EncryptionLevel {
    match kind {
        PlannedPacketKind::Initial => EncryptionLevel::Initial,
        PlannedPacketKind::Handshake => EncryptionLevel::Handshake,
        PlannedPacketKind::ZeroRtt => EncryptionLevel::ZeroRtt,
        PlannedPacketKind::OneRtt
        | PlannedPacketKind::OneRttProbe
        | PlannedPacketKind::SettlingProbe => EncryptionLevel::OneRtt,
    }
}

impl<I: SendStrategyTypes> RankedSendStrategy<I> {
    /// A core with no intents, no link paths and no send keys yet, sharing
    /// nothing.
    pub fn new() -> Self {
        Self {
            intents: KeptIntents::new(),
            any_too_large: false,
            #[cfg(test)]
            plans_whole: false,
            #[cfg(test)]
            planned_by_turns: false,
            link_paths: Vec::new(),
            keys: [false; 4],
            handshake_confirmed: false,
            closed: None,
            next_order: 0,
            next_serial: 0,
            shared: None,
            room_watch: Arc::default(),
        }
    }

    fn can_send(&self, kind: PlannedPacketKind) -> bool {
        let level = level_of(kind);
        if self.handshake_confirmed
            && matches!(level, EncryptionLevel::Initial | EncryptionLevel::Handshake)
        {
            return false;
        }
        self.keys[level_index(level)]
    }

    fn take_order(&mut self) -> u64 {
        let order = self.next_order;
        self.next_order += 1;
        order
    }
}

impl<I> RankedSendStrategy<I>
where
    I: SendStrategyTypes,
    I::SendIntents: RankedIntent,
{
    /// The group `intent` is kept in, and an entry for it.
    fn entry<S>(&mut self, intent: I::SendIntents, state: S) -> (usize, Entry<I::SendIntents, S>) {
        let rank = intent.rank();
        let group = if rank.priority == SendPriority::ApplicationData {
            usize::from(intent.urgency().get())
        } else {
            OTHERS
        };
        let is_stream = intent.is_stream();
        debug_assert!(
            !is_stream || (group != OTHERS && !rank.holds_place),
            "a STREAM is application data that does not hold its place"
        );
        let entry = Entry {
            stays: intent.stays_after_writing(),
            is_stream,
            order: self.take_order(),
            intent,
            state,
            too_large_on: SmallVec::new(),
        };
        (group, entry)
    }

    /// Take in what was published through the publisher and the intake;
    /// the publisher forgets the waits of link paths that ended.
    fn take_in(&mut self, published: &mut RankedSendPublisher<I>) {
        let link_paths = &self.link_paths;
        published.waits.retain(|wait| {
            link_paths
                .iter()
                .any(|link_path| link_path.serial == wait.serial)
        });
        for change in published.changes.drain(..) {
            if self.closed.is_some() {
                continue;
            }
            match change {
                KeyChange::Publish {
                    key,
                    intent,
                    min,
                    ready_len,
                    class,
                } => {
                    let (group, entry) = self.entry(
                        intent,
                        Keyed {
                            key,
                            min,
                            ready_len,
                            class,
                            waiting: true,
                        },
                    );
                    self.intents.push_keyed(group, entry);
                }
                KeyChange::Resize { key, min } => {
                    if let Some(keyed) = self.intents.keyed_mut(key) {
                        keyed.min = min;
                    }
                }
                KeyChange::SetReadyLen { key, ready_len } => {
                    if let Some(keyed) = self.intents.keyed_mut(key) {
                        keyed.ready_len = ready_len;
                    }
                }
                KeyChange::Withdraw { key } => self.intents.withdraw(key),
            }
        }
        let Some(shared) = &self.shared else {
            return;
        };
        let taken: Vec<_> = lock(&shared.published).drain(..).collect();
        for published in taken {
            let (group, entry) = self.entry(published.intent, published.cell);
            self.intents.push_celled(group, entry);
        }
    }

    /// The link path of `serial` planned: the intents it passed over as
    /// too large for it are `too_large`, and the others it does not hold
    /// so; an intent too large for every link path that carries, while
    /// there is one, waits as too large, and the publisher and the cells
    /// say so.
    fn found_too_large(
        &mut self,
        serial: u64,
        too_large: &[Held],
        published: &mut RankedSendPublisher<I>,
    ) {
        // usually none was too large and none is
        if too_large.is_empty() && published.too_large.is_empty() && !self.any_too_large {
            return;
        }
        for group in self.intents.occupied() {
            let Group { keyed, celled } = self.intents.group_mut(group);
            for entry in keyed {
                entry.too_large_on.retain(|on| *on != serial);
            }
            for entry in celled {
                entry.too_large_on.retain(|on| *on != serial);
            }
        }
        for held in too_large {
            let too_large_on = match *held {
                Held::Keyed(at) => {
                    &mut self.intents.group_mut(at.group()).keyed[at.index].too_large_on
                }
                Held::Cell(at) => {
                    &mut self.intents.group_mut(at.group()).celled[at.index].too_large_on
                }
                Held::Driver(_) => continue,
            };
            too_large_on.push(serial);
        }
        let active = self.carrying_serials();
        let too_large_everywhere =
            |on: &[u64]| !active.is_empty() && active.iter().all(|serial| on.contains(serial));
        published.too_large.clear();
        self.any_too_large = false;
        for group in self.intents.occupied() {
            let Group { keyed, celled } = self.intents.group(group);
            for entry in keyed {
                self.any_too_large |= !entry.too_large_on.is_empty();
                if too_large_everywhere(&entry.too_large_on) {
                    published.too_large.push(entry.state.key);
                }
            }
            for entry in celled {
                self.any_too_large |= !entry.too_large_on.is_empty();
                entry
                    .state
                    .too_large
                    .store(too_large_everywhere(&entry.too_large_on), Ordering::Release);
            }
        }
        // each group is in the order of the keys
        published.too_large.sort_unstable();
    }
}

impl<I> SendStrategy<I> for RankedSendStrategy<I>
where
    I: SendStrategyTypes,
    I::SendIntents: RankedIntent,
    I::LinkPathIdentifier: Clone + PartialEq,
{
    type Destination = AnyActiveLinkPath;
    type LinkPathSendPlanner = RankedLinkPathSendPlanner<I>;
    type Publisher = RankedSendPublisher<I>;

    /// The link path counts as regular and not stalled until its planner
    /// first plans and tells the core what the driver gathered for it. If
    /// it is on standby or stalled, it keeps the other link paths back
    /// until then: they carry again, and are woken, once it tells. That
    /// matters only for a link path added with the role active whose logical
    /// path is on standby already; the link paths of the multipath part
    /// begin as candidates, which plan before they are active.
    fn add_link_path(
        &mut self,
        id: I::LinkPathIdentifier,
        role: LinkPathRoleKind,
    ) -> Self::LinkPathSendPlanner {
        let serial = self.next_serial;
        self.next_serial += 1;
        let before = self.carrying_serials();
        let carrying = Arc::new(AtomicBool::new(false));
        self.link_paths.push(LinkPathEntry {
            serial,
            id,
            role,
            preference: LinkPathPreference::Regular,
            stalled: false,
            carrying: Arc::clone(&carrying),
        });
        if let Some(shared) = &self.shared {
            lock(&shared.zone.waits)
                .link_paths
                .push(LinkPathWait::new(serial, false));
        }
        // a link path that begins can only keep others back, so none that
        // waits is woken
        self.carriers_changed(&before, None, serial);
        self.room_watch.changed();
        RankedLinkPathSendPlanner {
            serial,
            zone: None,
            role,
            carrying,
            limits: None,
            overheads: PacketOverheads::default(),
            thresholds: Thresholds::default(),
            turns: [None; URGENCIES],
            close_resends: CloseResends::default(),
            room_watch: Arc::clone(&self.room_watch),
            types: PhantomData,
        }
    }

    fn send_keys_available(&mut self, level: EncryptionLevel) -> PlanChange {
        let index = level_index(level);
        if self.keys[index] {
            return PlanChange::None;
        }
        self.keys[index] = true;
        self.room_watch.changed();
        PlanChange::Possible
    }

    fn handshake_confirmed(&mut self) -> PlanChange {
        if self.handshake_confirmed {
            return PlanChange::None;
        }
        self.handshake_confirmed = true;
        self.room_watch.changed();
        PlanChange::Possible
    }

    fn no_more_active_link_paths(&mut self, reason: CloseReason<I::CloseCause>) {
        let reason = self.closed.get_or_insert(reason);
        // Readers can observe ENDED as soon as either collection releases
        // its first ticket. Publish the reason before both transitions.
        if let Some(shared) = &self.shared {
            let _ = shared.zone.closed.set(reason.clone());
        }
        self.intents.end();
        if let Some(shared) = &self.shared {
            let queued = core::mem::take(&mut *lock(&shared.published));
            for published in queued {
                published.cell.leave_waiting(ENDED);
            }
        }
        self.room_watch.changed();
    }
}

/// The zone is made when the first component asks for the intake: the
/// planners of the link paths there then wait in it too, from their
/// next plan on.
impl<I> SharedSendStrategy<I> for RankedSendStrategy<I>
where
    I: SendStrategyTypes,
    I::SendIntents: RankedIntent,
    I::LinkPathIdentifier: Clone + PartialEq,
{
    type Intake = RankedSendIntake<I>;

    fn intake(&mut self) -> RankedSendIntake<I> {
        let carrying = self.carrying_serials();
        let link_paths = &self.link_paths;
        let shared = self.shared.get_or_insert_with(|| Shared {
            published: Arc::new(Mutex::new(Vec::new())),
            zone: SyncZone::new(
                self.closed.clone(),
                link_paths
                    .iter()
                    .map(|link_path| {
                        LinkPathWait::new(link_path.serial, carrying.contains(&link_path.serial))
                    })
                    .collect(),
            ),
        });
        RankedSendIntake {
            published: Arc::clone(&shared.published),
            zone: Arc::clone(&shared.zone),
        }
    }
}

/// Any active link path, the one destination, may send content as large as
/// the largest room of the link paths that carry it: content too large for
/// them all waits ([`IntentState::WaitingTooLarge`]), so the answer counts
/// as the same link paths do. Candidate, settling, closing and draining
/// link paths send no application data, and are not counted, nor are the
/// active ones that give way to others (module `carrying`); with no link
/// path that carries there is no answer. A reading of a link path the core
/// does not know is counted if its role is active.
impl<I> AnswerDatagramRoom<I> for RankedSendStrategy<I>
where
    I: SendStrategyTypes,
    I::SendIntents: RankedIntent,
    I::LinkPathIdentifier: Clone + PartialEq,
{
    fn frame_room(
        &self,
        _: &AnyActiveLinkPath,
        link_paths: impl Iterator<Item = LinkPathDatagramRoom<I::LinkPathIdentifier>>,
    ) -> Option<usize> {
        let carrying = self.carrying_serials();
        link_paths
            .filter(|link_path| link_path.role == LinkPathRoleKind::Active)
            .filter(|link_path| {
                self.link_paths
                    .iter()
                    .find(|entry| entry.id == link_path.link_path)
                    .is_none_or(|entry| carrying.contains(&entry.serial))
            })
            .map(|link_path| link_path.frame_room)
            .max()
    }
}

/// The room may change with what changes the link paths and their roles, and
/// with what the planners are told of the limits and the overheads of a
/// packet; more is reported than changes an answer, none is missed.
impl<I> WatchDatagramRoom<I> for RankedSendStrategy<I>
where
    I: SendStrategyTypes,
    I::SendIntents: RankedIntent,
    I::LinkPathIdentifier: Clone + PartialEq,
{
    fn datagram_room_inputs_changed(&mut self) {
        self.room_watch.changed();
    }

    fn datagram_room_generation(&self) -> u64 {
        self.room_watch.generation()
    }

    fn wake_on_datagram_room_change(&mut self, waker: &Waker) {
        self.room_watch.wake_on_change(waker);
    }
}

#[cfg(test)]
pub(crate) mod tests;
