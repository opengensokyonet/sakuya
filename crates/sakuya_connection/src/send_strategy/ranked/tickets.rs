use super::*;

// ---- tickets ----

const WAITING: u8 = 0;
pub(super) const CONSUMED: u8 = 1;
const WITHDRAWN: u8 = 2;
pub(super) const ENDED: u8 = 3;

/// What `mutex` holds, whether or not a holder panicked: every holder
/// writes whole values, so nothing is left half-written.
pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The ticket of an intent published through `&mut` to the publisher
/// (`KeyIntentTicket`): a key of the strategy's, with the intent's flight
/// class, and no state of its own. Its
/// intent is resized, withdrawn and let go through the publisher
/// ([`IntentTicketChanges`]); dropping it does nothing, and the intent
/// stays until it is consumed, withdrawn or ended.
#[must_use]
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct KeyIntentTicket {
    pub(super) key: u64,
    pub(super) class: FlightClass,
}

/// The state of one intent published through the intake, shared by the
/// strategy and the intent's ticket: consuming and withdrawing are ordered
/// by it, so only one of them happens. It also holds the least room the
/// intent needs now, which resizing the ticket changes, how many bytes its
/// frame source could write in one supply ([`RankedIntent::ready_len`]),
/// and whether the intent waits as too large; its lock is taken under no
/// other lock and takes none.
#[derive(Debug)]
pub(super) struct IntentCell {
    state: AtomicU8,
    pub(super) too_large: AtomicBool,
    min: Mutex<MinimumLengths>,
    /// Read and written on its own: no other value is ordered by it.
    ready_len: AtomicUsize,
    pub(super) class: FlightClass,
}

impl IntentCell {
    pub(super) fn new(min: MinimumLengths, ready_len: usize, class: FlightClass) -> Arc<Self> {
        Arc::new(Self {
            state: AtomicU8::new(WAITING),
            too_large: AtomicBool::new(false),
            min: Mutex::new(min),
            ready_len: AtomicUsize::new(ready_len),
            class,
        })
    }

    pub(super) fn state(&self) -> u8 {
        self.state.load(Ordering::Acquire)
    }

    pub(super) fn is_waiting(&self) -> bool {
        self.state() == WAITING
    }

    pub(super) fn leave_waiting(&self, to: u8) -> bool {
        self.state
            .compare_exchange(WAITING, to, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    pub(super) fn min(&self) -> MinimumLengths {
        *lock(&self.min)
    }

    fn resize(&self, min: MinimumLengths) {
        *lock(&self.min) = min;
    }

    pub(super) fn ready_len(&self) -> usize {
        self.ready_len.load(Ordering::Relaxed)
    }

    fn set_ready_len(&self, ready_len: usize) {
        self.ready_len.store(ready_len, Ordering::Relaxed);
    }
}

/// The ticket of an intent published through the intake, from the
/// application's threads (`CellIntentTicket`): it shares the intent's
/// state with the strategy, and dropping it withdraws the intent. `C` is
/// what this endpoint's reason to close holds.
#[must_use = "dropping the ticket withdraws a waiting intent"]
pub struct CellIntentTicket<C> {
    /// `None` only once it was let go without withdrawing.
    pub(super) cell: Option<Arc<IntentCell>>,
    pub(super) zone: Arc<SyncZone<C>>,
}

impl<C> fmt::Debug for CellIntentTicket<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CellIntentTicket")
            .field("state", &self.cell.as_ref().map(|cell| cell.state()))
            .finish_non_exhaustive()
    }
}

impl<C> CellIntentTicket<C> {
    fn cell(&self) -> &IntentCell {
        // invariant: only `release` takes the cell, and it takes the
        // ticket by value
        self.cell
            .as_ref()
            .expect("a ticket keeps its cell until it goes")
    }

    /// Why an ended intent ended.
    fn ended(&self) -> ConnectionClosedError<C> {
        // An intent of the core ends only once the close reason is set.
        ConnectionClosedError::new(
            self.zone
                .closed
                .get()
                .cloned()
                .expect("an ended intent has its close reason"),
        )
    }
}

impl<C> IntentTicketState for CellIntentTicket<C> {
    type End = ConnectionClosedError<C>;

    fn state(&self) -> IntentState<ConnectionClosedError<C>> {
        let cell = self.cell();
        match cell.state() {
            WAITING if cell.too_large.load(Ordering::Acquire) => IntentState::WaitingTooLarge,
            WAITING => IntentState::Waiting,
            CONSUMED => IntentState::Consumed,
            WITHDRAWN => IntentState::Withdrawn,
            _ => IntentState::Ended(self.ended()),
        }
    }
}

/// Resizing a waiting intent tells the planners waiting for content: one
/// whose room it now fits is woken. Changing how many bytes its frame
/// source could write in one supply tells none: a planner reads it when it
/// plans.
impl<C> IntentTicketResize for CellIntentTicket<C> {
    fn resize(&mut self, min: MinimumLengths) {
        let cell = self.cell();
        cell.resize(min);
        if cell.is_waiting() {
            self.zone.content_changed(ContentChange::Needs {
                class: cell.class,
                need: min.as_last,
            });
        }
    }

    fn set_ready_len(&mut self, ready_len: usize) {
        self.cell().set_ready_len(ready_len);
    }
}

/// Withdrawing and consuming are ordered by the intent's state: only one
/// of them takes place. A withdrawal that takes place leaves the intent out
/// of every plan made after it; one that comes after the plan that wrote
/// the intent ended reports it consumed. Whether a supply under way writes
/// the intent is its frame source's.
impl<C> IntentTicketWithdraw for CellIntentTicket<C> {
    type Report = IntentWithdrawReport<ConnectionClosedError<C>>;

    fn withdraw(self) -> Self::Report {
        let cell = self.cell();
        if cell.leave_waiting(WITHDRAWN) {
            self.zone.content_changed(ContentChange::Withdrawn);
            return IntentWithdrawReport::Withdrawn;
        }
        // The intent left waiting, and only this ticket withdraws it: it
        // was consumed or it ended.
        match cell.state() {
            CONSUMED => IntentWithdrawReport::Consumed,
            _ => IntentWithdrawReport::Ended(self.ended()),
        }
    }
}

/// The plan that wrote the intent consumes it: the ticket goes without
/// touching the zone.
impl<C> IntentTicketRelease for CellIntentTicket<C> {
    fn release(mut self) {
        self.cell = None;
    }
}

impl<C> Drop for CellIntentTicket<C> {
    fn drop(&mut self) {
        if let Some(cell) = &self.cell
            && cell.leave_waiting(WITHDRAWN)
        {
            self.zone.content_changed(ContentChange::Withdrawn);
        }
    }
}

// ---- the zone shared with the intake and the tickets ----

/// The room a link path's next datagram has, for each flight class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Room {
    pub(super) ack_only: usize,
    pub(super) in_flight: usize,
}

impl Room {
    pub(super) fn of(limits: &DatagramLimits) -> Self {
        Self {
            ack_only: limits.capacity_for(FlightClass::AckOnly),
            in_flight: limits.capacity_for(FlightClass::InFlight),
        }
    }

    pub(super) fn fits(&self, class: FlightClass, need: usize) -> bool {
        match class {
            FlightClass::AckOnly => need <= self.ack_only,
            FlightClass::InFlight => need <= self.in_flight,
        }
    }
}

/// What a link path's planner left in the zone when it last began to wait.
#[derive(Debug)]
pub(super) struct LinkPathWait {
    pub(super) serial: u64,
    /// Taken when it is woken, and when the planner plans again.
    pub(super) waker: Option<Waker>,
    /// Whether the link path takes intents for any active link path: its
    /// role, as the planner was last told.
    pub(super) accepts: bool,
    /// The room of its next datagram; `None` while it was told none.
    pub(super) room: Option<Room>,
    /// The least room needed by content published or resized while it
    /// waits that did not fit its room.
    pub(super) unplanned: Thresholds,
    /// Whether it left content that did not fit.
    pub(super) blocked: bool,
}

impl LinkPathWait {
    pub(super) fn new(serial: u64, accepts: bool) -> Self {
        Self {
            serial,
            waker: None,
            accepts,
            room: None,
            unplanned: Thresholds::default(),
            blocked: false,
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct Waits {
    /// Counts the changes of content made in the zone; a planner that
    /// began to plan at another count plans again instead of waiting.
    pub(super) changes: u64,
    pub(super) link_paths: Vec<LinkPathWait>,
}

/// How content changed outside the core.
#[derive(Debug, Clone, Copy)]
pub(super) enum ContentChange {
    /// Content of `class` needing at least `need` bytes was published or
    /// resized.
    Needs { class: FlightClass, need: usize },
    /// A waiting intent was withdrawn.
    Withdrawn,
}

/// What the core shares with its intake and the intake's tickets, once
/// asked for an intake: the reason the connection closed, and what each
/// link path's planner needs to be woken from the application's threads.
#[derive(Debug)]
pub(super) struct SyncZone<C> {
    pub(super) closed: OnceLock<CloseReason<C>>,
    pub(super) waits: Mutex<Waits>,
    pub(super) held_wakes: HeldWakes,
}

impl<C> SyncZone<C> {
    pub(super) fn new(closed: Option<CloseReason<C>>, link_paths: Vec<LinkPathWait>) -> Arc<Self> {
        Arc::new(Self {
            closed: closed.map_or_else(OnceLock::new, OnceLock::from),
            waits: Mutex::new(Waits {
                changes: 0,
                link_paths,
            }),
            held_wakes: HeldWakes::default(),
        })
    }

    /// Count `change`, and wake the waiting planners it may let send: the
    /// zone is let go before they are woken, and while a hold lives they are
    /// kept for it.
    pub(super) fn content_changed(&self, change: ContentChange) {
        let mut woken = Vec::new();
        {
            let mut waits = lock(&self.waits);
            waits.changes = waits.changes.wrapping_add(1);
            for wait in &mut waits.link_paths {
                if !wait.accepts || wait.waker.is_none() {
                    continue;
                }
                if wait.change_wakes(change) {
                    woken.extend(wait.waker.take());
                }
            }
        }
        self.held_wakes.wake(woken);
    }
}

impl LinkPathWait {
    /// Whether `change` may let the waiting link path send: content that
    /// fits its room, or a withdrawal while it left content that did not
    /// fit; content that does not fit is kept as a threshold.
    pub(super) fn change_wakes(&mut self, change: ContentChange) -> bool {
        match change {
            ContentChange::Needs { class, need } => {
                let fits = self.room.is_some_and(|room| room.fits(class, need));
                if !fits {
                    self.unplanned.add(DatagramRoomLimit::Class(class), need);
                }
                fits
            }
            ContentChange::Withdrawn => self.blocked,
        }
    }
}
