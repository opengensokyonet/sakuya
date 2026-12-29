use super::*;

// ---- the publisher ----

/// A change published through `&mut` that the core has not taken in yet.
#[derive(Debug)]
pub(super) enum KeyChange<J> {
    Publish {
        key: u64,
        intent: J,
        min: MinimumLengths,
        ready_len: usize,
        class: FlightClass,
    },
    Resize {
        key: u64,
        min: MinimumLengths,
    },
    SetReadyLen {
        key: u64,
        ready_len: usize,
    },
    Withdraw {
        key: u64,
    },
}

/// What a link path's planner left with the publisher, and what the
/// publisher found for it since.
#[derive(Debug)]
pub(super) struct PublisherWait {
    pub(super) serial: u64,
    /// Whether the planner waits: it left its room when it last planned,
    /// and has not planned since.
    pub(super) waiting: bool,
    /// What it left: whether it takes intents for any active link path,
    /// its room, the least room of content published that did not fit it,
    /// and whether it left content that did not fit.
    pub(super) wait: LinkPathWait,
    /// Whether something taken since may change its plan.
    pub(super) marked: bool,
}

/// The publisher of the ranked strategy (`RankedSendPublisher`): it takes
/// the intents published through `&mut`, with their resizing and
/// withdrawing, and keeps them for the core to take in when a planner plans
/// next. As it takes each, it compares it with the room each waiting link
/// path left with it, and marks those whose plan it may change: content
/// that fits the room, or a withdrawal while the link path left content
/// that did not fit; content that does not fit is kept as a threshold the
/// link path's room is compared with when it changes.
pub struct RankedSendPublisher<I: SendStrategyTypes> {
    next_key: u64,
    pub(super) changes: Vec<KeyChange<I::SendIntents>>,
    pub(super) waits: Vec<PublisherWait>,
    /// The keys of the intents that wait as too large, in order, as the
    /// core last found.
    pub(super) too_large: Vec<u64>,
    /// Whether a link path was marked since this was last asked.
    pub(super) plan_change: bool,
}

impl<I: SendStrategyTypes> fmt::Debug for RankedSendPublisher<I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RankedSendPublisher")
            .field("changes", &self.changes.len())
            .field("waits", &self.waits)
            .field("too_large", &self.too_large)
            .finish_non_exhaustive()
    }
}

impl<I: SendStrategyTypes> Default for RankedSendPublisher<I> {
    fn default() -> Self {
        Self {
            next_key: 0,
            changes: Vec::new(),
            waits: Vec::new(),
            too_large: Vec::new(),
            plan_change: false,
        }
    }
}

impl<I: SendStrategyTypes> RankedSendPublisher<I> {
    /// Compare `change` with the room of each waiting link path.
    fn compare(&mut self, change: ContentChange) {
        for wait in &mut self.waits {
            if wait.waiting && wait.wait.accepts && wait.wait.change_wakes(change) {
                wait.marked = true;
                self.plan_change = true;
            }
        }
    }

    pub(super) fn wait_of(&mut self, serial: u64) -> &mut PublisherWait {
        let at = match self.waits.iter().position(|wait| wait.serial == serial) {
            Some(at) => at,
            None => {
                self.waits.push(PublisherWait {
                    serial,
                    waiting: false,
                    wait: LinkPathWait::new(serial, false),
                    marked: false,
                });
                self.waits.len() - 1
            }
        };
        &mut self.waits[at]
    }

    fn pending_publish(&mut self, key: u64) -> Option<usize> {
        self.changes
            .iter()
            .position(|change| matches!(change, KeyChange::Publish { key: k, .. } if *k == key))
    }
}

impl<I: SendStrategyTypes, J: SendIntent> PublishOutcome<J, AnyActiveLinkPath>
    for RankedSendPublisher<I>
{
    type Outcome = KeyIntentTicket;
}

impl<I, J, Idx> PublishTo<J, AnyActiveLinkPath, Idx> for RankedSendPublisher<I>
where
    I: SendStrategyTypes,
    J: SendIntent,
    I::SendIntents: InjectSendIntent<J, Idx> + RankedIntent,
{
    fn publish_to(&mut self, intent: J, _: AnyActiveLinkPath) -> KeyIntentTicket {
        let intent = <I::SendIntents as InjectSendIntent<J, Idx>>::inject(intent);
        let min = I::min_lengths(&intent);
        let ready_len = intent.ready_len();
        let class = I::flight_class(&intent);
        let key = self.next_key;
        self.next_key += 1;
        self.changes.push(KeyChange::Publish {
            key,
            intent,
            min,
            ready_len,
            class,
        });
        self.compare(ContentChange::Needs {
            class,
            need: min.as_last,
        });
        KeyIntentTicket { key, class }
    }
}

/// Resizing and withdrawing compare as publishing does; an intent
/// withdrawn before the core took it in is forgotten. Changing how many
/// bytes an intent's frame source could write in one supply compares
/// nothing and marks no link path: the core takes the last count in, and a
/// planner reads it when it plans.
impl<I: SendStrategyTypes> IntentTicketChanges<KeyIntentTicket> for RankedSendPublisher<I> {
    fn resize(&mut self, ticket: &mut KeyIntentTicket, min: MinimumLengths) {
        let key = ticket.key;
        match self.pending_publish(key) {
            Some(at) => {
                if let KeyChange::Publish { min: pending, .. } = &mut self.changes[at] {
                    *pending = min;
                }
            }
            None => self.changes.push(KeyChange::Resize { key, min }),
        }
        self.compare(ContentChange::Needs {
            class: ticket.class,
            need: min.as_last,
        });
    }

    fn set_ready_len(&mut self, ticket: &mut KeyIntentTicket, ready_len: usize) {
        let key = ticket.key;
        // the last count of a key not taken in yet replaces the one before
        let pending = self
            .changes
            .iter_mut()
            .rev()
            .find_map(|change| match change {
                KeyChange::Publish {
                    key: k,
                    ready_len: pending,
                    ..
                }
                | KeyChange::SetReadyLen {
                    key: k,
                    ready_len: pending,
                } if *k == key => Some(pending),
                _ => None,
            });
        match pending {
            Some(pending) => *pending = ready_len,
            None => self.changes.push(KeyChange::SetReadyLen { key, ready_len }),
        }
    }

    fn withdraw(&mut self, ticket: KeyIntentTicket) {
        let key = ticket.key;
        if let Some(at) = self.pending_publish(key) {
            self.changes.remove(at);
            return;
        }
        self.changes.push(KeyChange::Withdraw { key });
        self.compare(ContentChange::Withdrawn);
    }

    fn release_written(&mut self, _: KeyIntentTicket) {}

    fn waits_too_large(&self, ticket: &KeyIntentTicket) -> bool {
        self.too_large.binary_search(&ticket.key).is_ok()
    }
}

/// What a component published, resized and withdrawn through the
/// publisher, as the tests of the components read it
/// (`PublisherChange`).
///
/// Only for tests: compiled with the feature `test-util`.
#[cfg(any(test, feature = "test-util"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublisherChange<J> {
    /// An intent was published with the key `key`.
    Published {
        /// The key of its ticket.
        key: u64,
        /// The intent.
        intent: J,
    },
    /// The intent of `key` needs `min` from now on.
    Resized {
        /// The key of its ticket.
        key: u64,
        /// What it needs.
        min: MinimumLengths,
    },
    /// The frame source of the intent of `key` could write `ready_len`
    /// bytes in one supply from now on; the last count since the changes
    /// were last taken.
    ReadyLenSet {
        /// The key of its ticket.
        key: u64,
        /// What it could write.
        ready_len: usize,
    },
    /// The intent of `key` was withdrawn.
    Withdrawn {
        /// The key of its ticket.
        key: u64,
    },
}

#[cfg(any(test, feature = "test-util"))]
impl<I: SendStrategyTypes> RankedSendPublisher<I> {
    /// What was published, resized and withdrawn since the last call, as
    /// the core would take it in, which it no longer will: a later resize
    /// or withdrawal of what was taken here comes as one of its own.
    ///
    /// Only for tests: compiled with the feature `test-util`.
    pub fn take_changes(&mut self) -> Vec<PublisherChange<I::SendIntents>> {
        self.changes
            .drain(..)
            .map(|change| match change {
                KeyChange::Publish { key, intent, .. } => {
                    PublisherChange::Published { key, intent }
                }
                KeyChange::Resize { key, min } => PublisherChange::Resized { key, min },
                KeyChange::SetReadyLen { key, ready_len } => {
                    PublisherChange::ReadyLenSet { key, ready_len }
                }
                KeyChange::Withdraw { key } => PublisherChange::Withdrawn { key },
            })
            .collect()
    }
}

impl<I: SendStrategyTypes> SendIntentPublisher for RankedSendPublisher<I> {
    fn take_plan_change(&mut self) -> PlanChange {
        if core::mem::take(&mut self.plan_change) {
            PlanChange::Possible
        } else {
            PlanChange::None
        }
    }
}
