//! The intents the core holds, kept in the order plans take them
//! ([`KeptIntents`]), and the walk over the application data of one datagram
//! an intent at a time ([`Rest`]).
//!
//! Application data of one urgency goes in the order it was taken in, each
//! datagram starting after the intent given its turn last on the link path:
//! a circle that needs no sorting while the intents are kept in that order.
//! What an intent needs and whether it waits still is read when the walk
//! comes to it, so a change of either changes nothing here. An intent that
//! waits no more is passed over by the walks and forgotten later, with many
//! others.
//!
//! The walk gives what planning all intents gives, for the datagrams
//! it is used for: while the intents of application data all supply STREAM
//! frames and nothing but the room of the datagram holds them back
//! ([`RankedLinkPathSendPlanner::takes_turns`]).
//!
//! [`RankedLinkPathSendPlanner::takes_turns`]: super::RankedLinkPathSendPlanner

use core::{array, fmt, ops::Range};
use std::sync::Arc;

use sakuya_wire_v1::frame::write::FlightClass;

use super::{
    CONSUMED, ENDED, Entry, Held, IntentCell, IntentOrder, Keyed, Place, PlannedEntry, URGENCIES,
};

/// The group of the intents that are no application data, after the groups
/// of the urgencies.
pub(super) const OTHERS: usize = URGENCIES;

const GROUPS: usize = URGENCIES + 1;

/// How many intents may be taken in, beside as many as were left, before
/// those that wait no more are forgotten.
const FEW: usize = 16;

/// The fewest bytes a STREAM frame takes: its type and its stream ID.
const LEAST_STREAM: usize = 2;

/// The intents of one urgency of application data, or those that are none,
/// each list in the order its intents were taken in.
pub(super) struct Group<J> {
    /// Taken in from the publisher; in the order of their keys too.
    pub(super) keyed: Vec<Entry<J, Keyed>>,
    /// Taken in from the intake.
    pub(super) celled: Vec<Entry<J, Arc<IntentCell>>>,
}

/// The intents the core holds, by urgency (`KeptIntents`).
pub(super) struct KeptIntents<J> {
    groups: [Group<J>; GROUPS],
    /// A bit for each group that may hold intents.
    occupied: u16,
    /// How many intents of application data do not supply STREAM frames.
    not_streams: usize,
    /// How often an intent was seen that waits no more, since they were
    /// last forgotten.
    gone: usize,
    /// How many intents were taken in since then.
    taken_in: usize,
    /// How many were left then.
    left: usize,
}

impl<J> fmt::Debug for KeptIntents<J> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = |of: fn(&Group<J>) -> usize| self.groups.iter().map(of).sum::<usize>();
        f.debug_struct("KeptIntents")
            .field("keyed", &count(|group| group.keyed.len()))
            .field("celled", &count(|group| group.celled.len()))
            .field("not_streams", &self.not_streams)
            .finish_non_exhaustive()
    }
}

impl<J> KeptIntents<J> {
    pub(super) fn new() -> Self {
        Self {
            groups: array::from_fn(|_| Group {
                keyed: Vec::new(),
                celled: Vec::new(),
            }),
            occupied: 0,
            not_streams: 0,
            gone: 0,
            taken_in: 0,
            left: 0,
        }
    }

    pub(super) fn group(&self, group: usize) -> &Group<J> {
        &self.groups[group]
    }

    pub(super) fn group_mut(&mut self, group: usize) -> &mut Group<J> {
        &mut self.groups[group]
    }

    /// The groups that may hold intents: those of the urgencies first, in
    /// their order.
    pub(super) fn occupied(&self) -> impl Iterator<Item = usize> + Clone + use<J> {
        let mut left = self.occupied;
        core::iter::from_fn(move || {
            (left != 0).then(|| {
                let group = left.trailing_zeros() as usize;
                left &= left - 1;
                group
            })
        })
    }

    fn added(&mut self, group: usize, is_stream: bool) {
        self.occupied |= 1 << group;
        self.taken_in += 1;
        self.not_streams += usize::from(group != OTHERS && !is_stream);
    }

    /// Take in `entry`, whose order and key are above those of all before.
    pub(super) fn push_keyed(&mut self, group: usize, entry: Entry<J, Keyed>) {
        self.added(group, entry.is_stream);
        self.groups[group].keyed.push(entry);
    }

    /// Take in `entry`, whose order is above those of all before.
    pub(super) fn push_celled(&mut self, group: usize, entry: Entry<J, Arc<IntentCell>>) {
        self.added(group, entry.is_stream);
        self.groups[group].celled.push(entry);
    }

    fn place_of(&self, key: u64) -> Option<Place> {
        self.occupied().find_map(|group| {
            self.groups[group]
                .keyed
                .binary_search_by_key(&key, |entry| entry.state.key)
                .ok()
                .map(|index| Place::new(group, index))
        })
    }

    pub(super) fn keyed_mut(&mut self, key: u64) -> Option<&mut Keyed> {
        let place = self.place_of(key)?;
        Some(&mut self.groups[place.group()].keyed[place.index].state)
    }

    /// The intent of `key` was withdrawn.
    pub(super) fn withdraw(&mut self, key: u64) {
        if let Some(place) = self.place_of(key) {
            let group = place.group();
            let entry = self.groups[group].keyed.remove(place.index);
            self.not_streams -= usize::from(group != OTHERS && !entry.is_stream);
        }
    }

    /// The intent at `held` was written, and does not stay.
    pub(super) fn consumed(&mut self, held: Held) {
        match held {
            Held::Keyed(place) => {
                self.groups[place.group()].keyed[place.index].state.waiting = false;
            }
            Held::Cell(place) => {
                self.groups[place.group()].celled[place.index]
                    .state
                    .leave_waiting(CONSUMED);
            }
            Held::Driver(_) => return,
        }
        self.gone += 1;
    }

    /// A walk passed over `count` intents that wait no more.
    pub(super) fn passed_over_gone(&mut self, count: usize) {
        self.gone += count;
    }

    /// How many intents are held, those that wait no more included.
    pub(super) fn held(&self) -> usize {
        self.occupied()
            .map(|group| self.groups[group].keyed.len() + self.groups[group].celled.len())
            .sum()
    }

    /// Forget the intents that wait no more, unless that would look at many
    /// that wait to find few that do not.
    ///
    /// They are forgotten once plans passed over as many as a quarter of what
    /// is held, or once more were taken in than were left the last time: a
    /// plan does not come to those of a later urgency, nor back to those before
    /// where it began. So never more are held than twice as many as were left
    /// then, and [`FEW`]. While intents of application data do not supply STREAM
    /// frames they are forgotten each time, as those keep the others from
    /// taking turns.
    #[inline]
    pub(super) fn forget_gone(&mut self) {
        if self.not_streams > 0
            || self.taken_in > self.left + FEW
            || (self.gone > 0 && self.gone > self.held() / 4)
        {
            self.forget_all_gone();
        }
    }

    fn forget_all_gone(&mut self) {
        let mut not_streams = 0;
        for group in self.occupied() {
            let data = group != OTHERS;
            let Group { keyed, celled } = &mut self.groups[group];
            keyed.retain(|entry| {
                not_streams += usize::from(data && entry.state.waiting && !entry.is_stream);
                entry.state.waiting
            });
            celled.retain(|entry| {
                let waiting = entry.state.is_waiting();
                not_streams += usize::from(data && waiting && !entry.is_stream);
                waiting
            });
            if keyed.is_empty() && celled.is_empty() {
                self.occupied &= !(1 << group);
            }
        }
        self.not_streams = not_streams;
        self.gone = 0;
        self.taken_in = 0;
        self.left = self.held();
    }

    /// Whether the intents of application data are more than `count`, all
    /// of them of STREAM frames.
    pub(super) fn only_streams_above(&self, count: usize) -> bool {
        self.not_streams == 0
            && self
                .occupied()
                .filter(|&group| group != OTHERS)
                .map(|group| self.groups[group].keyed.len() + self.groups[group].celled.len())
                .sum::<usize>()
                > count
    }

    /// No intent is held any more: those with a cell are told they ended.
    pub(super) fn end(&mut self) {
        for group in self.occupied() {
            self.groups[group].keyed.clear();
            for entry in self.groups[group].celled.drain(..) {
                entry.state.leave_waiting(ENDED);
            }
        }
        self.occupied = 0;
        self.not_streams = 0;
        self.gone = 0;
        self.taken_in = 0;
        self.left = 0;
    }
}

/// Where the walk over the application data of a datagram is.
#[derive(Debug, Clone, Default)]
enum Walk {
    /// Among the intents of `urgency`: those left up to the end of the
    /// lists, and then those before where the walk began, unless it is
    /// among them already.
    Urgency {
        urgency: usize,
        keyed: Range<usize>,
        celled: Range<usize>,
        before: Option<(usize, usize)>,
    },
    /// Every intent was given or passed over, or none is left that may fit;
    /// also when there are none to walk.
    #[default]
    Over,
}

/// What is left of the application data for one datagram, which the filling
/// takes an intent at a time (`Rest`).
#[derive(Debug, Clone, Default)]
pub(super) struct Rest {
    walk: Walk,
    /// The most bytes a frame may take in an empty datagram.
    room: usize,
    /// How many intents that wait no more it passed over.
    gone: usize,
}

impl Rest {
    /// All the application data of `intents`, after `turns`, for a datagram
    /// with `room` bytes for frames.
    pub(super) fn all<J>(
        intents: &KeptIntents<J>,
        turns: &[Option<IntentOrder>; URGENCIES],
        room: usize,
    ) -> Self {
        Self {
            walk: Walk::from(intents, turns, 0),
            room,
            gone: 0,
        }
    }

    pub(super) fn goes_on(&self) -> bool {
        matches!(self.walk, Walk::Urgency { .. })
    }

    pub(super) fn passed_over_gone(&self) -> usize {
        self.gone
    }

    /// The next intent that waits and fits an empty datagram.
    pub(super) fn next<J>(
        &mut self,
        intents: &KeptIntents<J>,
        turns: &[Option<IntentOrder>; URGENCIES],
    ) -> Option<PlannedEntry> {
        loop {
            let Walk::Urgency {
                urgency,
                keyed,
                celled,
                before,
            } = &mut self.walk
            else {
                return None;
            };
            let group = intents.group(*urgency);
            let next_keyed = group.keyed[keyed.clone()].first();
            let next_celled = group.celled[celled.clone()].first();
            let keyed_first = match (next_keyed, next_celled) {
                (Some(key), Some(cell)) => key.order < cell.order,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => {
                    match before.take() {
                        Some((keyed_end, celled_end)) => {
                            *keyed = 0..keyed_end;
                            *celled = 0..celled_end;
                        }
                        None => self.walk = Walk::from(intents, turns, *urgency + 1),
                    }
                    continue;
                }
            };
            let (held, order, stays, min) = if keyed_first {
                let index = keyed.start;
                keyed.start += 1;
                let entry = &group.keyed[index];
                let held = Held::Keyed(Place::new(*urgency, index));
                let min = entry.state.waiting.then_some(entry.state.min);
                (held, entry.order, entry.stays, min)
            } else {
                let index = celled.start;
                celled.start += 1;
                let entry = &group.celled[index];
                let held = Held::Cell(Place::new(*urgency, index));
                let min = entry.state.is_waiting().then(|| entry.state.min());
                (held, entry.order, entry.stays, min)
            };
            let Some(min) = min else {
                self.gone += 1;
                continue;
            };
            if min.as_last > self.room {
                continue;
            }
            return Some(PlannedEntry {
                held,
                needs_companion: false,
                min,
                class: FlightClass::InFlight,
                holds_place: false,
                turn: Some((*urgency, (1, order))),
                stays,
            });
        }
    }

    /// The datagram has at most `room` bytes left: leave out what is left if
    /// none of it fits.
    pub(super) fn leave_out(&mut self, room: usize) {
        // invariant: only intents of STREAM frames are walked
        if room < LEAST_STREAM {
            self.walk = Walk::Over;
        }
    }
}

impl Walk {
    /// The walk from the first urgency at or after `from` that has intents.
    fn from<J>(
        intents: &KeptIntents<J>,
        turns: &[Option<IntentOrder>; URGENCIES],
        from: usize,
    ) -> Self {
        let Some(urgency) = intents
            .occupied()
            .find(|&group| group >= from && group != OTHERS)
        else {
            return Self::Over;
        };
        let Group { keyed, celled } = intents.group(urgency);
        let (keyed_at, celled_at) = match turns[urgency] {
            Some((1, last)) => (
                keyed.partition_point(|entry| entry.order <= last),
                celled.partition_point(|entry| entry.order <= last),
            ),
            // the driver's content comes before the core's
            _ => (0, 0),
        };
        Self::Urgency {
            urgency,
            keyed: keyed_at..keyed.len(),
            celled: celled_at..celled.len(),
            before: Some((keyed_at, celled_at)),
        }
    }
}
