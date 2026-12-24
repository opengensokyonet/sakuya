//! What a send buffer keeps by stream offset ([`Pieces`]).
use core::fmt;
use core::ops::Range;
use sakuya_var_int::VarInt;
use std::collections::VecDeque;

/// Values in the order of their stream offsets, for a stream that is mostly
/// sent and acknowledged in order.
///
/// They lie in two queues with a gap in between, which is where values are
/// inserted ([`insert_behind`](Self::insert_behind)): the rest of a piece that
/// was cut to be sent goes there without moving the data on either side, and
/// what is appended or acknowledged in order touches only the ends. The gap
/// goes where the insertions are, so that those that go through the data in
/// order, for the first time or again, move each value a few times at most.
/// Those that keep going back and forth between two places in the middle move
/// the values between them, or up to the nearer end, each time.
///
/// A value removed from the middle leaves an empty slot. The first and the
/// last slot are never empty, and there are at most half as many empty slots
/// as values and [`SPARE`](Self::SPARE) more: the peer decides what it
/// acknowledges, and may leave the oldest data out for good.
///
/// Values are named by their position among the slots, which holds until a
/// value is inserted before it or any is removed.
pub(super) struct Pieces<T> {
    before: VecDeque<Slot<T>>,
    after: VecDeque<Slot<T>>,
    /// The number of empty slots.
    empty: usize,
    /// How many slots insertions elsewhere have moved since the gap went where
    /// it is. One in the gap takes off the most it could have moved elsewhere.
    moved: usize,
}

/// The place of a value; empty once the value was removed.
struct Slot<T> {
    offset: VarInt,
    value: Option<T>,
}

impl<T> Default for Pieces<T> {
    fn default() -> Self {
        Self {
            before: VecDeque::new(),
            after: VecDeque::new(),
            empty: 0,
            moved: 0,
        }
    }
}

impl<T: fmt::Debug> fmt::Debug for Pieces<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

impl<T> Pieces<T> {
    /// The empty slots, and the room of a queue, kept beyond what the number
    /// of values accounts for.
    const SPARE: usize = 16;

    /// The number of values.
    pub(super) fn len(&self) -> usize {
        self.end() - self.empty
    }

    /// The position behind the last slot.
    pub(super) fn end(&self) -> usize {
        self.before.len() + self.after.len()
    }

    /// The values with their offsets, in order.
    pub(super) fn iter(&self) -> impl Iterator<Item = (VarInt, &T)> {
        self.before
            .iter()
            .chain(&self.after)
            .filter_map(|slot| Some((slot.offset, slot.value.as_ref()?)))
    }

    fn slot(&self, position: usize) -> Option<&Slot<T>> {
        match position.checked_sub(self.before.len()) {
            None => self.before.get(position),
            Some(position) => self.after.get(position),
        }
    }

    fn slot_mut(&mut self, position: usize) -> Option<&mut Slot<T>> {
        match position.checked_sub(self.before.len()) {
            None => self.before.get_mut(position),
            Some(position) => self.after.get_mut(position),
        }
    }

    /// The value at `position` and its offset; `None` for an empty slot.
    pub(super) fn get(&self, position: usize) -> Option<(VarInt, &T)> {
        let slot = self.slot(position)?;
        Some((slot.offset, slot.value.as_ref()?))
    }

    /// The value at `position` and its offset; `None` for an empty slot.
    pub(super) fn get_mut(&mut self, position: usize) -> Option<(VarInt, &mut T)> {
        let slot = self.slot_mut(position)?;
        Some((slot.offset, slot.value.as_mut()?))
    }

    /// The last value and its offset.
    pub(super) fn last_mut(&mut self) -> Option<(VarInt, &mut T)> {
        self.get_mut(self.end().checked_sub(1)?)
    }

    /// The first position whose offset is at least `offset`, or the end. Found
    /// at once if it is the one behind `near`.
    pub(super) fn position_from(&self, offset: VarInt, near: usize) -> usize {
        let is_from = |position| self.slot(position).is_none_or(|slot| slot.offset >= offset);
        if near < self.end() && !is_from(near) && is_from(near + 1) {
            return near + 1;
        }
        let first_from = |slots: &VecDeque<Slot<T>>| match slots.front() {
            Some(first) if first.offset < offset => {
                slots.partition_point(|slot| slot.offset < offset)
            }
            _ => 0,
        };
        match self.after.front() {
            Some(first) if first.offset <= offset => self.before.len() + first_from(&self.after),
            _ => first_from(&self.before),
        }
    }

    /// The position of the value at exactly `offset`. Found at once if it is
    /// the one behind `near`.
    pub(super) fn find(&self, offset: VarInt, near: usize) -> Option<usize> {
        let position = self.position_from(offset, near);
        self.get(position)
            .is_some_and(|(found, _)| found == offset)
            .then_some(position)
    }

    /// Appends `value`, whose offset lies beyond all others.
    pub(super) fn push(&mut self, offset: VarInt, value: T) {
        debug_assert!(
            self.end()
                .checked_sub(1)
                .and_then(|last| self.slot(last))
                .is_none_or(|last| last.offset < offset),
            "appended at the end"
        );
        self.after.push_back(Slot {
            offset,
            value: Some(value),
        });
    }

    /// Inserts `value` right behind `position`; its offset lies between that
    /// one's and the next one's.
    ///
    /// The gap goes to that place once inserting elsewhere has moved twice as
    /// many slots more than the gap saved as going there does: the next
    /// insertion may be in the gap again, and going there costs more for each
    /// slot. An insertion near either end moves few slots wherever the gap is.
    pub(super) fn insert_behind(&mut self, position: usize, offset: VarInt, value: T) {
        debug_assert!(
            self.slot(position).is_some_and(|slot| slot.offset < offset)
                && self
                    .slot(position + 1)
                    .is_none_or(|slot| offset < slot.offset),
            "inserted in order"
        );
        let position = position + 1;
        let distance = self.before.len().abs_diff(position);
        let to_end = if position <= self.before.len() {
            position
        } else {
            self.end() - position
        };
        if distance == 0 {
            // the most it could have moved with the gap elsewhere
            self.moved = self.moved.saturating_sub(to_end);
        } else {
            self.moved += distance.min(to_end);
        }
        if distance > 0 && self.moved >= 2 * distance {
            while self.before.len() < position
                && let Some(slot) = self.after.pop_front()
            {
                self.before.push_back(slot);
            }
            while self.before.len() > position
                && let Some(slot) = self.before.pop_back()
            {
                self.after.push_front(slot);
            }
            self.moved = 0;
        }
        let slot = Slot {
            offset,
            value: Some(value),
        };
        match position.checked_sub(self.before.len()) {
            None | Some(0) => self.before.insert(position, slot),
            Some(position) => self.after.insert(position, slot),
        }
    }

    /// Removes the values at `positions` and hands them to `removed` with
    /// their offsets, in order.
    pub(super) fn remove(&mut self, positions: Range<usize>, mut removed: impl FnMut(VarInt, T)) {
        for position in positions {
            let Some(slot) = self.slot_mut(position) else {
                break;
            };
            if let Some(value) = slot.value.take() {
                let offset = slot.offset;
                self.empty += 1;
                removed(offset, value);
            }
        }
        self.tidy();
    }

    /// Restores what the type says about empty slots, and gives back room far
    /// beyond what is kept.
    fn tidy(&mut self) {
        let is_empty = |slot: &mut Slot<T>| slot.value.is_none();
        while self.before.pop_front_if(is_empty).is_some()
            || (self.before.is_empty() && self.after.pop_front_if(is_empty).is_some())
        {
            self.empty -= 1;
        }
        while self.after.pop_back_if(is_empty).is_some()
            || (self.after.is_empty() && self.before.pop_back_if(is_empty).is_some())
        {
            self.empty -= 1;
        }
        if self.end() == 0 {
            // an idle stream keeps no room
            *self = Self::default();
            return;
        }
        if self.empty > self.len() / 2 + Self::SPARE {
            self.before.retain(|slot| slot.value.is_some());
            self.after.retain(|slot| slot.value.is_some());
            self.empty = 0;
        }
        for queue in [&mut self.before, &mut self.after] {
            // What stays is enough for half as many slots again, so that a
            // queue that grows and shrinks does not move them each time.
            if queue.capacity() > 2 * queue.len() + Self::SPARE {
                queue.shrink_to(queue.len() + queue.len() / 2);
            }
        }
    }
}

#[cfg(test)]
mod tests;
