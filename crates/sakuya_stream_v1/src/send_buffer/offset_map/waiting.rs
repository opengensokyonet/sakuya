//! The order in which the pieces of a send buffer wait to be sent
//! ([`Waiting`]).
use crate::send_options::urgency::Urgency;
use sakuya_var_int::VarInt;
use std::collections::BTreeSet;

/// The pieces waiting to be sent, by destination.
#[derive(Debug)]
pub(super) struct Waiting<C> {
    groups: Vec<WaitingGroup<C>>,
}

/// The place of a piece in the order that pieces are sent in.
type Key = (Urgency, VarInt);

/// The pieces waiting for one destination.
///
/// The first is kept apart: sending a large piece bit by bit changes only its
/// offset.
#[derive(Debug)]
struct WaitingGroup<C> {
    destination: C,
    first: Key,
    /// All behind `first`.
    others: BTreeSet<Key>,
}

impl<C> Default for Waiting<C> {
    fn default() -> Self {
        Self { groups: Vec::new() }
    }
}

impl<C: Eq> Waiting<C> {
    fn index_of(&self, destination: &C) -> Option<usize> {
        self.groups
            .iter()
            .position(|group| group.destination == *destination)
    }

    /// The destinations data waits for.
    pub(super) fn destinations(&self) -> impl Iterator<Item = &C> {
        self.groups.iter().map(|group| &group.destination)
    }

    /// The offsets of the pieces waiting for `destination`, in order.
    pub(super) fn offsets(&self, destination: &C) -> impl Iterator<Item = VarInt> {
        self.index_of(destination)
            .into_iter()
            .flat_map(|index| {
                let group = &self.groups[index];
                core::iter::once(&group.first).chain(&group.others)
            })
            .map(|&(_, offset)| offset)
    }

    /// Adds the piece at `offset` with `urgency` to the group of
    /// `destination`.
    pub(super) fn add(&mut self, destination: C, urgency: Urgency, offset: VarInt) {
        let key = (urgency, offset);
        let Some(index) = self.index_of(&destination) else {
            self.groups.push(WaitingGroup {
                destination,
                first: key,
                others: BTreeSet::new(),
            });
            return;
        };
        let group = &mut self.groups[index];
        if key < group.first {
            let second = core::mem::replace(&mut group.first, key);
            group.others.insert(second);
        } else if key > group.first {
            group.others.insert(key);
        }
    }

    /// Removes the piece at `offset` with `urgency` from the group of
    /// `destination`, and the group if it is left empty.
    pub(super) fn remove(&mut self, destination: &C, urgency: Urgency, offset: VarInt) {
        let Some(index) = self.index_of(destination) else {
            return;
        };
        let key = (urgency, offset);
        if self.groups[index].first == key {
            self.remove_first(index);
        } else {
            self.groups[index].others.remove(&key);
        }
    }

    /// The first piece waiting for `destination` was taken: whole, or up to
    /// `rest`, where what is left of it waits in its place.
    pub(super) fn take_first(&mut self, destination: &C, rest: Option<VarInt>) {
        let Some(index) = self.index_of(destination) else {
            return;
        };
        match rest {
            // The rest lies before the next piece of the same urgency.
            Some(rest) => self.groups[index].first.1 = rest,
            None => self.remove_first(index),
        }
    }

    /// Takes the whole group of `destination`: the destination, and the
    /// offsets of its pieces in order.
    pub(super) fn take_group(
        &mut self,
        destination: &C,
    ) -> Option<(C, impl Iterator<Item = VarInt> + use<C>)> {
        let index = self.index_of(destination)?;
        let WaitingGroup {
            destination,
            first,
            others,
        } = self.groups.remove(index);
        let offsets = core::iter::once(first)
            .chain(others)
            .map(|(_, offset)| offset);
        Some((destination, offsets))
    }

    /// Removes the first piece of the group at `index`, and the group if that
    /// was its only one.
    fn remove_first(&mut self, index: usize) {
        let group = &mut self.groups[index];
        match group.others.pop_first() {
            Some(second) => group.first = second,
            None => {
                self.groups.remove(index);
            }
        }
    }
}
