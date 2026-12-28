//! The order in which the pieces of a send buffer wait to be sent
//! ([`Waiting`]).
use crate::send_options::urgency::Urgency;
use core::ops::Bound;
use sakuya_var_int::VarInt;
use std::collections::BTreeSet;

/// The most pieces a [`Run`] counts.
pub(super) const RUN_PIECES: usize = 64;

/// The pieces waiting to be sent, by destination.
#[derive(Debug)]
pub(super) struct Waiting<C> {
    groups: Vec<WaitingGroup<C>>,
}

/// All destination and parameter lookups finish before credit is committed.
pub(super) struct Placement<C> {
    index: usize,
    new: Option<C>,
    pub(super) urgency: Urgency,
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
    /// The pieces from `first` on that are sent alike; `None` until they are
    /// counted anew after a change among them.
    run: Option<Run>,
}

/// The pieces from the first on that one supply can take in a row: up to
/// [`RUN_PIECES`] with the same parameters.
///
/// It is kept as pieces are appended and taken, so that neither walks them
/// all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Run {
    /// The sum of disjoint stream ranges can exceed a narrow address space.
    len: u64,
    pieces: usize,
    last: Key,
    /// Whether the piece behind `last` is known to have other parameters.
    ended: bool,
}

impl<C> WaitingGroup<C> {
    fn new(destination: C, first: Key) -> Self {
        Self {
            destination,
            first,
            others: BTreeSet::new(),
            run: None,
        }
    }

    /// The run, counted on from what is known of it. `piece` gives the
    /// parameters and the length of the piece at an offset.
    fn counted<'a, P: PartialEq + 'a>(
        &self,
        mut piece: impl FnMut(VarInt) -> Option<(&'a P, usize)>,
    ) -> Option<Run> {
        let mut run = match self.run {
            Some(run) => run,
            None => Run {
                len: piece(self.first.1)?.1 as u64,
                pieces: 1,
                last: self.first,
                ended: false,
            },
        };
        if run.ended || run.pieces >= RUN_PIECES || run.pieces > self.others.len() {
            return Some(run);
        }
        let (parameters, _) = piece(self.first.1)?;
        let behind = (Bound::Excluded(run.last), Bound::Unbounded);
        for &key in self.others.range(behind).take(RUN_PIECES - run.pieces) {
            let (others, len) = piece(key.1)?;
            if others != parameters {
                run.ended = true;
                break;
            }
            run.len += len as u64;
            run.pieces += 1;
            run.last = key;
        }
        Some(run)
    }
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

    /// How many bytes one supply for `destination` can take in a row, of
    /// [`RUN_PIECES`] pieces at most; 0 when nothing waits. `piece` gives the
    /// parameters and the length of the piece at an offset.
    pub(super) fn run_len<'a, P: PartialEq + 'a>(
        &self,
        destination: &C,
        piece: impl FnMut(VarInt) -> Option<(&'a P, usize)>,
    ) -> usize {
        self.index_of(destination)
            .and_then(|index| self.groups[index].counted(piece))
            .map_or(0, |run| usize::try_from(run.len).unwrap_or(usize::MAX))
    }

    /// Keeps what [`run_len`](Self::run_len) counts for `destination`.
    pub(super) fn count_run<'a, P: PartialEq + 'a>(
        &mut self,
        destination: &C,
        piece: impl FnMut(VarInt) -> Option<(&'a P, usize)>,
    ) {
        if let Some(index) = self.index_of(destination) {
            let group = &mut self.groups[index];
            group.run = group.counted(piece);
        }
    }

    /// The piece at `offset` with `urgency`, which waits for `destination`,
    /// has `len` bytes more.
    pub(super) fn grown(&mut self, placement: &Placement<C>, offset: VarInt, len: usize) {
        if let Some(run) = &mut self.groups[placement.index].run
            && (placement.urgency, offset) <= run.last
        {
            run.len += len as u64;
        }
    }

    /// Adds the piece at `offset` with `urgency`, which waited before as part
    /// of another or not at all, to the group of `destination`.
    pub(super) fn add(&mut self, destination: C, urgency: Urgency, offset: VarInt) {
        self.insert(destination, (urgency, offset)).run = None;
    }

    pub(super) fn prepare(&self, destination: C, urgency: Urgency) -> Placement<C> {
        let index = self.index_of(&destination);
        Placement {
            index: index.unwrap_or(self.groups.len()),
            new: index.is_none().then_some(destination),
            urgency,
        }
    }

    /// Adds the piece just written to
    /// the group of `destination`.
    pub(super) fn append(&mut self, placement: &mut Placement<C>, offset: VarInt) {
        let key = (placement.urgency, offset);
        if let Some(destination) = placement.new.take() {
            self.groups.push(WaitingGroup::new(destination, key));
            return;
        }
        let group = self.insert_at(placement.index, key);
        // Behind the run, it may continue it.
        group.run = group.run.filter(|run| key > run.last).map(|run| Run {
            ended: false,
            ..run
        });
    }

    fn insert(&mut self, destination: C, key: Key) -> &mut WaitingGroup<C> {
        let Some(index) = self.index_of(&destination) else {
            return self.groups.push_mut(WaitingGroup::new(destination, key));
        };
        self.insert_at(index, key)
    }

    fn insert_at(&mut self, index: usize, key: Key) -> &mut WaitingGroup<C> {
        let group = &mut self.groups[index];
        if key < group.first {
            let second = core::mem::replace(&mut group.first, key);
            group.others.insert(second);
        } else if key > group.first {
            group.others.insert(key);
        }
        group
    }

    pub(super) fn invalidate_run(&mut self, destination: &C) {
        if let Some(index) = self.index_of(destination) {
            self.groups[index].run = None;
        }
    }

    /// Removes the piece at `offset` with `urgency` from the group of
    /// `destination`, and the group if it is left empty.
    pub(super) fn remove(&mut self, destination: &C, urgency: Urgency, offset: VarInt) {
        let Some(index) = self.index_of(destination) else {
            return;
        };
        let key = (urgency, offset);
        let group = &mut self.groups[index];
        group.run = None;
        if group.first == key {
            self.remove_first(index);
        } else {
            group.others.remove(&key);
        }
    }

    /// `taken` bytes of the first piece waiting for `destination` were taken:
    /// the whole, or up to `rest`, where what is left of it waits in its place.
    pub(super) fn take_first(&mut self, destination: &C, taken: usize, rest: Option<VarInt>) {
        let Some(index) = self.index_of(destination) else {
            return;
        };
        let group = &mut self.groups[index];
        let run = group.run.map(|run| Run {
            len: run.len - taken as u64,
            ..run
        });
        match rest {
            // The rest lies before the next piece of the same urgency.
            Some(rest) => {
                let whole = group.first;
                group.first.1 = rest;
                group.run = run.map(|run| Run {
                    last: if run.last == whole {
                        group.first
                    } else {
                        run.last
                    },
                    ..run
                });
            }
            None => {
                group.run = run.filter(|run| run.pieces > 1).map(|run| Run {
                    pieces: run.pieces - 1,
                    ..run
                });
                self.remove_first(index);
            }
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
            run: _,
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
