//! The queues against an ordered map, and what they promise about empty
//! slots and room.
use super::*;
use proptest::prelude::*;
use std::collections::BTreeMap;

fn v(value: usize) -> VarInt {
    VarInt::new(value as u64).unwrap()
}

/// Checks what the type says of itself, and its content against `expected`.
fn check(pieces: &Pieces<usize>, expected: &BTreeMap<usize, usize>) {
    let content: Vec<_> = pieces
        .iter()
        .map(|(offset, &value)| (offset.get() as usize, value))
        .collect();
    let expected: Vec<_> = expected
        .iter()
        .map(|(&offset, &value)| (offset, value))
        .collect();
    assert_eq!(content, expected);
    assert_eq!(pieces.len(), expected.len());
    let empty = (0..pieces.end())
        .filter(|&position| pieces.get(position).is_none())
        .count();
    assert_eq!(empty, pieces.empty);
    assert!(empty <= pieces.len() / 2 + Pieces::<usize>::SPARE);
    if let Some(last) = pieces.end().checked_sub(1) {
        assert!(pieces.get(0).is_some() && pieces.get(last).is_some());
    }
}

#[derive(Clone, Debug)]
enum Op {
    /// Append this far behind the last offset ever used.
    Push(usize),
    /// Insert right behind the last value before this offset, if there is
    /// room for it.
    Insert(usize),
    /// Remove the values in this range.
    Remove(usize, usize),
}

const SPAN: usize = 600;

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        6 => (1..6usize).prop_map(Op::Push),
        5 => (0..SPAN).prop_map(Op::Insert),
        3 => (0..SPAN, 0..12usize).prop_map(|(start, len)| Op::Remove(start, len)),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn the_queues_follow_an_ordered_map(ops in prop::collection::vec(op(), 0..250)) {
        let mut pieces = Pieces::default();
        let mut expected = BTreeMap::new();
        let mut last = 0;
        for (value, op) in ops.into_iter().enumerate() {
            match op {
                Op::Push(ahead) => {
                    last += ahead;
                    pieces.push(v(last), value);
                    expected.insert(last, value);
                }
                Op::Insert(offset) => {
                    let position = pieces.position_from(v(offset), 0);
                    let taken = pieces.slot(position).is_some_and(|slot| slot.offset == v(offset));
                    if let Some(before) = position.checked_sub(1).filter(|_| !taken) {
                        pieces.insert_behind(before, v(offset), value);
                        expected.insert(offset, value);
                        last = last.max(offset);
                    }
                }
                Op::Remove(start, len) => {
                    let first = pieces.position_from(v(start), 0);
                    let end = pieces.position_from(v(start + len), first);
                    let mut removed = Vec::new();
                    pieces.remove(first..end, |offset, value| {
                        removed.push((offset.get() as usize, value));
                    });
                    let gone: Vec<_> = expected.extract_if(start..start + len, |_, _| true).collect();
                    prop_assert_eq!(removed, gone);
                }
            }
            check(&pieces, &expected);
        }
        for near in 0..=pieces.end() {
            for offset in 0..=last + 1 {
                let position = pieces.position_from(v(offset), near);
                prop_assert_eq!(position, pieces.position_from(v(offset), pieces.end()));
                let found = pieces.find(v(offset), near).and_then(|at| pieces.get(at));
                prop_assert_eq!(found.map(|(_, value)| value), expected.get(&offset));
            }
        }
    }
}

/// A peer that acknowledges everything but the oldest piece does not make the
/// slots behind it pile up.
#[test]
fn data_never_acknowledged_does_not_keep_the_slots_behind_it() {
    let mut pieces = Pieces::default();
    pieces.push(v(0), 0);
    for offset in 1..10_000 {
        pieces.push(v(offset), offset);
        let position = pieces.position_from(v(offset), 0);
        pieces.remove(position..position + 1, |_, _| {});
        // the piece just removed was the last one
        assert_eq!(pieces.end(), 1);
    }
    for offset in 10_000..20_000 {
        pieces.push(v(offset), offset);
    }
    // every other one is acknowledged, then all but the first
    for offset in (10_000..20_000).step_by(2) {
        let position = pieces.find(v(offset), 0).unwrap();
        pieces.remove(position..position + 1, |_, _| {});
        assert!(pieces.empty <= pieces.len() / 2 + Pieces::<usize>::SPARE);
    }
    for offset in (10_001..20_000).step_by(2) {
        let position = pieces.find(v(offset), 0).unwrap();
        pieces.remove(position..position + 1, |_, _| {});
        assert!(pieces.empty <= pieces.len() / 2 + Pieces::<usize>::SPARE);
    }
    assert_eq!((pieces.len(), pieces.end()), (1, 1));
    assert!(room(&pieces) <= 2 * (2 + Pieces::<usize>::SPARE));
}

fn room(pieces: &Pieces<usize>) -> usize {
    pieces.before.capacity() + pieces.after.capacity()
}

/// Inserts behind `position` and returns how many slots that moved.
fn insert(pieces: &mut Pieces<usize>, position: usize, offset: usize) -> usize {
    let gap = pieces.before.len();
    let end = pieces.end();
    pieces.insert_behind(position, v(offset), offset);
    let position = position + 1;
    let gap_moved = if pieces
        .before
        .get(position)
        .is_some_and(|slot| slot.offset == v(offset))
    {
        gap.abs_diff(pieces.before.len() - 1)
    } else {
        assert_eq!(gap, pieces.before.len());
        0
    };
    match gap_moved {
        0 if position <= gap => (gap - position).min(position),
        0 => (position - gap).min(end - position),
        moved => moved,
    }
}

/// Cutting every piece from the first to the last, again and again, as sending
/// and sending again in smaller packets do, moves each a few times at most.
#[test]
fn insertions_in_order_move_each_piece_a_few_times() {
    const LEN: usize = 10_000;
    let mut pieces = Pieces::default();
    for value in 0..LEN {
        pieces.push(v(value * 8), value);
    }
    for (pass, distance) in [4, 2, 1].into_iter().enumerate() {
        let (mut position, mut moved) = (0, 0);
        for _ in 0..LEN {
            let (offset, _) = pieces.get(position).unwrap();
            moved += insert(&mut pieces, position, offset.get() as usize + distance);
            position += 2;
        }
        // going back to the start costs up to three times the length
        assert!(moved <= 12 * LEN, "{moved} in pass {pass}");
    }
    assert_eq!(pieces.len(), 4 * LEN);
}

/// Inserting in two places in turn, as sending new data and sending again what
/// was lost does, leaves the gap at one of them: what an insertion moves then
/// is what lies between the other and the nearer of the gap and the end.
#[test]
fn the_gap_does_not_go_back_and_forth() {
    const LEN: usize = 1000;
    const TURNS: usize = 100;
    for (places, each) in [
        ([0, LEN - 1], 0),
        ([LEN / 2, LEN - 1], 0),
        ([LEN * 7 / 8, LEN - 1], 0),
        ([0, LEN / 2], 0),
        ([LEN / 4, LEN * 3 / 4], LEN / 4),
    ] {
        let mut pieces = Pieces::default();
        for value in 0..LEN {
            pieces.push(v(value * 1000), value);
        }
        let (mut moved, mut gap_moved) = (0, 0);
        for turn in 1..=TURNS {
            for place in places {
                let offset = place * 1000 + turn;
                let position = pieces.position_from(v(offset), 0) - 1;
                let gap = pieces.before.len();
                moved += insert(&mut pieces, position, offset);
                gap_moved += gap.abs_diff(pieces.before.len());
            }
        }
        // each turn makes the distances up to two slots longer
        let elsewhere = TURNS * (each + 2 * TURNS);
        assert!(moved <= 3 * LEN + elsewhere, "{moved} for {places:?}");
        assert!(gap_moved <= LEN + 2 * TURNS, "{gap_moved} for {places:?}");
    }
}

/// Both queues give back their room once most of a large buffer was
/// acknowledged.
#[test]
fn both_sides_of_the_gap_give_back_room() {
    const LEN: usize = 10_000;
    let mut pieces = Pieces::default();
    for value in 0..LEN {
        pieces.push(v(value * 1000), value);
    }
    for turn in 1..10 {
        let offset = v(LEN / 2 * 1000 + turn);
        let position = pieces.position_from(offset, 0) - 1;
        pieces.insert_behind(position, offset, 0);
    }
    assert!(pieces.before.len() > LEN / 3 && pieces.after.len() > LEN / 3);
    // the first and the last stay, and some around the gap
    let middle = pieces.before.len();
    pieces.remove(middle + 2..pieces.end() - 1, |_, _| {});
    pieces.remove(1..middle - 2, |_, _| {});
    assert_eq!(pieces.len(), 6);
    assert!(!pieces.before.is_empty() && !pieces.after.is_empty());
    for queue in [&pieces.before, &pieces.after] {
        assert!(queue.capacity() <= 2 * queue.len() + 16);
    }
}

/// Nothing is kept for a stream whose data was all acknowledged.
#[test]
fn an_empty_buffer_keeps_no_room() {
    let mut pieces = Pieces::default();
    for offset in 0..100 {
        pieces.push(v(offset), offset);
    }
    pieces.insert_behind(99, v(100), 100);
    pieces.remove(0..101, |_, _| {});
    assert_eq!(pieces.end(), 0);
    assert_eq!(room(&pieces), 0);
}
