use core::cell::Cell;

use super::{AttemptRoom, MAX_ATTEMPT_WORDS};

#[test]
fn only_an_empty_allocation_within_the_limit_is_kept() {
    let mut room = AttemptRoom::default();
    room.retain(Vec::with_capacity(MAX_ATTEMPT_WORDS));
    assert_eq!(room.0.capacity(), MAX_ATTEMPT_WORDS);
    room.retain(Vec::with_capacity(MAX_ATTEMPT_WORDS + 1));
    assert_eq!(room.0.capacity(), MAX_ATTEMPT_WORDS);
    assert!(room.0.is_empty());

    let allocation = room.0.as_ptr();
    let stored = room.store([7usize; MAX_ATTEMPT_WORDS]);
    assert_eq!(stored.as_ptr().cast::<usize>(), allocation);
    assert_eq!(room.take(stored), [7; MAX_ATTEMPT_WORDS]);
    assert!(room.0.is_empty());
    assert!(room.0.capacity() <= MAX_ATTEMPT_WORDS);
}

#[test]
fn incompatible_attempts_leave_the_allocation_alone() {
    let mut room = AttemptRoom(Vec::with_capacity(2));
    let original = room.0.as_ptr();
    let zero = room.store(());
    room.take(zero);
    let large = room.store([9usize; MAX_ATTEMPT_WORDS + 1]);
    assert_eq!(room.take(large), [9; MAX_ATTEMPT_WORDS + 1]);
    let bytes = room.store([5u8; size_of::<usize>() * 2]);
    assert_eq!(room.take(bytes), [5; size_of::<usize>() * 2]);
    assert_eq!(room.0.as_ptr(), original);
    assert_eq!(room.0.capacity(), 2);
}

struct Counted<'a>(&'a Cell<usize>);

impl Drop for Counted<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

#[test]
fn losing_the_allocation_does_not_lose_the_attempt() {
    let drops = Cell::new(0);
    // Model collect returning no allocation after the previous attempt.
    let mut room = AttemptRoom::default();
    let stored = room.store(Counted(&drops));
    let attempt = room.take(stored);
    assert_eq!(drops.get(), 0);
    drop(attempt);
    assert_eq!(drops.get(), 1);
    assert!(room.0.is_empty());
}

#[test]
fn an_unfinished_attempt_is_dropped_once_even_with_a_mismatched_capacity() {
    let drops = Cell::new(0);
    for (prior, words) in [0, 1, 2].into_iter().enumerate() {
        let mut room = AttemptRoom(Vec::with_capacity(words));
        let stored = room.store(Counted(&drops));
        assert_eq!(drops.get(), prior);
        drop(stored);
        assert_eq!(drops.get(), prior + 1);
        assert!(room.0.is_empty());
    }
}
