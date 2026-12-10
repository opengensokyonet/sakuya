//! The ranges of stream offsets that frames have stated.
use core::ops::Range;
use sakuya_var_int::VarInt;
use std::collections::BTreeMap;

/// The union of the `[offset, end)` ranges of the STREAM frames of one stream.
///
/// The ranges come from frame metadata only. Whether a payload was kept,
/// trimmed at the data acceptance limit, delivered, released or destroyed does
/// not matter: a byte the peer sent is received. Entries are non-empty,
/// disjoint and not adjacent, keyed by their start; a range of one entry
/// reaching from zero is the received prefix.
#[derive(Debug, Default)]
pub(super) struct ReceivedRanges {
    ranges: BTreeMap<VarInt, VarInt>,
}

impl ReceivedRanges {
    /// Records `[start, end)`, merging it with every range it overlaps or
    /// touches. An empty range records nothing.
    pub(super) fn insert(&mut self, start: VarInt, end: VarInt) {
        if start >= end {
            return;
        }
        let mut start = start;
        let mut end = end;
        // The only range that starts at or before `start` and may reach it.
        if let Some((&key, &key_end)) = self.ranges.range(..=start).next_back()
            && key_end >= start
        {
            start = key;
            end = end.max(key_end);
            self.ranges.remove(&key);
        }
        // Ranges starting inside or right at the end of the new one.
        while let Some((&key, &key_end)) = self.ranges.range(start..=end).next() {
            end = end.max(key_end);
            self.ranges.remove(&key);
        }
        self.ranges.insert(start, end);
    }

    /// Records `[start, end)` like [`insert`](Self::insert), except that once
    /// `max_ranges` disjoint ranges are already tracked, a new disjoint range
    /// is kept only when it starts below the highest tracked range (evicting
    /// the highest tail ranges via [`trim_to`](Self::trim_to)); higher
    /// disjoint ranges are dropped. Ranges that overlap or touch an existing
    /// range always merge and never increase the entry count.
    pub(super) fn insert_bounded(&mut self, start: VarInt, end: VarInt, max_ranges: usize) {
        if start >= end || max_ranges == 0 {
            return;
        }
        let touches_existing = self
            .ranges
            .range(..=start)
            .next_back()
            .is_some_and(|(_, &key_end)| key_end >= start)
            || self.ranges.range(start..=end).next().is_some();
        if touches_existing || self.ranges.len() < max_ranges {
            self.insert(start, end);
        } else if self
            .ranges
            .last_key_value()
            .is_some_and(|(&last_start, _)| start < last_start)
        {
            self.insert(start, end);
            self.trim_to(max_ranges);
        }
    }

    /// Keeps at most the lowest `max_ranges` disjoint ranges, dropping any
    /// excess tail ranges.
    pub(super) fn trim_to(&mut self, max_ranges: usize) {
        while self.ranges.len() > max_ranges {
            self.ranges.pop_last();
        }
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.ranges.len()
    }

    /// Whether every offset of `range` has been recorded. An empty range is
    /// covered.
    pub(super) fn covers(&self, range: Range<VarInt>) -> bool {
        if range.start >= range.end {
            return true;
        }
        self.ranges
            .range(..=range.start)
            .next_back()
            .is_some_and(|(_, &end)| end >= range.end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(value: u64) -> VarInt {
        VarInt::try_from(value).unwrap()
    }

    fn entries(ranges: &ReceivedRanges) -> Vec<(u64, u64)> {
        ranges
            .ranges
            .iter()
            .map(|(start, end)| (start.get(), end.get()))
            .collect()
    }

    #[test]
    fn disjoint_ranges_stay_apart() {
        let mut ranges = ReceivedRanges::default();
        ranges.insert(v(10), v(20));
        ranges.insert(v(0), v(5));
        ranges.insert(v(30), v(40));
        assert_eq!(entries(&ranges), [(0, 5), (10, 20), (30, 40)]);
        assert!(ranges.covers(v(10)..v(20)));
        assert!(ranges.covers(v(12)..v(18)));
        assert!(!ranges.covers(v(0)..v(10)));
        assert!(!ranges.covers(v(15)..v(25)));
    }

    #[test]
    fn touching_and_overlapping_ranges_merge() {
        let mut ranges = ReceivedRanges::default();
        ranges.insert(v(0), v(10));
        ranges.insert(v(20), v(30));
        ranges.insert(v(10), v(20));
        assert_eq!(entries(&ranges), [(0, 30)]);
        ranges.insert(v(40), v(50));
        ranges.insert(v(45), v(60));
        ranges.insert(v(35), v(41));
        assert_eq!(entries(&ranges), [(0, 30), (35, 60)]);
        ranges.insert(v(25), v(100));
        assert_eq!(entries(&ranges), [(0, 100)]);
    }

    #[test]
    fn contained_and_duplicate_ranges_change_nothing() {
        let mut ranges = ReceivedRanges::default();
        ranges.insert(v(0), v(100));
        ranges.insert(v(10), v(20));
        ranges.insert(v(0), v(100));
        ranges.insert(v(0), v(50));
        assert_eq!(entries(&ranges), [(0, 100)]);
    }

    #[test]
    fn empty_ranges_are_covered_and_record_nothing() {
        let mut ranges = ReceivedRanges::default();
        assert!(ranges.covers(v(7)..v(7)));
        ranges.insert(v(7), v(7));
        assert!(entries(&ranges).is_empty());
        assert!(!ranges.covers(v(0)..v(1)));
    }

    #[test]
    fn bounded_insert_drops_new_disjoint_ranges_but_still_merges_touching() {
        let mut ranges = ReceivedRanges::default();
        ranges.insert_bounded(v(10), v(20), 2);
        ranges.insert_bounded(v(30), v(40), 2);
        assert_eq!(ranges.len(), 2);

        // Disjoint range beyond the cap is ignored.
        ranges.insert_bounded(v(50), v(60), 2);
        assert_eq!(entries(&ranges), [(10, 20), (30, 40)]);

        // Lower disjoint range evicts the highest range to stay bounded.
        ranges.insert_bounded(v(0), v(5), 2);
        assert_eq!(entries(&ranges), [(0, 5), (10, 20)]);

        // Touching/bridging range merges and shrinks the count.
        ranges.insert_bounded(v(5), v(10), 2);
        assert_eq!(entries(&ranges), [(0, 20)]);
        assert_eq!(ranges.len(), 1);
    }

    #[test]
    fn trim_to_keeps_lowest_ranges() {
        let mut ranges = ReceivedRanges::default();
        for i in 0..5u64 {
            ranges.insert(v(i * 10), v(i * 10 + 5));
        }
        ranges.trim_to(2);
        assert_eq!(entries(&ranges), [(0, 5), (10, 15)]);
    }
}
