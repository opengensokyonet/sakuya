//! What remained unacknowledged when a reset replaced an exposed FIN.
//! The buffer drops abandoned data immediately. Keep only its delivery
//! information, including across changes of the reliable prefix.
//!
//! The 8 MiB bitmap and fallback of 256 sparse ranges bound the cost of
//! proving early FIN delivery. If both are unavailable, Untracked keeps
//! a nonzero remainder. Even a subsequent ACK covering all STREAM bytes
//! cannot settle the reset by FIN. Loss still reschedules RESET_STREAM and
//! a packet ACK for that frame establishes ResetRecvd independently.

use alloc::vec::Vec;
use core::ops::Range;

use sakuya_stream_sets::resets::StreamResets;
use sakuya_stream_v1::{
    send::{SendEndState, SendTerminalState, StreamEndFrame, local_reset::LocalResetTarget},
    send_options::urgency::SendUrgency,
};
use sakuya_var_int::VarInt;

use super::{EndFrameDelivery, SenderOf, SendingEnd};

/// One bit per byte, in groups of up to 64 consecutive retained bytes.
/// A piece of length n needs ceil(n/64) words even if every other byte
/// is acknowledged separately. Gaps between pieces cost nothing.
struct Word {
    start: u64,
    pending: u64,
}

// Bound storage even when many logical bytes share one allocation.
const MAX_WORDS: usize = (8 * 1024 * 1024) / size_of::<Word>();
const MAX_RANGES: usize = 256;

enum Tracking {
    Bitmap(Vec<Word>),
    Sparse(Vec<Range<u64>>),
    // A reset ACK remains conclusive, but a FIN can no longer prove delivery.
    Untracked,
}

pub(super) struct FinData {
    tracking: Tracking,
    remaining: u64,
}

impl FinData {
    pub(super) fn charge(&self) -> usize {
        match &self.tracking {
            Tracking::Bitmap(words) => words.capacity() * size_of::<Word>(),
            Tracking::Sparse(ranges) => ranges.capacity() * size_of::<Range<u64>>(),
            Tracking::Untracked => 0,
        }
    }

    fn reserve(words: u64) -> Self {
        let mut bitmap = Vec::new();
        let mut ranges = Vec::new();
        let tracking = if let Ok(count) = usize::try_from(words)
            && count <= MAX_WORDS
            && bitmap.try_reserve_exact(count).is_ok()
        {
            Tracking::Bitmap(bitmap)
        } else if ranges.try_reserve_exact(MAX_RANGES).is_ok() {
            Tracking::Sparse(ranges)
        } else {
            Tracking::Untracked
        };
        Self {
            tracking,
            remaining: 0,
        }
    }

    fn push(&mut self, offset: VarInt, len: u64) {
        if len == 0 {
            return;
        }
        let start = offset.get();
        self.remaining += len;
        match &mut self.tracking {
            Tracking::Bitmap(words) => {
                for at in (0..len).step_by(64) {
                    words.push(Word {
                        start: start + at,
                        pending: u64::MAX >> (64 - (len - at).min(64)),
                    });
                }
            }
            Tracking::Sparse(ranges) => {
                if let Some(last) = ranges.last_mut()
                    && last.end == start
                {
                    last.end += len;
                } else if ranges.len() < MAX_RANGES {
                    ranges.push(start..start + len);
                } else {
                    self.tracking = Tracking::Untracked;
                }
            }
            Tracking::Untracked => {}
        }
    }

    /// ACK processing never allocates. Only an interior cut adds a range.
    pub(super) fn acknowledge(&mut self, range: &Range<VarInt>) {
        let ack = range.start.get()..range.end.get();
        if ack.is_empty() {
            return;
        }
        match &mut self.tracking {
            Tracking::Bitmap(words) => {
                let first = words.partition_point(|word| word.start + 64 <= ack.start);
                for word in &mut words[first..] {
                    if word.start >= ack.end {
                        break;
                    }
                    let from = ack.start.saturating_sub(word.start);
                    let to = (ack.end - word.start).min(64);
                    let mask = (u64::MAX << from) & (u64::MAX >> (64 - to));
                    self.remaining -= u64::from((word.pending & mask).count_ones());
                    word.pending &= !mask;
                }
            }
            Tracking::Sparse(ranges) => {
                let mut i = ranges.partition_point(|r| r.end <= ack.start);
                while i < ranges.len() && ranges[i].start < ack.end {
                    let old = ranges[i].clone();
                    let left = old.start.max(ack.start);
                    let right = old.end.min(ack.end);
                    self.remaining -= right - left;
                    match (old.start < left, right < old.end) {
                        (false, false) => {
                            ranges.remove(i);
                        }
                        (true, false) => {
                            ranges[i].end = left;
                            i += 1;
                        }
                        (false, true) => {
                            ranges[i].start = right;
                            break;
                        }
                        (true, true) => {
                            if ranges.len() == MAX_RANGES {
                                self.tracking = Tracking::Untracked;
                                return;
                            }
                            ranges[i].end = left;
                            ranges.insert(i + 1, right..old.end);
                            break;
                        }
                    }
                }
            }
            Tracking::Untracked => return,
        }
        if self.remaining == 0 {
            self.tracking = Tracking::Bitmap(Vec::new());
        }
    }
}

/// What was outstanding before a change that may reset the stream, which few
/// do: with no gap in it, as is usual, it takes no storage until then.
enum Outstanding {
    /// All from here to the final size.
    Tail(Range<VarInt>),
    Pieces(FinData),
}

impl Outstanding {
    /// Of a stream closed at `final_size`, whose buffer retains `bytes` bytes
    /// in `pieces`.
    fn of<'d, I: Iterator<Item = (VarInt, &'d [u8])>>(
        pieces: impl Fn() -> I,
        bytes: u64,
        final_size: VarInt,
    ) -> Self {
        let start = pieces().next().map_or(final_size, |(offset, _)| offset);
        if final_size.get() - start.get() == bytes {
            return Self::Tail(start..final_size);
        }
        // Each nonempty piece uses at most one word per retained byte.
        let words = pieces()
            .map(|(_, piece)| (piece.len() as u64).div_ceil(64))
            .sum();
        let mut data = FinData::reserve(words);
        for (offset, piece) in pieces() {
            data.push(offset, piece.len() as u64);
        }
        Self::Pieces(data)
    }
}

impl From<Outstanding> for FinData {
    fn from(outstanding: Outstanding) -> Self {
        match outstanding {
            Outstanding::Tail(range) => {
                let len = range.end.get() - range.start.get();
                let mut data = Self::reserve(len.div_ceil(64));
                data.push(range.start, len);
                data
            }
            Outstanding::Pieces(data) => data,
        }
    }
}

impl<Lc, K, Rs: StreamResets, P> SendingEnd<Lc, K, Rs, P>
where
    P: Clone + PartialEq + Default + SendUrgency,
{
    /// Change the sender with `change`, which may reset the stream: when its
    /// FIN was sent before, what is outstanding then is kept, as the buffer
    /// discards it. Later targets can only lower the reliable size.
    pub(in crate::v1::streams) fn with_possible_reset<R>(
        &mut self,
        change: impl FnOnce(&mut SenderOf<Lc, Rs, P>) -> R,
    ) -> R {
        self.with_reset_after_fin(self.fin != EndFrameDelivery::NotSent, change)
    }

    /// A frame with the FIN was written: its final size is first exposed if
    /// it was not yet, and the FIN is in flight. The termination policy hears
    /// of the first exposure and may reset the stream then, which comes after
    /// the FIN.
    pub(in crate::v1::streams) fn fin_exposed(&mut self) {
        if self.fin == EndFrameDelivery::NotSent {
            self.with_reset_after_fin(true, |sender| {
                if let Some(prepared) = sender.prepare_end_frame()
                    && matches!(*prepared, StreamEndFrame::Fin(_))
                {
                    prepared.expose();
                }
            });
        }
        self.fin = EndFrameDelivery::Sent;
    }

    fn with_reset_after_fin<R>(
        &mut self,
        fin_sent: bool,
        change: impl FnOnce(&mut SenderOf<Lc, Rs, P>) -> R,
    ) -> R {
        let outstanding = match self.sender.end_state() {
            SendEndState::Closed { final_size, .. } if fin_sent && self.sends() => {
                let buffer = &self.sender.composition().buffer;
                Some(Outstanding::of(
                    || buffer.retained(),
                    buffer.retained_bytes_exact(),
                    final_size,
                ))
            }
            _ => None,
        };
        let result = change(&mut self.sender);
        if let SendEndState::Reset { .. } = self.sender.end_state() {
            if let Some(outstanding) = outstanding {
                self.fin_data = Some(outstanding.into());
            }
            // All STREAM ACKs may have arrived before a reliable reset
            // was replaced with a plain one.
            self.settle_fin();
        }
        result
    }

    pub(super) fn settle_fin(&mut self) {
        if self.fin != EndFrameDelivery::Acknowledged || !self.sends() {
            return;
        }
        let delivered = match self.sender.end_state() {
            SendEndState::Open => false,
            SendEndState::Closed { .. } => {
                self.sender.composition().buffer.retained_bytes_exact() == 0
            }
            SendEndState::Reset { target, .. } => {
                target.acknowledged_state() == SendTerminalState::ResetRecvd
                    && self
                        .fin_data
                        .as_ref()
                        .is_some_and(|data| data.remaining == 0)
            }
        };
        if delivered {
            let _ = self
                .sender
                .enter_terminal_state(SendTerminalState::DataRecvd);
            self.fin_data = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(value: u32) -> VarInt {
        VarInt::from_u32(value)
    }

    #[test]
    fn reset_replacement_keeps_more_than_u32_max_outstanding() {
        let wide = u64::from(u32::MAX) + 1;
        let last = VarInt::try_from(wide).unwrap();
        let end = VarInt::try_from(wide + 1).unwrap();
        let mut replacement = FinData::from(Outstanding::Tail(v(0)..end));
        assert_eq!(replacement.remaining, wide + 1);
        for _ in 0..2 {
            replacement.acknowledge(&(last..end));
            assert_eq!(replacement.remaining, wide);
        }
        replacement.acknowledge(&(VarInt::try_from(wide - 64).unwrap()..end));
        assert_eq!(replacement.remaining, wide - 64);
    }

    #[test]
    fn huge_tail_acks_are_bounded_and_exact_until_fragmentation_limit() {
        let end = VarInt::try_from(1u64 << 38).unwrap();
        let tail = || FinData::from(Outstanding::Tail(v(0)..end));
        let mut data = tail();
        assert!(data.charge() <= 4096);
        data.acknowledge(&(v(0)..end));
        assert_eq!((data.remaining, data.charge()), (0, 0));
        let mut data = tail();
        data.acknowledge(&(v(3)..v(10)));
        data.acknowledge(&(v(8)..end));
        assert_eq!(data.remaining, 3);
        data.acknowledge(&(v(0)..v(5)));
        assert_eq!(data.remaining, 0);
        let mut data = tail();
        for i in 0..MAX_RANGES as u32 {
            data.acknowledge(&(v(2 * i + 1)..v(2 * i + 2)));
        }
        assert!(matches!(data.tracking, Tracking::Untracked));
        data.acknowledge(&(v(0)..end));
        assert!(data.remaining > 0);
        assert_eq!(data.charge(), 0);
    }

    /// The frames that carried a group may be cut differently from it: each
    /// byte counts once, however the ranges overlap.
    #[test]
    fn a_group_is_acknowledged_in_parts() {
        let word = |start, len: u32| Word {
            start: v(start).get(),
            pending: u64::MAX >> (64 - len),
        };
        let mut data = FinData {
            tracking: Tracking::Bitmap(vec![word(0, 64), word(64, 36), word(200, 10)]),
            remaining: 110,
        };
        for (range, remaining) in [
            (10..20, 100),
            (15..30, 90),
            (60..70, 80),
            (0..64, 40),
            (100..200, 40),
            (90..205, 25),
            (90..205, 25),
            (205..300, 20),
        ] {
            data.acknowledge(&(v(range.start)..v(range.end)));
            assert_eq!(data.remaining, remaining, "after {range:?}");
        }
        assert!(matches!(&data.tracking,Tracking::Bitmap(words) if words.len()==3));
        data.acknowledge(&(v(0)..v(210)));
        assert_eq!(data.remaining, 0);
        assert_eq!(data.charge(), 0);
    }
}
