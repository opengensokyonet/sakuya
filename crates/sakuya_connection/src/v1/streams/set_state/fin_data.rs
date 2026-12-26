//! What remained unacknowledged when a reset replaced an exposed FIN.
//! The buffer drops abandoned data immediately. Keep only its delivery
//! information, including across changes of the reliable prefix.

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
    start: VarInt,
    pending: u64,
}

#[derive(Default)]
pub(super) struct FinData {
    words: Vec<Word>,
    remaining: usize,
}

impl FinData {
    pub(super) fn charge(&self) -> usize {
        self.words.capacity().saturating_mul(size_of::<Word>())
    }

    /// The `len` bytes at `offset`, behind all that is recorded, are
    /// outstanding.
    fn push(&mut self, offset: VarInt, len: usize) {
        self.words.reserve_exact(len.div_ceil(64));
        for at in (0..len).step_by(64) {
            // Every group starts below the stream's final size.
            let start = VarInt::try_from(offset.get() + at as u64)
                .expect("an outstanding byte has a stream offset");
            self.words.push(Word {
                start,
                pending: u64::MAX >> (64 - (len - at).min(64)),
            });
        }
        self.remaining += len;
    }

    /// No ACK splits or allocates a record. Overlapping reports clear
    /// only bits that are still set.
    pub(super) fn acknowledge(&mut self, range: &Range<VarInt>) {
        let first = self
            .words
            .partition_point(|word| word.start.get() + 64 <= range.start.get());
        for word in &mut self.words[first..] {
            if word.start >= range.end {
                break;
            }
            let from = range.start.get().saturating_sub(word.start.get());
            let to = (range.end.get() - word.start.get()).min(64);
            let mask = (u64::MAX << from) & (u64::MAX >> (64 - to));
            self.remaining -= (word.pending & mask).count_ones() as usize;
            word.pending &= !mask;
        }
        if self.remaining == 0 {
            self.words = Vec::new();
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
        bytes: usize,
        final_size: VarInt,
    ) -> Self {
        let start = pieces().next().map_or(final_size, |(offset, _)| offset);
        if final_size.get() - start.get() == bytes as u64 {
            return Self::Tail(start..final_size);
        }
        let words = pieces().map(|(_, piece)| piece.len().div_ceil(64)).sum();
        let mut data = FinData {
            words: Vec::with_capacity(words),
            remaining: 0,
        };
        for (offset, piece) in pieces() {
            data.push(offset, piece.len());
        }
        Self::Pieces(data)
    }
}

impl From<Outstanding> for FinData {
    fn from(outstanding: Outstanding) -> Self {
        match outstanding {
            Outstanding::Tail(range) => {
                let mut data = Self::default();
                // invariant: the bytes are in a buffer, which counts them in
                // a `usize`
                data.push(range.start, (range.end.get() - range.start.get()) as usize);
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
                    buffer.retained_bytes(),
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
            SendEndState::Closed { .. } => self.sender.composition().buffer.retained_bytes() == 0,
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

    /// The frames that carried a group may be cut differently from it: each
    /// byte counts once, however the ranges overlap.
    #[test]
    fn a_group_is_acknowledged_in_parts() {
        let word = |start, len: u32| Word {
            start: v(start),
            pending: u64::MAX >> (64 - len),
        };
        let mut data = FinData {
            words: vec![word(0, 64), word(64, 36), word(200, 10)],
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
        assert_eq!(data.words.len(), 3);
        data.acknowledge(&(v(0)..v(210)));
        assert_eq!(data.remaining, 0);
        assert_eq!(data.charge(), 0);
    }
}
