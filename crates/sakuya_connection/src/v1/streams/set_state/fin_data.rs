//! What remained unacknowledged when a reset replaced an exposed FIN.
//! The buffer drops abandoned data immediately. Keep only its delivery
//! information, including across changes of the reliable prefix.

use alloc::vec::Vec;
use core::ops::Range;

use sakuya_stream_sets::resets::StreamResets;
use sakuya_stream_v1::{
    send::{SendEndState, SendTerminalState, local_reset::LocalResetTarget},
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

pub(super) struct FinData {
    words: Vec<Word>,
    remaining: usize,
}

impl FinData {
    pub(super) fn charge(&self) -> usize {
        self.words.capacity().saturating_mul(size_of::<Word>())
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

impl<Lc, K, Rs: StreamResets, P> SendingEnd<Lc, K, Rs, P>
where
    P: Clone + PartialEq + Default + SendUrgency,
{
    /// Take the buffer's outstanding offsets before the first reset can
    /// discard them. Later targets can only lower the reliable size.
    pub(in crate::v1::streams) fn with_possible_reset<R>(
        &mut self,
        change: impl FnOnce(&mut SenderOf<Lc, Rs, P>) -> R,
    ) -> R {
        let snapshot = (self.fin != EndFrameDelivery::NotSent
            && matches!(self.sender.end_state(), SendEndState::Closed { .. })
            && self.sends())
        .then(|| {
            let buffer = &self.sender.composition().buffer;
            let count = buffer
                .retained()
                .map(|(_, data)| data.len().div_ceil(64))
                .sum();
            let mut words = Vec::with_capacity(count);
            for (offset, data) in buffer.retained() {
                for (i, chunk) in data.chunks(64).enumerate() {
                    // Every chunk starts below the stream's final size.
                    let start = VarInt::try_from(offset.get() + (i * 64) as u64)
                        .expect("a retained byte has a stream offset");
                    words.push(Word {
                        start,
                        pending: u64::MAX >> (64 - chunk.len()),
                    });
                }
            }
            FinData {
                words,
                remaining: buffer.retained_bytes(),
            }
        });
        let result = change(&mut self.sender);
        if let SendEndState::Reset { .. } = self.sender.end_state() {
            if let Some(data) = snapshot {
                self.fin_data = Some(data);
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
