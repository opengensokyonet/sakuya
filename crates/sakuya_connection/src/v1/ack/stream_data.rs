//! Joining the stream data an ACK acknowledges before it goes back to the
//! stream set.

use core::iter::FusedIterator;

use crate::v1::streams::send::{StreamSetFrameSummary, StreamSummary};

/// What an acknowledged frame means for the stream data that is held back
/// while more may follow.
pub(crate) enum DeliveredFrame {
    /// A STREAM frame.
    StreamData(StreamSummary),
    /// A frame of a source that shares no state with the stream set. It can
    /// go back before the data held.
    Apart,
    /// Another frame. It goes back after the data held.
    InOrder,
}

impl From<StreamSetFrameSummary> for DeliveredFrame {
    fn from(summary: StreamSetFrameSummary) -> Self {
        match summary {
            StreamSetFrameSummary::Stream(summary) => Self::StreamData(summary),
            _ => Self::InOrder,
        }
    }
}

/// The summaries of acknowledged frames, with the data of STREAM frames that
/// continue one another joined into one summary.
///
/// A bulk transfer has one packet after another carry the next piece of the
/// same stream, and one ACK covers many of them. The stream set settles
/// acknowledged data by its range, so one range gives the same as its pieces
/// in turn, while finding the stream, taking its lock, waking its writer and
/// checking whether it is done are needed once and not for each packet.
///
/// Data is joined only where the next frame starts at the end of the data
/// held, on the same stream; the FIN comes from the last frame. All other
/// frames of the stream set keep their place among its data.
pub(crate) struct JoinStreamData<S, I, C, D> {
    summaries: I,
    classify: C,
    stream_data: D,
    held: Option<StreamSummary>,
    /// The summary that made the data held go back before it.
    after_held: Option<S>,
}

impl<S, I, C, D> JoinStreamData<S, I, C, D>
where
    I: FusedIterator<Item = S>,
    C: Fn(&S) -> DeliveredFrame,
    D: Fn(StreamSummary) -> S,
{
    /// Joins `summaries`, each of which is what `classify` says.
    /// `stream_data` makes the summary of joined data.
    pub(crate) fn new(summaries: I, classify: C, stream_data: D) -> Self {
        Self {
            summaries,
            classify,
            stream_data,
            held: None,
            after_held: None,
        }
    }
}

impl<S, I, C, D> Iterator for JoinStreamData<S, I, C, D>
where
    I: FusedIterator<Item = S>,
    C: Fn(&S) -> DeliveredFrame,
    D: Fn(StreamSummary) -> S,
{
    type Item = S;

    fn next(&mut self) -> Option<S> {
        if let Some(summary) = self.after_held.take() {
            return Some(summary);
        }
        for summary in self.summaries.by_ref() {
            match (self.classify)(&summary) {
                DeliveredFrame::StreamData(next) => {
                    if self.held.as_mut().is_some_and(|held| extend(held, next)) {
                        continue;
                    }
                    if let Some(held) = self.held.replace(next) {
                        return Some((self.stream_data)(held));
                    }
                }
                DeliveredFrame::Apart => return Some(summary),
                DeliveredFrame::InOrder => {
                    let Some(held) = self.held.take() else {
                        return Some(summary);
                    };
                    self.after_held = Some(summary);
                    return Some((self.stream_data)(held));
                }
            }
        }
        self.held.take().map(&self.stream_data)
    }
}

/// Adds `next` to `held` if it continues it, and says whether it did.
fn extend(held: &mut StreamSummary, next: StreamSummary) -> bool {
    let end = held.offset.get().checked_add(held.len as u64);
    if held.stream_id != next.stream_id || held.fin || end != Some(next.offset.get()) {
        return false;
    }
    let Some(len) = held.len.checked_add(next.len) else {
        return false;
    };
    held.len = len;
    held.fin = next.fin;
    true
}

#[cfg(test)]
mod tests {
    use core::time::Duration;
    use std::collections::BTreeSet;

    use kasen_handshake::crypto_stream::CryptoLevel;
    use nitori_hetero::sum::inject;
    use sakuya_stream_v1::send::SendTerminalState;
    use sakuya_test_support::network::SplitMix64;
    use sakuya_var_int::VarInt;
    use sakuya_wire_v1::stream_id::{Directionality, Initiator, StreamId};

    use super::*;
    use crate::v1::{
        feedback::{CryptoSummary, FeedbackSummary, delivered_frame},
        streams::send::ResetStreamSummary,
    };
    use DeliveredFrame::{Apart, InOrder, StreamData};

    /// An acknowledged frame.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Frame {
        Data(StreamSummary),
        Crypto,
        Reset,
    }

    fn data(stream: u64, offset: u32, len: usize, fin: bool) -> Frame {
        Frame::Data(StreamSummary {
            stream_id: StreamId::new(Initiator::Client, Directionality::Bidirectional, stream)
                .expect("a small index"),
            offset: VarInt::from_u32(offset),
            len,
            fin,
        })
    }

    fn joined(frames: &[Frame]) -> Vec<Frame> {
        JoinStreamData::new(
            frames.iter().copied(),
            |frame| match frame {
                Frame::Data(summary) => StreamData(*summary),
                Frame::Crypto => Apart,
                Frame::Reset => InOrder,
            },
            Frame::Data,
        )
        .collect()
    }

    #[test]
    fn only_stream_data_is_joined_and_only_other_sources_go_ahead() {
        type Summary = FeedbackSummary<Duration>;
        let v = VarInt::from_u32;
        let stream_id = StreamId::from_var_int(v(0));
        let stream: Summary = inject(StreamSummary {
            stream_id,
            offset: v(0),
            len: 1,
            fin: false,
        });
        let reset: Summary = inject(ResetStreamSummary {
            stream_id,
            final_size: v(1),
            reliable_size: v(0),
            acknowledged_state: SendTerminalState::ResetRecvd,
        });
        let crypto: Summary = inject(CryptoSummary {
            level: CryptoLevel::Initial,
            offset: v(0),
            len: 1,
        });
        assert!(matches!(delivered_frame(&stream), StreamData(_)));
        assert!(matches!(delivered_frame(&reset), InOrder));
        assert!(matches!(delivered_frame(&crypto), Apart));
    }

    #[test]
    fn data_that_continues_is_joined_and_ends_with_the_last_frame() {
        assert_eq!(
            joined(&[
                data(0, 5, 10, false),
                data(0, 15, 20, false),
                data(0, 35, 0, true)
            ]),
            [data(0, 5, 30, true)]
        );
    }

    #[test]
    fn nothing_is_joined_to_a_fin() {
        let frames = [data(0, 0, 10, true), data(0, 10, 0, true)];
        assert_eq!(joined(&frames), frames);
    }

    #[test]
    fn data_with_a_gap_an_overlap_or_out_of_order_stays_apart() {
        let frames = [
            data(0, 20, 10, false),
            data(0, 31, 10, false),
            data(0, 40, 10, false),
            data(0, 10, 10, false),
            data(0, 10, 10, false),
        ];
        assert_eq!(joined(&frames), frames);
    }

    #[test]
    fn data_of_streams_that_alternate_stays_in_order() {
        let frames = [
            data(0, 0, 10, false),
            data(1, 10, 10, false),
            data(0, 10, 10, false),
        ];
        assert_eq!(joined(&frames), frames);
    }

    #[test]
    fn a_frame_of_another_source_does_not_end_the_data() {
        assert_eq!(
            joined(&[data(0, 0, 10, false), Frame::Crypto, data(0, 10, 10, true)]),
            [Frame::Crypto, data(0, 0, 20, true)]
        );
    }

    /// What is acknowledged of each stream before every reset and at the end:
    /// the bytes by their offset, and the FIN past them all.
    fn acknowledged(frames: &[Frame]) -> Vec<BTreeSet<(StreamId, u64)>> {
        let mut now = BTreeSet::new();
        let mut then = Vec::new();
        for frame in frames {
            match frame {
                Frame::Data(data) => {
                    let start = data.offset.get();
                    let bytes = start..start + data.len as u64;
                    now.extend(
                        bytes
                            .chain(data.fin.then_some(u64::MAX))
                            .map(|offset| (data.stream_id, offset)),
                    );
                }
                Frame::Crypto => {}
                Frame::Reset => then.push(now.clone()),
            }
        }
        then.push(now);
        then
    }

    #[test]
    fn joined_data_acknowledges_what_its_frames_do() {
        let mut fewer = 0;
        for seed in 0..1000 {
            let mut random = SplitMix64::new(seed);
            let mut next_offset = 0;
            let frames: Vec<_> = (0..40)
                .map(|_| match random.below(12) {
                    0 => Frame::Crypto,
                    1 => Frame::Reset,
                    kind => {
                        // now and then a gap, a retransmission or data that
                        // comes in another order
                        let offset = match kind {
                            2 | 3 => random.below(60),
                            _ => next_offset,
                        };
                        let len = random.below(6);
                        next_offset = offset + len;
                        let offset = u32::try_from(offset).expect("a small offset");
                        let fin = random.below(8) == 0;
                        data(random.below(8) / 7, offset, len as usize, fin)
                    }
                })
                .collect();
            let joined = joined(&frames);
            assert_eq!(acknowledged(&joined), acknowledged(&frames), "{frames:?}");
            let others = |frames: &[Frame]| -> Vec<_> {
                let is_data = |frame: &Frame| matches!(frame, Frame::Data(_));
                frames.iter().copied().filter(|f| !is_data(f)).collect()
            };
            assert_eq!(others(&joined), others(&frames), "{frames:?}");
            fewer += frames.len() - joined.len();
        }
        assert!(fewer > 1000, "only {fewer} frames were joined");
    }

    #[test]
    fn a_reset_goes_back_between_the_data_around_it() {
        let frames = [
            data(0, 0, 10, false),
            Frame::Reset,
            Frame::Reset,
            data(0, 10, 10, false),
        ];
        assert_eq!(joined(&frames), frames);
    }
}
