//! The loss detection state of a link path in one packet number space
//! (RFC 9002 §6.1 and Appendix A.10).
//!
//! A packet enters it when the link accepts the datagram that carries it,
//! with the next consecutive sequence number of this link path in this
//! space; a packet the link never accepted never enters and takes no
//! number, unless the peer acknowledged it. The packet threshold compares
//! these sequence numbers, so packet numbers that the send journals skipped,
//! or that other link paths of the same space used, do not count. Every packet enters, including those with
//! only ACK frames: Appendix A.10 looks at every packet sent.
//!
//! On one link path in one space the packet numbers, the sequence numbers
//! and the send times grow together, but for a packet a link held while the
//! state moved to another link path: accepted after packets that were sealed
//! later, it takes its place among them by its packet number, with the later
//! sequence number and the send time its own link gives. A packet sent
//! before the largest acknowledged packet number of the space that is not
//! acknowledged is lost once it was sent at least the loss delay ago, or once
//! a packet at least the packet threshold later on this link path was
//! acknowledged; so the lost packets are the oldest ones unless such a late
//! packet is among them, and detection is recomputed from nothing each time,
//! as Appendix A.10 does.
//!
//! The packets declared lost at once are a batch, handed out one by one.
//! Those that count for congestion are kept as they are handed out, with
//! the value the controller gives for the batch, until a late
//! acknowledgment hands them back or the batch's retention ends.
//!
//! The state also keeps, for the probe timeout, when the last
//! ack-eliciting packet was sent and how many are outstanding (Appendix
//! A.8).
//!
//! A packet that is not ack-eliciting stays outstanding for as long as the
//! peer acknowledges nothing, and one with only ACK frames goes out whatever
//! the congestion window has left. So at most 8000 of them are outstanding:
//! [`forget_excess_non_ack_eliciting`](LossDetectionState::forget_excess_non_ack_eliciting)
//! forgets the oldest beyond that. The sequence number of a forgotten packet
//! stays used, so for persistent congestion it ends a segment as an
//! acknowledged packet does.
use core::{
    ops::{Add, RangeInclusive},
    time::Duration,
};

use std::collections::{VecDeque, vec_deque::Drain};

use core::iter::FusedIterator;

use sakuya_wire_v1::packet_number::PacketNumber;

use crate::{
    by_number::{position_from, positions_in},
    congestion::SpuriouslyLostPacket,
    loss::PacketThreshold,
};

/// How many packets that are not ack-eliciting stay outstanding on a link path
/// in one packet number space.
///
/// An acknowledgment whose largest packet is forgotten gives no RTT sample,
/// and a CE count that rises with it goes unheard. So the limit leaves room for
/// what a receiver sends in a round trip: with an ACK for every second packet
/// of 1200 bytes, 8000 cover 19 MB in flight to it. It is under 8192 so that
/// the storage of the queues does not double for the one packet beyond it.
const MAX_NON_ACK_ELICITING_OUTSTANDING: usize = 8000;

// A century (365 days per year) outlasts a connection and leaves room to
// add the delay to a typical send instant even if the delay saturates.
const LONGEST_LOSS_DELAY: Duration = Duration::from_secs(3_153_600_000);

/// A packet the link accepted, neither acknowledged nor declared lost yet.
///
/// `I` is the type of instants, `S` the congestion controller's
/// [`SentState`](crate::congestion::CongestionController::SentState).
#[derive(Debug, PartialEq, Eq)]
pub struct Outstanding<I, S> {
    /// Its consecutive sequence number on this link path, in this space.
    pub seq: u64,
    /// Its packet number.
    pub number: PacketNumber,
    /// When the link accepted it.
    pub sent_at: I,
    /// Whether it is ack-eliciting.
    pub ack_eliciting: bool,
    /// Whether it probes the path MTU, so its loss gives no congestion signal.
    pub pmtu_probe: bool,
    /// What it counts in the bytes in flight; `None` for a packet with only
    /// ACK frames, which does not count.
    pub in_flight: Option<InFlightCharge<S>>,
}

/// What a packet that counts as in flight carries for congestion control.
#[derive(Debug, PartialEq, Eq)]
pub struct InFlightCharge<S> {
    /// Its size in bytes.
    pub bytes: usize,
    /// Whether the link path was limited by the application when the
    /// packet was sealed.
    pub app_limited: bool,
    /// Whether its datagram carried a PATH_CHALLENGE past the congestion
    /// window, which bytes in flight over another path filled. One that went
    /// past it on a permit of the probe timeout does not count.
    pub path_challenge_past_window: bool,
    /// What the congestion controller gave for it when it was sealed.
    pub sent_state: S,
}

/// A packet declared lost that counted for congestion, kept to recognize a
/// late acknowledgment of it.
///
/// `Ls` is the congestion controller's
/// [`LossState`](crate::congestion::CongestionController::LossState) for the
/// batch it was declared lost in.
#[derive(Debug, PartialEq, Eq)]
pub struct DeclaredLost<I, Ls> {
    /// Its packet number.
    pub number: PacketNumber,
    /// When the link accepted it.
    pub sent_at: I,
    /// Its size in bytes.
    pub bytes: usize,
    /// Until when it is kept.
    pub retain_until: I,
    /// What the controller gave for the batch.
    pub loss: Ls,
}

/// A kept packet: the batch it belongs to gives its controller value and
/// its retention.
#[derive(Debug)]
struct KeptPacket<I> {
    number: PacketNumber,
    sent_at: I,
    bytes: usize,
    batch: u64,
}

/// A batch with kept packets.
#[derive(Debug)]
struct KeptBatch<I, Ls> {
    id: u64,
    retain_until: I,
    loss: Ls,
}

/// The loss detection state of a link path in one packet number space.
///
/// `I` is the type of instants; `S` and `Ls` are the congestion
/// controller's `SentState` and `LossState`.
#[derive(Debug)]
pub struct LossDetectionState<I, S, Ls> {
    /// In the order of their packet numbers.
    outstanding: VecDeque<Outstanding<I, S>>,
    /// The outstanding packets up to this number may not be in the order of
    /// their send times; those after it are, and were sent after them.
    disordered_until: Option<PacketNumber>,
    next_seq: u64,
    largest_acked_seq: Option<u64>,
    loss_time: Option<I>,
    last_ack_eliciting_sent_at: Option<I>,
    ack_eliciting_outstanding: usize,
    /// In the order of their packet numbers.
    kept: VecDeque<KeptPacket<I>>,
    batches: VecDeque<KeptBatch<I, Ls>>,
    /// No batch's retention ends before it; `None` only while no batch is
    /// kept.
    expiry_lower_bound: Option<I>,
    next_batch: u64,
}

impl<I, S, Ls> Default for LossDetectionState<I, S, Ls> {
    fn default() -> Self {
        Self {
            outstanding: VecDeque::new(),
            disordered_until: None,
            next_seq: 0,
            largest_acked_seq: None,
            loss_time: None,
            last_ack_eliciting_sent_at: None,
            ack_eliciting_outstanding: 0,
            kept: VecDeque::new(),
            batches: VecDeque::new(),
            expiry_lower_bound: None,
            next_batch: 0,
        }
    }
}

impl<I: Ord + Copy + Add<Duration, Output = I>, S, Ls> LossDetectionState<I, S, Ls> {
    /// Nothing sent yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// The link accepted the packet `number` at `sent_at`: it enters with the
    /// next sequence number.
    ///
    /// The packet numbers only grow, except that a packet the link held
    /// while this state moved to another link path can follow packets with
    /// larger ones. So do the send times, except that the two links may
    /// report in another order than they accepted: a packet may then be
    /// declared lost by its time as much later as the times are apart.
    ///
    /// No number is accepted while a packet with it is outstanding.
    pub fn accept(
        &mut self,
        number: PacketNumber,
        sent_at: I,
        ack_eliciting: bool,
        pmtu_probe: bool,
        in_flight: Option<InFlightCharge<S>>,
    ) {
        let packet = Outstanding {
            seq: self.next_seq,
            number,
            sent_at,
            ack_eliciting,
            pmtu_probe,
            in_flight,
        };
        match self.outstanding.back() {
            Some(last) if number < last.number => {
                self.disordered_until = self.disordered_until.max(Some(last.number));
                let at = self.outstanding.partition_point(|p| p.number < number);
                debug_assert_ne!(self.outstanding[at].number, number, "accepted twice");
                self.outstanding.insert(at, packet);
            }
            last => {
                debug_assert_ne!(last.map(|p| p.number), Some(number), "accepted twice");
                self.outstanding.push_back(packet);
            }
        }
        self.next_seq += 1;
        if ack_eliciting {
            self.ack_eliciting_outstanding += 1;
            self.last_ack_eliciting_sent_at = self.last_ack_eliciting_sent_at.max(Some(sent_at));
        }
    }

    /// Take out the oldest outstanding packet that is not ack-eliciting if
    /// there are more than 8000: called after each [`accept`](Self::accept),
    /// it keeps that limit.
    ///
    /// The packet leaves as neither acknowledged nor lost, and nothing here
    /// settles it any more: its record is to leave the send journals too, and
    /// what it counts, when padded, the bytes in flight.
    pub fn forget_excess_non_ack_eliciting(&mut self) -> Option<Outstanding<I, S>> {
        let non_ack_eliciting = self.outstanding.len() - self.ack_eliciting_outstanding;
        if non_ack_eliciting <= MAX_NON_ACK_ELICITING_OUTSTANDING {
            return None;
        }
        let oldest = self.outstanding.iter().position(|p| !p.ack_eliciting)?;
        self.outstanding.remove(oldest)
    }

    /// The outstanding packets, oldest first.
    pub fn outstanding(&self) -> impl ExactSizeIterator<Item = &Outstanding<I, S>> {
        self.outstanding.iter()
    }

    /// The instant the time threshold declares the next packet lost, if
    /// one is waiting for it.
    pub fn loss_time(&self) -> Option<I> {
        self.loss_time
    }

    /// When the last ack-eliciting packet was sent, still outstanding or
    /// not; `None` before the first.
    pub fn last_ack_eliciting_sent_at(&self) -> Option<I> {
        self.last_ack_eliciting_sent_at
    }

    /// Whether ack-eliciting packets are outstanding.
    pub fn has_ack_eliciting_outstanding(&self) -> bool {
        self.ack_eliciting_outstanding > 0
    }

    /// The largest sequence number acknowledged on this link path in this
    /// space.
    pub fn largest_acked_seq(&self) -> Option<u64> {
        self.largest_acked_seq
    }

    /// The indices of the outstanding packets whose numbers are in `range`.
    fn indices(&self, range: &RangeInclusive<PacketNumber>) -> core::ops::Range<usize> {
        positions_in(&self.outstanding, range, |p| p.number)
    }

    /// Take out the outstanding packets acknowledged by `range`, oldest
    /// first.
    pub fn take_acknowledged(
        &mut self,
        range: &RangeInclusive<PacketNumber>,
    ) -> Drain<'_, Outstanding<I, S>> {
        let indices = self.indices(range);
        let mut eliciting = 0;
        for packet in self.outstanding.range(indices.clone()) {
            eliciting += usize::from(packet.ack_eliciting);
            self.largest_acked_seq = Some(
                self.largest_acked_seq
                    .map_or(packet.seq, |s| s.max(packet.seq)),
            );
        }
        self.ack_eliciting_outstanding -= eliciting;
        self.outstanding.drain(indices)
    }

    /// Detect losses at `now`: `largest_acked` is the largest acknowledged
    /// packet number of the space, `delay` the [`loss_delay`] of this link
    /// path, capped at 100 years for deadline arithmetic. The batch lists
    /// lost packets oldest first. The remaining packets set the loss time.
    ///
    /// [`loss_delay`]: crate::loss::loss_delay
    pub fn detect_lost(
        &mut self,
        now: I,
        largest_acked: PacketNumber,
        delay: Duration,
        packet_threshold: PacketThreshold,
    ) -> LostBatch<'_, I, S, Ls> {
        let delay = delay.min(LONGEST_LOSS_DELAY);
        self.loss_time = None;
        let largest_acked_seq = self.largest_acked_seq;
        let lost = |p: &Outstanding<I, S>| {
            p.sent_at + delay <= now
                || largest_acked_seq
                    .is_some_and(|acked| acked >= p.seq.saturating_add(packet_threshold.get()))
        };
        let eligible = position_from(&self.outstanding, largest_acked, |p| p.number);
        let front = self.outstanding.front().map(|p| p.number);
        if front.is_none_or(|front| Some(front) > self.disordered_until) {
            self.disordered_until = None;
        }
        if self.disordered_until.is_some() {
            // the lost ones may lie anywhere among the eligible ones: they
            // go to the front, both parts still in the order of the numbers
            let (mut lost, left): (VecDeque<_>, VecDeque<_>) = self
                .outstanding
                .drain(..)
                .partition(|p| p.number < largest_acked && lost(p));
            let count = lost.len();
            self.loss_time = left
                .iter()
                .take(eligible - count)
                .map(|p| p.sent_at + delay)
                .min();
            lost.extend(left);
            self.outstanding = lost;
            return self.batch_of_front(count);
        }
        let count = self
            .outstanding
            .range(..eligible)
            .take_while(|p| lost(p))
            .count();
        // send times grow, so the next eligible packet is the earliest, but
        // for what [`accept`](Self::accept) says of two links
        self.loss_time = self
            .outstanding
            .range(count..eligible)
            .next()
            .map(|p| p.sent_at + delay);
        self.batch_of_front(count)
    }

    /// Every outstanding packet is the batch, oldest first, and the loss
    /// time is cleared: when the probe timeout declares them lost, and when
    /// the space is discarded.
    pub fn take_all(&mut self) -> LostBatch<'_, I, S, Ls> {
        self.loss_time = None;
        let count = self.outstanding.len();
        self.batch_of_front(count)
    }

    fn batch_of_front(&mut self, count: usize) -> LostBatch<'_, I, S, Ls> {
        let eliciting = self
            .outstanding
            .range(..count)
            .filter(|p| p.ack_eliciting)
            .count();
        self.ack_eliciting_outstanding -= eliciting;
        let id = self.next_batch;
        self.next_batch += 1;
        LostBatch {
            kept_any: false,
            state: self,
            remaining: count,
            id,
            finished: false,
        }
    }

    /// The kept lost packets, oldest first.
    pub fn declared_lost(&self) -> impl Iterator<Item = DeclaredLost<I, &Ls>> {
        self.kept.iter().filter_map(|packet| {
            let batch = self.batch(packet.batch)?;
            Some(DeclaredLost {
                number: packet.number,
                sent_at: packet.sent_at,
                bytes: packet.bytes,
                retain_until: batch.retain_until,
                loss: &batch.loss,
            })
        })
    }

    fn batch(&self, id: u64) -> Option<&KeptBatch<I, Ls>> {
        let index = self.batches.binary_search_by_key(&id, |b| b.id).ok()?;
        self.batches.get(index)
    }

    /// Take out the kept lost packets acknowledged by `range`, oldest
    /// first, each with the value of its batch.
    pub fn take_spuriously_lost(
        &mut self,
        range: &RangeInclusive<PacketNumber>,
    ) -> impl Iterator<Item = DeclaredLost<I, Ls>>
    where
        Ls: Clone,
    {
        let start = self.kept.partition_point(|p| p.number < *range.start());
        let end = self.kept.partition_point(|p| p.number <= *range.end());
        let batches = &self.batches;
        self.kept.drain(start..end.max(start)).filter_map(|packet| {
            let index = batches.binary_search_by_key(&packet.batch, |b| b.id).ok()?;
            let batch = batches.get(index)?;
            Some(DeclaredLost {
                number: packet.number,
                sent_at: packet.sent_at,
                bytes: packet.bytes,
                retain_until: batch.retain_until,
                loss: batch.loss.clone(),
            })
        })
    }

    /// Take out the kept lost packets that any of `ranges` acknowledges,
    /// batch by batch: each batch with such packets comes once, with its
    /// value and those packets, oldest first, as
    /// [`on_spurious_loss`](crate::congestion::CongestionController::on_spurious_loss)
    /// takes them.
    pub fn take_spuriously_lost_batches(
        &mut self,
        ranges: &[RangeInclusive<PacketNumber>],
    ) -> Vec<(Ls, Vec<SpuriouslyLostPacket<I>>)>
    where
        Ls: Clone,
    {
        // an ACK frame repeats what earlier ones acknowledged, mostly
        if !ranges.iter().any(|range| self.keeps_any(range)) {
            return Vec::new();
        }
        if is_strictly_descending(ranges) {
            let mut iter = ranges.iter().rev();
            let mut current = iter.next();
            return self.collect_spuriously_lost_batches(|number| {
                while let Some(range) = current {
                    if *range.end() < number {
                        current = iter.next();
                    } else {
                        break;
                    }
                }
                current.is_some_and(|range| *range.start() <= number)
            });
        }
        let mut sorted: Vec<(PacketNumber, PacketNumber)> = ranges
            .iter()
            .filter(|range| !range.is_empty())
            .map(|range| (*range.start(), *range.end()))
            .collect();
        if sorted.is_empty() {
            return Vec::new();
        }
        sorted.sort_unstable_by_key(|&(start, _)| start);
        let mut index = 0;
        self.collect_spuriously_lost_batches(|number| {
            while let Some(&(_, end)) = sorted.get(index) {
                if end < number {
                    index += 1;
                } else {
                    break;
                }
            }
            sorted.get(index).is_some_and(|&(start, _)| start <= number)
        })
    }

    /// Whether a kept packet's number is in `range`.
    fn keeps_any(&self, range: &RangeInclusive<PacketNumber>) -> bool {
        let start = self.kept.partition_point(|p| p.number < *range.start());
        self.kept
            .get(start)
            .is_some_and(|p| p.number <= *range.end())
    }

    fn collect_spuriously_lost_batches(
        &mut self,
        mut acknowledges: impl FnMut(PacketNumber) -> bool,
    ) -> Vec<(Ls, Vec<SpuriouslyLostPacket<I>>)>
    where
        Ls: Clone,
    {
        let mut taken: Vec<(u64, Ls, Vec<SpuriouslyLostPacket<I>>)> = Vec::new();
        let batches = &self.batches;
        let mut newest = None;
        // kept packets are in the order of their numbers, and a batch's
        // packets come after an earlier batch's, but for a packet the link
        // accepted late: the oldest go first
        self.kept.retain(|packet| {
            if !acknowledges(packet.number) {
                return true;
            }
            let lost = SpuriouslyLostPacket {
                bytes: packet.bytes,
                sent_at: packet.sent_at,
            };
            let same = match taken.last() {
                Some((batch, ..)) if *batch == packet.batch => Some(taken.len() - 1),
                _ if Some(packet.batch) <= newest => {
                    taken.iter().rposition(|(batch, ..)| *batch == packet.batch)
                }
                _ => None,
            };
            newest = newest.max(Some(packet.batch));
            match same {
                Some(index) => taken[index].2.push(lost),
                None => {
                    if let Ok(index) = batches.binary_search_by_key(&packet.batch, |b| b.id) {
                        taken.push((packet.batch, batches[index].loss.clone(), vec![lost]));
                    }
                }
            }
            false
        });
        taken
            .into_iter()
            .map(|(_, loss, packets)| (loss, packets))
            .collect()
    }

    /// Drop the kept lost packets whose batch's retention ended by `now`.
    pub fn discard_expired(&mut self, now: I) {
        // Nothing can expire before the bound: skip the walk.
        if self.expiry_lower_bound.is_none_or(|at| now < at) {
            return;
        }
        self.batches.retain(|b| b.retain_until > now);
        let batches = &self.batches;
        self.kept
            .retain(|p| batches.binary_search_by_key(&p.batch, |b| b.id).is_ok());
        // a batch whose packets were all acknowledged late has nothing left
        let mut kept: Vec<_> = self.kept.iter().map(|p| p.batch).collect();
        // sorted already but for the packets the link accepted late
        kept.sort();
        kept.dedup();
        self.batches.retain(|b| kept.binary_search(&b.id).is_ok());
        self.expiry_lower_bound = self.batches.iter().map(|b| b.retain_until).min();
    }
}

fn is_strictly_descending(ranges: &[RangeInclusive<PacketNumber>]) -> bool {
    ranges.first().is_some_and(|first| !first.is_empty())
        && ranges
            .windows(2)
            .all(|pair| !pair[1].is_empty() && pair[0].start() > pair[1].end())
}

/// The packets declared lost at once on a link path in one space: they
/// left the outstanding packets, and are handed out oldest first.
///
/// Those that counted for congestion are kept as they are handed out
/// ([`keep`](Self::keep)); [`finish`](Self::finish) gives the batch the
/// value the controller gave for it and how long its packets are kept.
/// Packets not handed out are dropped with the batch; packets kept by a
/// batch dropped without `finish` are not kept.
#[derive(Debug)]
pub struct LostBatch<'a, I, S, Ls> {
    state: &'a mut LossDetectionState<I, S, Ls>,
    remaining: usize,
    id: u64,
    kept_any: bool,
    finished: bool,
}

impl<I: Ord + Copy, S, Ls> LostBatch<'_, I, S, Ls> {
    /// The packets of the batch not handed out yet, oldest first.
    pub fn packets(&self) -> impl ExactSizeIterator<Item = &Outstanding<I, S>> {
        self.state.outstanding.range(..self.remaining)
    }

    /// Hand out the next packet if `take` says so.
    pub fn next_if(
        &mut self,
        take: impl FnOnce(&Outstanding<I, S>) -> bool,
    ) -> Option<Outstanding<I, S>> {
        if self.remaining == 0 || !take(self.state.outstanding.front()?) {
            return None;
        }
        self.next()
    }

    /// Keep the packet `number` of this batch, just handed out, which
    /// counted for congestion: `bytes` bytes, accepted at `sent_at`.
    pub fn keep(&mut self, number: PacketNumber, sent_at: I, bytes: usize) {
        self.kept_any = true;
        let packet = KeptPacket {
            number,
            sent_at,
            bytes,
            batch: self.id,
        };
        let kept = &mut self.state.kept;
        match kept.back() {
            // the link accepted it late, and later ones are kept already
            Some(last) if number < last.number => {
                let at = kept.partition_point(|p| p.number < number);
                kept.insert(at, packet);
            }
            _ => kept.push_back(packet),
        }
    }

    /// The controller gave `loss` for the batch: its kept packets are kept
    /// until `retain_until`.
    pub fn finish(mut self, loss: Ls, retain_until: I) {
        self.finished = true;
        if self.kept_any {
            self.state.batches.push_back(KeptBatch {
                id: self.id,
                retain_until,
                loss,
            });
            let bound = &mut self.state.expiry_lower_bound;
            *bound = Some(bound.map_or(retain_until, |at| at.min(retain_until)));
        }
    }
}

impl<I, S, Ls> Iterator for LostBatch<'_, I, S, Ls> {
    type Item = Outstanding<I, S>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        self.state.outstanding.pop_front()
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<I, S, Ls> ExactSizeIterator for LostBatch<'_, I, S, Ls> {}

impl<I, S, Ls> FusedIterator for LostBatch<'_, I, S, Ls> {}

impl<I, S, Ls> Drop for LostBatch<'_, I, S, Ls> {
    fn drop(&mut self) {
        self.state.outstanding.drain(..self.remaining);
        if self.kept_any && !self.finished {
            self.state.kept.retain(|p| p.batch != self.id);
        }
    }
}

#[cfg(test)]
mod tests;
