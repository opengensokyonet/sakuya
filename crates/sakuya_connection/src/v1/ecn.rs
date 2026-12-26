//! The fixed part of ECN on a link path (RFC 9000 §13.4): whether a
//! datagram is marked, and the validation of the counts the peer reports.
//!
//! [`LinkPathEcnState`] is a component of each link path's recovery layer,
//! beside [`LinkPathCongestionState`](super::recovery::LinkPathCongestionState):
//! it moves with the layer when only the port changes, so the link path the
//! layer moves to goes on with what the validation concluded, and a layer
//! built anew starts [`Unvalidated`](EcnValidationOutcome::Unvalidated).
//! What can be replaced, the codepoint, how long the test lasts and whether
//! to validate again, is the link path's [`EcnPolicy`], the same value as
//! its congestion controller.
//!
//! - Marking. At the start of each datagram, a link path that is active,
//!   over a link that may mark, asks its policy for the marking, unless it
//!   holds or its validation failed; every other datagram is Not-ECT, the
//!   probes of a candidate and the packets of a settling link path among
//!   them. A link path whose validation failed asks its policy whether to
//!   validate again instead (RFC 9000 §13.4.2.2, MAY), and goes on as
//!   unvalidated, with a new test, when it says so. The test starts at
//!   the first marking asked for, and counts the QUIC packets of the
//!   marked datagrams sealed since.
//! - Held. In a packet number space one link path marks at a time, as an
//!   ACK frame's counts are of the whole space: an active link path holds,
//!   sending Not-ECT and starting no test, while another link path of its
//!   logical path has marked packets outstanding, and stops holding once
//!   they are all acknowledged or declared lost.
//! - Sent. A marked packet counts as sent in its space once it is sealed,
//!   and stays counted when the link does not take it or its send result is
//!   unknown: a link can send a datagram before it reports that, and the
//!   peer's count must not exceed the packets sent for it.
//! - Outstanding marked packets. A marked packet the link accepted, unless
//!   it was acknowledged before the link reported that, is outstanding in its
//!   space until it is newly acknowledged, declared
//!   lost, or its space is retired, or until the link path that sent it
//!   ends, which hands it back as lost, when the layer moved away from that
//!   link path, or, when it is not ack-eliciting, until loss detection
//!   forgets it for newer ones: the packets the loss detection state of
//!   the layer keeps whose records the send journals still have.
//! - Validation. An ACK frame that newly acknowledges a packet and
//!   increases the largest acknowledged packet number of a space is checked
//!   against the link path that has marked packets outstanding in the space,
//!   the one marking for it. The counts of any other frame are not validated
//!   (RFC 9002 Appendix A.7; RFC 9000 §13.4.2.1, MUST NOT fail), and neither
//!   are those of a frame that no link path has marked packets outstanding
//!   for. Counts checked on a link path become the base for later counts
//!   even on failure. The network may have changed the marks, and a new
//!   path or a new validation must not count those CE marks again. After
//!   a switch to a new recovery layer that has yet to mark, even counts
//!   with no marked packets outstanding become the base for the same reason
//!   (RFC 9000 §9.4). In either case a total above the number of packet
//!   numbers allocated in the space is impossible and never becomes the
//!   base. The validation fails when the frame
//!   newly acknowledges a marked packet of the link path and has no ECN counts,
//!   when the increase of the ECT(0) or ECT(1) count with the CE count is
//!   less than the newly acknowledged packets sent with that codepoint, or
//!   when a reported count is lower than a count reported before in the
//!   space, or exceeds the packets the space sent with that codepoint
//!   (§13.4.2.1), or the CE count exceeds the packets it sent marked, as a
//!   CE mark falls only on a packet sent marked; and, while unvalidated,
//!   when every newly acknowledged marked packet was reported CE
//!   (Appendix A.4). A packet the link accepted only after an ACK frame
//!   for it, or for a later one, was processed is not among the newly
//!   acknowledged ones here: the counts of that frame can have it already,
//!   and those of the frame that acknowledges it again do not increase for
//!   it. Otherwise a frame that newly acknowledges a marked
//!   packet makes an unvalidated link path capable. A failed validation
//!   stops the marking at once (§13.4.2.2, MUST).
//! - Losses. While unvalidated, the validation fails once every marked
//!   packet the link path sent since its test started was declared lost
//!   and none was acknowledged (§13.4.2).
//! - CE. An increase of the CE count is one congestion event of the link
//!   path marking for the space, at the send time of the largest
//!   acknowledged packet (RFC 9002 §7.1, Appendix B.7), unless its
//!   validation failed. When that time is not known, as the link has
//!   not reported the send or its result is unknown, the time the frame
//!   arrived stands for it. Marked packets of other link paths that are
//!   acknowledged after they were declared lost can be what the count
//!   increased by, and what is sent on one path is not to affect the
//!   congestion control of another (RFC 9000 §9.4): the increase counts only
//!   as far as it exceeds them. Those the layer itself declared lost before
//!   it moved to another port are its own, if congestion control heard of
//!   their loss. Congestion control undoes a congestion event once every
//!   packet lost in it arrived. A link path left that no longer marks for the
//!   space is not given the counts: when the frame acknowledges marked packets
//!   it had declared lost and the CE count increased, its congestion control
//!   hears of a CE mark on them first, and keeps the smaller window. The mark
//!   can be of another link path, which only leaves the window smaller. That
//!   this looks at the counts does not make them the base of later ones.
//!   Packets of a link path that has
//!   ended, and those the link has not reported sent yet, are not known here
//!   any more or yet: a CE mark they met still counts for the link path that
//!   marks.

use core::time::Duration;

use nitori_driver::{
    component as driver_component,
    id::Numbered,
    need::{Pos, View},
};
use sakuya_link::EcnMarking;
use sakuya_recovery_v1::{
    congestion::{CongestionContext, CongestionController},
    ecn::{EcnContext, EcnPolicy, EcnValidationOutcome},
    packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaceState},
    receive_journals::ReceivedEcnCounts,
    rtt::RttEstimate,
};
use sakuya_wire_v1::packet_number::PacketNumber;

use crate::{
    clock::{ConnectionChoices, InstantOf},
    kind,
    share::LogicalPathKeys,
};

/// What the protocol defines for ECN on a link path: where its validation
/// stands, whether it holds, the test of its validation, and its marked
/// packets outstanding in each packet number space.
///
/// The policy is not in it; the methods take what the recovery factory
/// lends. `I` is the type of instants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkPathEcnState<I> {
    outcome: EcnValidationOutcome,
    hold: bool,
    test: EcnTest<I>,
    outstanding: MarkedPackets,
    accepted_after_ack: AcceptedAfterAck,
    late_elsewhere: MarkedPackets,
}

/// The test of the current validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EcnTest<I> {
    /// No marking was asked for since the validation started.
    NotStarted,
    /// Started at the first marking asked for.
    Started {
        /// When it started.
        at: I,
        /// The QUIC packets of the marked datagrams sealed since.
        marked: u64,
        /// Whether a marked packet was newly acknowledged since.
        acknowledged: bool,
        /// Whether a marked packet was declared lost since.
        lost: bool,
    },
}

/// How many marked packets there are in each packet number space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct MarkedPackets {
    initial: u64,
    handshake: u64,
    application_data: u64,
}

impl MarkedPackets {
    fn of(&mut self, space: PacketNumberSpaceKind) -> &mut u64 {
        match space {
            PacketNumberSpaceKind::Initial => &mut self.initial,
            PacketNumberSpaceKind::Handshake => &mut self.handshake,
            PacketNumberSpaceKind::ApplicationData => &mut self.application_data,
        }
    }

    fn get(&self, space: PacketNumberSpaceKind) -> u64 {
        match space {
            PacketNumberSpaceKind::Initial => self.initial,
            PacketNumberSpaceKind::Handshake => self.handshake,
            PacketNumberSpaceKind::ApplicationData => self.application_data,
        }
    }

    fn total(&self) -> u64 {
        self.initial
            .saturating_add(self.handshake)
            .saturating_add(self.application_data)
    }
}

/// The largest packet number of each packet number space that the link
/// accepted after an ACK frame for it, or for a later one, was processed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct AcceptedAfterAck {
    initial: Option<PacketNumber>,
    handshake: Option<PacketNumber>,
    application_data: Option<PacketNumber>,
}

impl AcceptedAfterAck {
    fn of(&mut self, space: PacketNumberSpaceKind) -> &mut Option<PacketNumber> {
        match space {
            PacketNumberSpaceKind::Initial => &mut self.initial,
            PacketNumberSpaceKind::Handshake => &mut self.handshake,
            PacketNumberSpaceKind::ApplicationData => &mut self.application_data,
        }
    }

    fn get(&self, space: PacketNumberSpaceKind) -> Option<PacketNumber> {
        match space {
            PacketNumberSpaceKind::Initial => self.initial,
            PacketNumberSpaceKind::Handshake => self.handshake,
            PacketNumberSpaceKind::ApplicationData => self.application_data,
        }
    }
}

impl<I> Default for LinkPathEcnState<I> {
    fn default() -> Self {
        Self {
            outcome: EcnValidationOutcome::Unvalidated,
            hold: false,
            test: EcnTest::NotStarted,
            outstanding: MarkedPackets::default(),
            accepted_after_ack: AcceptedAfterAck::default(),
            late_elsewhere: MarkedPackets::default(),
        }
    }
}

/// What the ECN counts of an ACK frame that increases the largest
/// acknowledged packet number of a space come to in the space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EcnAckCounts {
    /// The increase over the space's base, or `None` without ECN counts.
    pub(crate) increase: Option<ReceivedEcnCounts>,
    /// Whether a count the frame reports exceeds the packets the space sent
    /// with that codepoint, or the CE count exceeds the packets it sent
    /// marked.
    pub(crate) exceeds_sent: bool,
    /// Whether any count the frame reports is lower than the corresponding
    /// count reported before in the space (RFC 9000 §13.4.2.1).
    pub(crate) decreased: bool,
}

/// The ECN counts `counts` of an ACK frame whose largest acknowledged
/// packet number is `largest`, in the space whose state `numbers` has not
/// taken the frame yet: `None` when the frame does not increase the
/// largest acknowledged packet number, and is not validated (RFC 9000
/// §13.4.2.1, MUST NOT fail); otherwise what they come to. Once a link path
/// checks them, counts that [can be counted](can_be_counted) become the base
/// for later counts even if validation failed
/// ([`on_ecn_counts`](PacketNumberSpaceState::on_ecn_counts)).
pub(crate) fn ack_counts(
    numbers: &PacketNumberSpaceState,
    largest: PacketNumber,
    counts: Option<ReceivedEcnCounts>,
) -> Option<EcnAckCounts> {
    if numbers
        .largest_acked()
        .is_some_and(|before| largest <= before)
    {
        return None;
    }
    Some(counts_since_base(numbers, counts))
}

/// A peer counts each packet number at most once (RFC 9000 §13.4.1).
/// Even remarking every packet cannot give a higher total.
pub(crate) fn can_be_counted(counts: ReceivedEcnCounts, next: PacketNumber) -> bool {
    counts
        .ect0
        .saturating_add(counts.ect1)
        .saturating_add(counts.ce)
        <= next.get()
}

/// By how much the CE count of `counts` exceeds the base of the space whose
/// state is `numbers`: `None` without counts, or for counts that fail a
/// validation. Unlike [`ack_counts`] this looks at any frame, and neither
/// validates it nor makes it the base of later ones.
pub(crate) fn ce_since_base(
    numbers: &PacketNumberSpaceState,
    counts: Option<ReceivedEcnCounts>,
) -> Option<u64> {
    let counts = counts_since_base(numbers, counts);
    if counts.exceeds_sent || counts.decreased {
        return None;
    }
    counts.increase.map(|increase| increase.ce)
}

fn counts_since_base(
    numbers: &PacketNumberSpaceState,
    counts: Option<ReceivedEcnCounts>,
) -> EcnAckCounts {
    let exceeds_sent = counts.is_some_and(|counts| {
        // a CE mark falls only on a packet sent marked
        let marked_sent = numbers.ect0_sent().saturating_add(numbers.ect1_sent());
        counts.ect0 > numbers.ect0_sent()
            || counts.ect1 > numbers.ect1_sent()
            || counts.ce > marked_sent
    });
    let previous = numbers.ecn_counts_reported();
    let decreased = counts.is_some_and(|counts| {
        counts.ect0 < previous.ect0 || counts.ect1 < previous.ect1 || counts.ce < previous.ce
    });
    EcnAckCounts {
        increase: counts.map(|counts| ReceivedEcnCounts {
            ect0: counts.ect0.saturating_sub(previous.ect0),
            ect1: counts.ect1.saturating_sub(previous.ect1),
            ce: counts.ce.saturating_sub(previous.ce),
        }),
        exceeds_sent,
        decreased,
    }
}

/// What an ACK frame that increases the largest acknowledged packet number
/// of a space says of ECN to the link path marking for the space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EcnAck {
    /// What its counts come to in the space.
    pub(crate) counts: EcnAckCounts,
    /// The packets of the link path the frame newly acknowledges that were
    /// sent with ECT(0), without those up to
    /// [`accepted_after_ack`](LinkPathEcnState::accepted_after_ack).
    pub(crate) newly_ect0: u64,
    /// Those that were sent with ECT(1), counted the same way.
    pub(crate) newly_ect1: u64,
    /// All the marked packets of the link path the frame newly acknowledges.
    pub(crate) newly_marked: u64,
    /// The [marked packets declared lost before](LinkPathEcnState::late_elsewhere)
    /// that the increase of the CE count can be of.
    pub(crate) late_elsewhere: u64,
}

impl<I: Copy> LinkPathEcnState<I> {
    /// Unvalidated, not holding, with no test started and nothing
    /// outstanding.
    pub fn new() -> Self {
        Self::default()
    }

    /// Where the validation stands.
    pub fn outcome(&self) -> EcnValidationOutcome {
        self.outcome
    }

    /// Whether the link path held at the start of its last datagram:
    /// another link path of its logical path had marked packets
    /// outstanding.
    pub fn hold(&self) -> bool {
        self.hold
    }

    /// The marked packets outstanding, in every packet number space.
    pub fn marked_outstanding(&self) -> u64 {
        self.outstanding.total()
    }

    /// Whether marked packets of `space` are outstanding: the link path is
    /// the one marking for the space, and the counts of an ACK frame of the
    /// space are its.
    pub fn marks_for(&self, space: PacketNumberSpaceKind) -> bool {
        self.outstanding.get(space) > 0
    }

    /// Whether the test of the current validation started: before, the link
    /// path sent no marked packet.
    pub(crate) fn started_marking(&self) -> bool {
        matches!(self.test, EcnTest::Started { .. })
    }

    /// The marking of a datagram that starts at `now`, on a link path whose
    /// RTT estimate is `rtt` and whose probe timeout without backoff is
    /// `pto`: Not-ECT unless it `may_mark`, being active over a link that
    /// may mark, and does not `hold` (another link path of its logical
    /// path has marked packets outstanding). A failed validation asks
    /// `policy` whether to validate again, and gives Not-ECT unless it
    /// does; then the test starts with the first marking asked for, and
    /// `policy` gives the marking.
    pub fn marking<P: EcnPolicy<I>>(
        &mut self,
        policy: &mut P,
        may_mark: bool,
        hold: bool,
        now: I,
        rtt: RttEstimate,
        pto: Duration,
    ) -> EcnMarking {
        self.hold = hold;
        if !may_mark || hold {
            return EcnMarking::NotEct;
        }
        if self.outcome == EcnValidationOutcome::Failed {
            if !policy.wants_revalidation(&self.context(now, rtt, pto)) {
                return EcnMarking::NotEct;
            }
            // Keep the base for revalidation. It includes counts from the
            // failed path except totals the peer could never have counted.
            self.outcome = EcnValidationOutcome::Unvalidated;
            self.test = EcnTest::NotStarted;
        }
        if matches!(self.test, EcnTest::NotStarted) {
            self.test = EcnTest::Started {
                at: now,
                marked: 0,
                acknowledged: false,
                lost: false,
            };
        }
        policy.marking(&self.context(now, rtt, pto))
    }

    /// What the policy decides from at `now`.
    fn context(&self, now: I, rtt: RttEstimate, pto: Duration) -> EcnContext<I> {
        let (started_at, marked_since_start) = match self.test {
            EcnTest::NotStarted => (now, 0),
            EcnTest::Started { at, marked, .. } => (at, marked),
        };
        EcnContext {
            now,
            outcome: self.outcome,
            marked_since_start,
            started_at,
            rtt,
            pto,
        }
    }

    /// A datagram marked `marking` was sealed with `packets` QUIC packets:
    /// a marked one's count toward the test.
    pub fn on_datagram_sealed(&mut self, marking: EcnMarking, packets: u64) {
        if marking == EcnMarking::NotEct {
            return;
        }
        if let EcnTest::Started { marked, .. } = &mut self.test {
            *marked = marked.saturating_add(packets);
        }
    }

    /// The link accepted a packet of `space` sent marked `marking`: a
    /// marked one is outstanding until it is acknowledged, declared lost,
    /// or its space is retired.
    pub fn on_accepted(&mut self, space: PacketNumberSpaceKind, marking: EcnMarking) {
        if marking != EcnMarking::NotEct {
            let outstanding = self.outstanding.of(space);
            *outstanding = outstanding.saturating_add(1);
        }
    }

    /// The link accepted the packet `number` of `space` after an ACK frame
    /// for it, or for a later one, was processed.
    pub(crate) fn on_accepted_after_ack(
        &mut self,
        space: PacketNumberSpaceKind,
        number: PacketNumber,
    ) {
        let largest = self.accepted_after_ack.of(space);
        *largest = (*largest).max(Some(number));
    }

    /// The largest packet number of `space` that the link accepted after an
    /// ACK frame for it, or for a later one, was processed. The validation
    /// expects no increase of the counts for a packet up to it. Older ones
    /// that this passes over with it only make the validation more lenient.
    pub(crate) fn accepted_after_ack(&self, space: PacketNumberSpaceKind) -> Option<PacketNumber> {
        self.accepted_after_ack.get(space)
    }

    /// An ACK frame of `space` acknowledged `packets` marked packets that had
    /// been declared lost, of other link paths, or of this one when its
    /// congestion control heard of their CE marks already. `ce` is by how much
    /// the CE count of the frame exceeds the base, if that is known: the marks
    /// of all these packets so far are among those.
    pub(crate) fn on_late_elsewhere(
        &mut self,
        space: PacketNumberSpaceKind,
        packets: u64,
        ce: Option<u64>,
    ) {
        let late = self.late_elsewhere.of(space);
        let all = late.saturating_add(packets);
        *late = ce.map_or(all, |ce| all.min(ce).max(*late));
    }

    /// How many of the marked packets that
    /// [`on_late_elsewhere`](Self::on_late_elsewhere) was told of in `space`
    /// can have met a CE mark, since the base of the counts last changed: an
    /// increase of the CE count by them is not counted.
    pub(crate) fn late_elsewhere(&self, space: PacketNumberSpaceKind) -> u64 {
        self.late_elsewhere.get(space)
    }

    /// The counts of an ACK frame of `space` are the base of later ones: what
    /// packets acknowledged late added is in it.
    pub(crate) fn on_counts_taken(&mut self, space: PacketNumberSpaceKind) {
        *self.late_elsewhere.of(space) = 0;
    }

    /// Validate `ack`, an ACK frame of a space this link path marks for, as
    /// the [module documentation](self) says; an increase of the CE count
    /// is then a congestion event of `controller`, with the time that stands
    /// for the send of the largest acknowledged packet, `largest_sent_at`,
    /// and `context`, unless the validation failed. A link path whose
    /// validation failed looks at nothing.
    pub(crate) fn on_ack<C: CongestionController<I>>(
        &mut self,
        ack: &EcnAck,
        controller: &mut C,
        largest_sent_at: I,
        context: &CongestionContext<I>,
    ) {
        if self.outcome == EcnValidationOutcome::Failed {
            return;
        }
        let newly = ack.newly_ect0.saturating_add(ack.newly_ect1);
        let Some(increase) = ack.counts.increase else {
            if ack.newly_marked > 0 {
                self.outcome = EcnValidationOutcome::Failed;
            }
            return;
        };
        let failed = ack.counts.exceeds_sent
            || ack.counts.decreased
            || ack.newly_ect0 > increase.ect0.saturating_add(increase.ce)
            || ack.newly_ect1 > increase.ect1.saturating_add(increase.ce)
            || (self.outcome == EcnValidationOutcome::Unvalidated
                && newly > 0
                && increase.ect0 == 0
                && increase.ect1 == 0);
        if failed {
            self.outcome = EcnValidationOutcome::Failed;
            return;
        }
        if newly > 0 {
            self.outcome = EcnValidationOutcome::Capable;
        }
        let ce = increase.ce.saturating_sub(ack.late_elsewhere);
        if ce > 0 {
            controller.on_ce(ce, largest_sent_at, context);
        }
    }

    /// `marked` marked packets of `space` were newly acknowledged: they are
    /// no longer outstanding, and the test saw one acknowledged.
    pub fn on_acknowledged(&mut self, space: PacketNumberSpaceKind, marked: u64) {
        if marked == 0 {
            return;
        }
        let outstanding = self.outstanding.of(space);
        *outstanding = outstanding.saturating_sub(marked);
        if let EcnTest::Started { acknowledged, .. } = &mut self.test {
            *acknowledged = true;
        }
    }

    /// A marked packet was acknowledged before the link reported its send. It
    /// was never outstanding, but the test saw one acknowledged.
    pub(crate) fn on_acknowledged_before_accepted(&mut self) {
        if let EcnTest::Started { acknowledged, .. } = &mut self.test {
            *acknowledged = true;
        }
    }

    /// `marked` marked packets of `space` were declared lost: they are no
    /// longer outstanding, and an unvalidated link path fails once every
    /// marked packet since its test started is lost.
    pub fn on_lost(&mut self, space: PacketNumberSpaceKind, marked: u64) {
        if marked == 0 {
            return;
        }
        let outstanding = self.outstanding.of(space);
        *outstanding = outstanding.saturating_sub(marked);
        let EcnTest::Started {
            acknowledged, lost, ..
        } = &mut self.test
        else {
            return;
        };
        *lost = true;
        if self.outcome == EcnValidationOutcome::Unvalidated
            && !*acknowledged
            && self.outstanding.total() == 0
        {
            self.outcome = EcnValidationOutcome::Failed;
        }
    }

    /// The space `space` was retired: its packets left without a signal,
    /// and none of it is outstanding.
    pub fn on_space_retired(&mut self, space: PacketNumberSpaceKind) {
        *self.outstanding.of(space) = 0;
    }

    /// The server rejected 0-RTT: the marked packets of the Application
    /// Data space outstanding, all 0-RTT packets then, left without a
    /// signal, and the test hears of nothing.
    pub fn on_zero_rtt_rejected(&mut self) {
        *self.outstanding.of(PacketNumberSpaceKind::ApplicationData) = 0;
    }

    /// `marked` marked packets of `space` left without being acknowledged or
    /// declared lost: their link path ended after this layer moved away from
    /// it, or they were not ack-eliciting and loss detection forgot them. They
    /// are no longer outstanding, and the test hears of nothing.
    pub(crate) fn on_left_without_signal(&mut self, space: PacketNumberSpaceKind, marked: u64) {
        let outstanding = self.outstanding.of(space);
        *outstanding = outstanding.saturating_sub(marked);
    }
}

mod number {
    use super::Numbered;

    #[derive(Numbered)]
    pub struct LinkPathEcnState;
}

impl<I> Numbered for LinkPathEcnState<I> {
    type Number = <number::LinkPathEcnState as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<O, L, T, Parts> driver_component::Build<O, L, kind::Recovery<T, Parts>>
    for LinkPathEcnState<InstantOf<T>>
where
    O: driver_component::Part<L>,
    L: driver_component::PartList<L>,
    T: ConnectionChoices,
    Parts: LogicalPathKeys + 'static,
{
    fn build<P: Pos>(
        _: &mut kind::RecoveryBuildStart<T::Link>,
        _: &O::Args,
        _: &driver_component::ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        Self::new()
    }
}

#[nitori_driver::export_needs(export)]
impl<O, L, T, Parts> driver_component::Component<O, L, kind::Recovery<T, Parts>>
    for LinkPathEcnState<InstantOf<T>>
where
    O: driver_component::Part<L>,
    L: driver_component::PartList<L>,
    T: ConnectionChoices,
    Parts: LogicalPathKeys + 'static,
{
}

#[cfg(test)]
mod tests;
