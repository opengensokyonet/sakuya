use super::*;
use core::time::Duration;

type State = LossDetectionState<Duration, (), u32>;

fn pn(value: u64) -> PacketNumber {
    PacketNumber::new(value).unwrap()
}

fn ms(value: u64) -> Duration {
    Duration::from_millis(value)
}

fn threshold() -> PacketThreshold {
    PacketThreshold::RECOMMENDED
}

fn charge(bytes: usize) -> Option<InFlightCharge<()>> {
    Some(InFlightCharge {
        bytes,
        app_limited: false,
        path_challenge_past_window: false,
        sent_state: (),
    })
}

/// Packets 0.. sent at 0, 10, 20 ... ms, all ack-eliciting.
fn state_with(count: u64) -> State {
    let mut state = State::new();
    for n in 0..count {
        state.accept(pn(n), ms(n * 10), true, false, charge(1200));
    }
    state
}

fn numbers<'a>(iter: impl Iterator<Item = &'a Outstanding<Duration, ()>>) -> Vec<u64> {
    iter.map(|p| p.number.get()).collect()
}

fn drained(batch: impl Iterator<Item = Outstanding<Duration, ()>>) -> Vec<u64> {
    batch.map(|p| p.number.get()).collect()
}

/// Send the packets `numbers` at their number in ms, declare them all lost
/// as one batch, keep every one and finish the batch with `loss`.
fn lose(state: &mut State, numbers: &[u64], loss: u32, retain_until: u64) {
    for &n in numbers {
        state.accept(pn(n), ms(n), true, false, charge(1200));
    }
    let mut batch = state.take_all();
    while let Some(packet) = batch.next() {
        batch.keep(packet.number, packet.sent_at, 1200);
    }
    batch.finish(loss, ms(retain_until));
}

fn kept(state: &State) -> Vec<(u64, u64, u32)> {
    state
        .declared_lost()
        .map(|p| {
            let retain_until = u64::try_from(p.retain_until.as_millis()).unwrap();
            (p.number.get(), retain_until, *p.loss)
        })
        .collect()
}

#[test]
fn accepted_packets_get_consecutive_sequence_numbers() {
    let mut state = State::new();
    // the packet numbers skip, the sequence numbers do not
    state.accept(pn(2), ms(0), true, false, charge(1200));
    state.accept(pn(5), ms(1), false, false, None);
    state.accept(pn(9), ms(2), true, false, charge(1200));
    let seqs: Vec<_> = state.outstanding().map(|p| p.seq).collect();
    assert_eq!(seqs, [0, 1, 2]);
    assert_eq!(numbers(state.outstanding()), [2, 5, 9]);
    assert_eq!(state.outstanding().len(), 3);
}

#[test]
fn ack_eliciting_packets_are_counted_and_the_last_send_time_kept() {
    let mut state = State::new();
    assert!(!state.has_ack_eliciting_outstanding());
    assert_eq!(state.last_ack_eliciting_sent_at(), None);
    state.accept(pn(0), ms(5), false, false, None);
    assert!(!state.has_ack_eliciting_outstanding());
    assert_eq!(state.last_ack_eliciting_sent_at(), None);
    state.accept(pn(1), ms(6), true, false, charge(100));
    state.accept(pn(2), ms(7), false, false, None);
    assert!(state.has_ack_eliciting_outstanding());
    assert_eq!(state.last_ack_eliciting_sent_at(), Some(ms(6)));
}

/// Two links may report in another order than they accepted.
#[test]
fn a_packet_accepted_before_the_previous_one_does_not_lower_the_last_send_time() {
    let mut state = State::new();
    state.accept(pn(3), ms(6), true, false, charge(1200));
    state.accept(pn(1), ms(4), true, false, charge(1200));
    assert_eq!(state.last_ack_eliciting_sent_at(), Some(ms(6)));
    let mut lost = state.detect_lost(ms(14), pn(4), ms(9), threshold());
    assert_eq!(lost.next().map(|packet| packet.number), Some(pn(1)));
    assert!(lost.next().is_none());
    drop(lost);
    assert_eq!(state.loss_time(), Some(ms(15)));
}

#[test]
fn the_last_ack_eliciting_send_time_outlives_the_packet() {
    let mut state = state_with(1);
    drained(state.take_acknowledged(&(pn(0)..=pn(0))));
    assert!(!state.has_ack_eliciting_outstanding());
    assert_eq!(state.last_ack_eliciting_sent_at(), Some(ms(0)));
}

#[test]
fn acknowledging_a_range_takes_those_packets_oldest_first() {
    let mut state = state_with(6);
    let taken = drained(state.take_acknowledged(&(pn(1)..=pn(3))));
    assert_eq!(taken, [1, 2, 3]);
    assert_eq!(numbers(state.outstanding()), [0, 4, 5]);
}

#[test]
fn acknowledging_a_range_without_packets_takes_nothing() {
    let mut state = state_with(3);
    assert!(drained(state.take_acknowledged(&(pn(10)..=pn(12)))).is_empty());
    assert!(drained(state.take_acknowledged(&(pn(5)..=pn(4)))).is_empty());
    assert_eq!(state.largest_acked_seq(), None);
    assert_eq!(state.outstanding().len(), 3);
}

#[test]
fn acknowledging_records_the_largest_acknowledged_sequence_number() {
    let mut state = state_with(6);
    assert_eq!(state.largest_acked_seq(), None);
    drained(state.take_acknowledged(&(pn(3)..=pn(4))));
    assert_eq!(state.largest_acked_seq(), Some(4));
    // a lower acknowledgment does not lower it
    drained(state.take_acknowledged(&(pn(0)..=pn(1))));
    assert_eq!(state.largest_acked_seq(), Some(4));
}

#[test]
fn acknowledging_lowers_the_ack_eliciting_count() {
    let mut state = State::new();
    state.accept(pn(0), ms(0), true, false, charge(1));
    state.accept(pn(1), ms(1), false, false, None);
    state.accept(pn(2), ms(2), true, false, charge(1));
    drained(state.take_acknowledged(&(pn(0)..=pn(1))));
    assert!(state.has_ack_eliciting_outstanding());
    drained(state.take_acknowledged(&(pn(2)..=pn(2))));
    assert!(!state.has_ack_eliciting_outstanding());
}

#[test]
fn a_packet_is_lost_after_a_packet_three_later_was_acknowledged() {
    let mut state = state_with(5);
    drained(state.take_acknowledged(&(pn(3)..=pn(3))));
    // sequence 3 acknowledged: sequence 0 is three behind, 1 is two behind
    let lost = drained(state.detect_lost(ms(40), pn(3), ms(1000), threshold()));
    assert_eq!(lost, [0]);
    assert_eq!(numbers(state.outstanding()), [1, 2, 4]);
}

#[test]
fn the_packet_threshold_counts_sequence_numbers_not_packet_numbers() {
    let mut state = State::new();
    // packet numbers 0, 10, 11, 12: the gap of numbers does not count
    for (n, at) in [(0, 0), (10, 1), (11, 2), (12, 3)] {
        state.accept(pn(n), ms(at), true, false, charge(1));
    }
    drained(state.take_acknowledged(&(pn(12)..=pn(12))));
    // seq 3 acknowledged; seq 0 is lost, seq 1 is only two behind
    let lost = drained(state.detect_lost(ms(4), pn(12), ms(1000), threshold()));
    assert_eq!(lost, [0]);
}

#[test]
fn a_packet_is_lost_after_the_loss_delay() {
    let mut state = state_with(3);
    drained(state.take_acknowledged(&(pn(2)..=pn(2))));
    // packet 0 was sent at 0, packet 1 at 10; delay 30 at now = 30
    let lost = drained(state.detect_lost(ms(30), pn(2), ms(30), threshold()));
    assert_eq!(lost, [0]);
    assert_eq!(numbers(state.outstanding()), [1]);
}

#[test]
fn a_packet_is_not_lost_before_the_loss_delay_ends() {
    let mut state = state_with(3);
    drained(state.take_acknowledged(&(pn(2)..=pn(2))));
    let lost = drained(state.detect_lost(ms(29), pn(2), ms(30), threshold()));
    assert!(lost.is_empty());
    assert_eq!(numbers(state.outstanding()), [0, 1]);
}

#[test]
fn a_maximum_loss_delay_keeps_the_outstanding_packet_until_a_future_deadline() {
    let mut state = state_with(3);
    drained(state.take_acknowledged(&(pn(2)..=pn(2))));
    drained(state.take_acknowledged(&(pn(0)..=pn(0))));
    // Packet 1 was sent at 10 ms, so adding Duration::MAX would overflow.
    let lost = drained(state.detect_lost(ms(30), pn(2), Duration::MAX, threshold()));
    assert!(lost.is_empty());
    assert_eq!(numbers(state.outstanding()), [1]);
    assert!(state.loss_time().is_some_and(|at| at > ms(30)));
}

#[test]
fn only_packets_below_the_largest_acknowledged_number_can_be_lost() {
    let mut state = state_with(4);
    // packets 2 and 3 are old enough but not below the largest acknowledged 2
    let lost = drained(state.detect_lost(ms(1000), pn(2), ms(1), threshold()));
    assert_eq!(lost, [0, 1]);
    assert_eq!(numbers(state.outstanding()), [2, 3]);
}

#[test]
fn the_loss_time_is_the_first_remaining_eligible_packets_deadline() {
    let mut state = state_with(4);
    // eligible: packets below 3, i.e. 0, 1, 2; delay 25 at now 25 loses only 0
    let lost = drained(state.detect_lost(ms(25), pn(3), ms(25), threshold()));
    assert_eq!(lost, [0]);
    assert_eq!(state.loss_time(), Some(ms(35)));
}

#[test]
fn no_remaining_eligible_packet_leaves_no_loss_time() {
    let mut state = state_with(4);
    let lost = drained(state.detect_lost(ms(0), pn(0), ms(25), threshold()));
    assert!(lost.is_empty());
    assert_eq!(state.loss_time(), None);
}

#[test]
fn detecting_again_recomputes_the_loss_time_from_nothing() {
    let mut state = state_with(3);
    drained(state.detect_lost(ms(0), pn(2), ms(25), threshold()));
    assert_eq!(state.loss_time(), Some(ms(25)));
    // nothing eligible any more
    drained(state.detect_lost(ms(0), pn(0), ms(25), threshold()));
    assert_eq!(state.loss_time(), None);
}

#[test]
fn losses_lower_the_ack_eliciting_count() {
    let mut state = State::new();
    state.accept(pn(0), ms(0), true, false, charge(1));
    state.accept(pn(1), ms(1), false, false, None);
    state.accept(pn(2), ms(2), false, false, None);
    let lost = drained(state.detect_lost(ms(100), pn(2), ms(10), threshold()));
    assert_eq!(lost, [0, 1]);
    assert!(!state.has_ack_eliciting_outstanding());
}

#[test]
fn taking_all_empties_the_state_and_clears_the_loss_time() {
    let mut state = state_with(3);
    drained(state.detect_lost(ms(0), pn(2), ms(25), threshold()));
    assert!(state.loss_time().is_some());
    let all = drained(state.take_all());
    assert_eq!(all, [0, 1, 2]);
    assert_eq!(state.outstanding().len(), 0);
    assert_eq!(state.loss_time(), None);
    assert!(!state.has_ack_eliciting_outstanding());
}

#[test]
fn sequence_numbers_continue_after_packets_were_taken() {
    let mut state = state_with(2);
    drained(state.take_all());
    state.accept(pn(2), ms(50), true, false, charge(1));
    assert_eq!(state.outstanding().next().unwrap().seq, 2);
}

#[test]
fn a_kept_lost_packet_is_handed_back_by_a_late_acknowledgment() {
    let mut state = State::new();
    lose(&mut state, &[1, 2], 7, 100);
    lose(&mut state, &[5], 8, 100);
    let back: Vec<_> = state
        .take_spuriously_lost(&(pn(2)..=pn(5)))
        .map(|p| (p.number.get(), p.loss))
        .collect();
    assert_eq!(back, [(2, 7), (5, 8)]);
    // taken once only
    assert_eq!(state.take_spuriously_lost(&(pn(0)..=pn(9))).count(), 1);
}

#[test]
fn late_acknowledgments_come_back_once_for_each_batch() {
    let mut state = State::new();
    lose(&mut state, &[1, 2, 3], 7, 100);
    lose(&mut state, &[5, 6], 8, 100);
    // the ranges of an ACK frame, largest first: one spans two batches
    let back: Vec<_> = state
        .take_spuriously_lost_batches(&[pn(6)..=pn(6), pn(2)..=pn(5)])
        .into_iter()
        .map(|(loss, packets)| {
            let sent: Vec<_> = packets.iter().map(|p| p.sent_at).collect();
            (loss, sent)
        })
        .collect();
    assert_eq!(back, [(7, vec![ms(2), ms(3)]), (8, vec![ms(5), ms(6)])]);
    // taken once only; 1 is still kept
    assert!(
        state
            .take_spuriously_lost_batches(&[pn(0)..=pn(9)])
            .iter()
            .all(|(loss, packets)| *loss == 7 && packets.len() == 1)
    );
    assert_eq!(kept(&state), []);
}

#[test]
fn a_range_without_kept_packets_hands_back_nothing() {
    let mut state = State::new();
    lose(&mut state, &[1], 7, 100);
    assert_eq!(state.take_spuriously_lost(&(pn(3)..=pn(4))).count(), 0);
    assert_eq!(state.take_spuriously_lost(&(pn(5)..=pn(4))).count(), 0);
}

#[test]
fn kept_lost_packets_are_discarded_when_their_batchs_retention_ends() {
    let mut state = State::new();
    lose(&mut state, &[1], 7, 50);
    lose(&mut state, &[2], 8, 100);
    state.discard_expired(ms(49));
    assert_eq!(kept(&state), [(1, 50, 7), (2, 100, 8)]);
    state.discard_expired(ms(50));
    assert_eq!(kept(&state), [(2, 100, 8)]);
}

/// A batch added after the retention was looked at can end sooner than those
/// before it.
#[test]
fn a_later_batch_kept_for_less_time_is_discarded_first() {
    let mut state = State::new();
    lose(&mut state, &[1], 7, 100);
    assert_eq!(state.expiry_lower_bound, Some(ms(100)));
    state.discard_expired(ms(10));
    lose(&mut state, &[2], 8, 50);
    assert_eq!(state.expiry_lower_bound, Some(ms(50)));
    state.discard_expired(ms(50));
    assert_eq!(kept(&state), [(1, 100, 7)]);
    state.discard_expired(ms(99));
    assert_eq!(kept(&state), [(1, 100, 7)]);
    state.discard_expired(ms(100));
    assert_eq!(kept(&state), []);
}

/// Of the ranges of an ACK frame, one that holds no kept packet does not hide
/// one that does.
#[test]
fn ranges_between_the_kept_packets_hand_back_nothing_and_leave_them_kept() {
    let mut state = State::new();
    lose(&mut state, &[3, 5, 9], 7, 100);
    let ranges = |ranges: &[(u64, u64)]| -> Vec<_> {
        ranges
            .iter()
            .map(|&(start, end)| pn(start)..=pn(end))
            .collect()
    };
    let missed = ranges(&[(10, 12), (6, 8), (4, 4), (0, 2)]);
    assert_eq!(state.take_spuriously_lost_batches(&missed), []);
    assert_eq!(kept(&state).len(), 3);
    let taken = state.take_spuriously_lost_batches(&ranges(&[(6, 8), (5, 5), (0, 2)]));
    assert_eq!(taken.len(), 1);
    assert_eq!(taken[0].1.len(), 1);
    assert_eq!(kept(&state).len(), 2);
}

#[test]
fn packets_are_kept_as_they_are_handed_out() {
    let mut state = state_with(4);
    let mut batch = state.take_all();
    let first = batch.next().unwrap();
    batch.keep(first.number, first.sent_at, 1200);
    // the second leaves without being kept
    batch.next().unwrap();
    let third = batch.next().unwrap();
    batch.keep(third.number, third.sent_at, 1200);
    batch.finish(9, ms(100));
    assert_eq!(kept(&state), [(0, 100, 9), (2, 100, 9)]);
}

#[test]
fn the_packets_of_a_batch_can_be_looked_at_before_they_are_handed_out() {
    let mut state = state_with(3);
    let mut batch = state.detect_lost(ms(100), pn(2), ms(10), threshold());
    assert_eq!(numbers(batch.packets()), [0, 1]);
    assert_eq!(batch.next().unwrap().number.get(), 0);
    assert_eq!(numbers(batch.packets()), [1]);
}

#[test]
fn next_if_hands_out_while_the_test_holds() {
    let mut state = state_with(3);
    let mut batch = state.take_all();
    let below_two = |p: &Outstanding<Duration, ()>| p.number < pn(2);
    assert_eq!(batch.next_if(below_two).unwrap().number.get(), 0);
    assert_eq!(batch.next_if(below_two).unwrap().number.get(), 1);
    assert!(batch.next_if(below_two).is_none());
    assert_eq!(drained(batch), [2]);
}

#[test]
fn packets_not_handed_out_leave_with_the_batch() {
    let mut state = state_with(3);
    {
        let mut batch = state.detect_lost(ms(100), pn(2), ms(10), threshold());
        batch.next().unwrap();
    }
    assert_eq!(numbers(state.outstanding()), [2]);
}

#[test]
fn a_batch_dropped_without_finishing_keeps_nothing() {
    let mut state = state_with(2);
    {
        let mut batch = state.take_all();
        let packet = batch.next().unwrap();
        batch.keep(packet.number, packet.sent_at, 1200);
    }
    assert!(kept(&state).is_empty());
}

#[test]
fn a_batch_without_kept_packets_stores_no_value() {
    let mut state = state_with(2);
    drained(state.take_all());
    lose(&mut state, &[5], 7, 100);
    assert_eq!(kept(&state), [(5, 100, 7)]);
}

#[test]
fn take_spuriously_lost_batches_matches_reference_across_range_shapes() {
    let kept_numbers: &[u64] = &[1, 3, 4, 7, 8, 12, 15, 20];
    let cases: &[&[(u64, u64)]] = &[
        &[],
        &[(5, 4)],
        &[(25, 30), (15, 15), (7, 9), (2, 4)],
        &[(2, 4), (7, 9), (15, 15), (25, 30)],
        &[(10, 8), (3, 10), (1, 2), (14, 16), (12, 12)],
        &[(0, 0), (5, 6), (9, 11), (13, 14), (16, 19), (21, 30)],
    ];

    for case in cases {
        let ranges: Vec<_> = case.iter().map(|&(s, e)| pn(s)..=pn(e)).collect();

        let mut actual_state = State::new();
        lose(&mut actual_state, &[1, 3, 4], 7, 100);
        lose(&mut actual_state, &[7, 8, 12], 8, 200);
        lose(&mut actual_state, &[15, 20], 9, 300);

        let actual: Vec<(u32, Vec<Duration>)> = actual_state
            .take_spuriously_lost_batches(&ranges)
            .into_iter()
            .map(|(loss, packets)| (loss, packets.into_iter().map(|p| p.sent_at).collect()))
            .collect();

        // Reference expectation using linear containment.
        let batches = [
            (7u32, &[1u64, 3, 4][..]),
            (8u32, &[7u64, 8, 12][..]),
            (9u32, &[15u64, 20][..]),
        ];
        let mut expected = Vec::new();
        let mut expected_remaining = Vec::new();
        for &(loss, nums) in &batches {
            let mut hit = Vec::new();
            for &n in nums {
                if ranges.iter().any(|r| r.contains(&pn(n))) {
                    hit.push(ms(n));
                } else {
                    expected_remaining.push(n);
                }
            }
            if !hit.is_empty() {
                expected.push((loss, hit));
            }
        }

        assert_eq!(actual, expected, "case {case:?}");
        let remaining: Vec<_> = actual_state
            .declared_lost()
            .map(|p| p.number.get())
            .collect();
        assert_eq!(remaining, expected_remaining, "remaining for {case:?}");
        assert!(kept_numbers.len() >= remaining.len());
    }
}

/// Accept the packet `number` at its number in ms, and forget what is beyond
/// the limit, as the sender does. Returns the number and the bytes in flight
/// of the packet forgotten.
fn accept_and_forget(
    state: &mut State,
    number: u64,
    ack_eliciting: bool,
    in_flight: Option<InFlightCharge<()>>,
) -> Option<(u64, Option<usize>)> {
    state.accept(pn(number), ms(number), ack_eliciting, false, in_flight);
    let forgotten = state.forget_excess_non_ack_eliciting();
    assert_eq!(
        state.forget_excess_non_ack_eliciting(),
        None,
        "one is enough"
    );
    forgotten.map(|p| (p.number.get(), p.in_flight.map(|charge| charge.bytes)))
}

const LIMIT: u64 = MAX_NON_ACK_ELICITING_OUTSTANDING as u64;

#[test]
fn packets_beyond_the_limit_are_forgotten_oldest_first() {
    let mut state = State::new();
    for n in 0..LIMIT {
        assert_eq!(accept_and_forget(&mut state, n, false, None), None);
    }
    for n in 0..3 {
        let forgotten = accept_and_forget(&mut state, LIMIT + n, false, None);
        assert_eq!(forgotten, Some((n, None)));
    }
    let expected: Vec<_> = (3..LIMIT + 3).collect();
    assert_eq!(numbers(state.outstanding()), expected);
    let seqs: Vec<_> = state.outstanding().map(|p| p.seq).collect();
    assert_eq!(seqs, expected, "a sequence number stays used");
    assert_eq!(state.largest_acked_seq(), None, "nothing is acknowledged");
}

#[test]
fn ack_eliciting_packets_are_not_forgotten() {
    let mut state = State::new();
    assert_eq!(accept_and_forget(&mut state, 0, true, charge(1200)), None);
    // ACK frames with padding, which count in flight
    for n in 1..=LIMIT {
        assert_eq!(accept_and_forget(&mut state, n, false, charge(30)), None);
    }
    let eliciting = accept_and_forget(&mut state, LIMIT + 1, true, charge(1200));
    assert_eq!(eliciting, None);
    let forgotten = accept_and_forget(&mut state, LIMIT + 2, false, None);
    assert_eq!(forgotten, Some((1, Some(30))), "with what it counts");
    assert_eq!(numbers(state.outstanding())[..2], [0, 2]);
    assert!(state.has_ack_eliciting_outstanding());
}

#[test]
fn packets_acknowledged_or_lost_leave_room_under_the_limit() {
    let mut state = State::new();
    for n in 0..LIMIT {
        accept_and_forget(&mut state, n, false, None);
    }
    let acknowledged = pn(LIMIT - 1);
    drained(state.take_acknowledged(&(acknowledged..=acknowledged)));
    assert_eq!(accept_and_forget(&mut state, LIMIT, false, None), None);
    let forgotten = accept_and_forget(&mut state, LIMIT + 1, false, None);
    assert_eq!(forgotten, Some((0, None)));

    // the packets below the acknowledged one are lost
    drained(state.detect_lost(ms(10 * LIMIT), acknowledged, ms(1), threshold()));
    assert_eq!(numbers(state.outstanding()), [LIMIT, LIMIT + 1]);
    for n in LIMIT + 2..2 * LIMIT {
        assert_eq!(accept_and_forget(&mut state, n, false, None), None);
    }
    let forgotten = accept_and_forget(&mut state, 2 * LIMIT, false, None);
    assert_eq!(forgotten, Some((LIMIT, None)));
}

std::thread_local! {
    static COMPARISONS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// An instant whose comparisons are counted.
#[derive(Clone, Copy, Debug)]
struct Counted(Duration);

impl PartialEq for Counted {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for Counted {}

impl PartialOrd for Counted {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Counted {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        COMPARISONS.set(COMPARISONS.get() + 1);
        self.0.cmp(&other.0)
    }
}

impl Add<Duration> for Counted {
    type Output = Self;

    fn add(self, by: Duration) -> Self {
        Self(self.0 + by)
    }
}

/// Before a retention ends, a check compares one instant, however many
/// batches are kept; so it is again once the first of them has gone.
#[test]
fn checks_before_a_retention_ends_do_not_look_at_every_batch() {
    let mut state = LossDetectionState::<Counted, (), ()>::new();
    for n in 0..1_000 {
        state.accept(pn(n), Counted(ms(n)), true, false, charge(1200));
        let mut batch = state.take_all();
        let packet = batch.next().unwrap();
        batch.keep(packet.number, packet.sent_at, 1200);
        batch.finish((), Counted(ms(2_000 + n)));
    }
    for (now, left) in [(1_999, 1_000), (2_000, 999)] {
        state.discard_expired(Counted(ms(now)));
        assert_eq!(state.declared_lost().count(), left);
        COMPARISONS.set(0);
        for _ in 0..100 {
            state.discard_expired(Counted(ms(now)));
        }
        assert_eq!(COMPARISONS.get(), 100, "at {now} ms");
    }
}

/// A packet the link took after three with larger numbers is acknowledged and
/// declared lost by its own number and send time.
#[test]
fn a_packet_accepted_late_takes_its_place_among_the_later_ones() {
    let held_beside = || {
        let mut state = State::new();
        for n in 11..=13 {
            state.accept(pn(n), ms(n), true, false, charge(1200));
        }
        state.accept(pn(10), ms(20), true, false, charge(1200));
        state
    };
    let mut state = held_beside();
    assert_eq!(numbers(state.outstanding()), [10, 11, 12, 13]);
    assert_eq!(drained(state.take_acknowledged(&(pn(10)..=pn(10)))), [10]);

    let mut state = held_beside();
    assert_eq!(
        drained(state.take_acknowledged(&(pn(12)..=pn(13)))),
        [12, 13]
    );
    // sent earlier, 11 is lost while 10 is not yet
    let lost = state.detect_lost(ms(21), pn(13), ms(10), threshold());
    assert_eq!(drained(lost), [11]);
    assert_eq!(state.loss_time(), Some(ms(30)));
    assert_eq!(numbers(state.outstanding()), [10]);
    assert!(state.has_ack_eliciting_outstanding());
    let lost = state.detect_lost(ms(30), pn(13), ms(10), threshold());
    assert_eq!(drained(lost), [10]);
    assert!(!state.has_ack_eliciting_outstanding());
}

/// What the state should hold, kept as plain lists and searched whole.
#[derive(Default)]
struct Reference {
    /// Number, sequence number and send time.
    outstanding: Vec<(u64, u64, u64)>,
    accepted: u64,
    largest_acked: Option<u64>,
    largest_acked_seq: Option<u64>,
    /// Number, and the batch's value and retention.
    kept: Vec<(u64, u32, u64)>,
}

impl Reference {
    fn accept(&mut self, number: u64, at: u64) {
        self.outstanding.push((number, self.accepted, at));
        self.outstanding.sort_unstable();
        self.accepted += 1;
    }

    fn acknowledge(&mut self, range: &RangeInclusive<u64>) -> Vec<u64> {
        let (taken, left): (Vec<_>, Vec<_>) = self
            .outstanding
            .drain(..)
            .partition(|(number, ..)| range.contains(number));
        self.outstanding = left;
        self.largest_acked = self.largest_acked.max(Some(*range.end()));
        self.largest_acked_seq = self
            .largest_acked_seq
            .max(taken.iter().map(|(_, seq, _)| *seq).max());
        taken.into_iter().map(|(number, ..)| number).collect()
    }

    /// The lost packets and the loss time.
    fn detect(&mut self, now: u64, delay: u64) -> (Vec<u64>, Option<u64>) {
        let largest = self.largest_acked.unwrap_or(0);
        let acked = self.largest_acked_seq;
        let (lost, left): (Vec<_>, Vec<_>) =
            self.outstanding.drain(..).partition(|(number, seq, at)| {
                *number < largest
                    && (at + delay <= now || acked.is_some_and(|acked| acked >= seq + 3))
            });
        self.outstanding = left;
        let loss_time = self
            .outstanding
            .iter()
            .filter(|(number, ..)| *number < largest)
            .map(|(.., at)| at + delay)
            .min();
        (
            lost.into_iter().map(|(number, ..)| number).collect(),
            loss_time,
        )
    }

    fn spurious(&mut self, range: &RangeInclusive<u64>) -> Vec<(u32, usize)> {
        let (taken, left): (Vec<_>, Vec<_>) = self
            .kept
            .drain(..)
            .partition(|(number, ..)| range.contains(number));
        self.kept = left;
        let mut batches = std::collections::BTreeMap::new();
        for (_, loss, _) in taken {
            *batches.entry(loss).or_insert(0) += 1;
        }
        batches.into_iter().collect()
    }
}

/// The link holds some packets while later ones go out: after every step the
/// state holds what a search of plain lists finds.
#[test]
fn packets_accepted_late_match_a_search_of_everything() {
    let mut late_accepts = 0;
    for seed in 0..400u64 {
        let mut random = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut below = |bound: u64| {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            random % bound
        };
        let mut state = State::new();
        let mut reference = Reference::default();
        let (mut next, mut held) = (0, Vec::new());
        for now in 0..120 {
            match below(8) {
                0 => {
                    held.push(next);
                    next += 1;
                }
                1 if !held.is_empty() => {
                    let number = held.remove(0);
                    late_accepts += u32::from(number + 1 < next);
                    state.accept(pn(number), ms(now), true, false, charge(1200));
                    reference.accept(number, now);
                }
                2..=5 => {
                    state.accept(pn(next), ms(now), true, false, charge(1200));
                    reference.accept(next, now);
                    next += 1;
                }
                _ if next > 0 => {
                    let start = below(next);
                    let range = start..=(start + below(4)).min(next - 1);
                    let packets = pn(*range.start())..=pn(*range.end());
                    state.discard_expired(ms(now));
                    reference.kept.retain(|(.., until)| *until > now);
                    assert_eq!(
                        drained(state.take_acknowledged(&packets)),
                        reference.acknowledge(&range),
                        "seed {seed} at {now}"
                    );
                    let mut spurious: Vec<_> = state
                        .take_spuriously_lost_batches(&[packets])
                        .into_iter()
                        .map(|(loss, packets)| (loss, packets.len()))
                        .collect();
                    spurious.sort_unstable();
                    assert_eq!(spurious, reference.spurious(&range), "seed {seed} at {now}");
                    let largest = pn(reference.largest_acked.unwrap());
                    let mut batch = state.detect_lost(ms(now), largest, ms(9), threshold());
                    let mut lost = Vec::new();
                    while let Some(packet) = batch.next() {
                        batch.keep(packet.number, packet.sent_at, 1200);
                        lost.push(packet.number.get());
                    }
                    let (loss, until) = (u32::try_from(now).unwrap(), now + 5 + below(20));
                    batch.finish(loss, ms(until));
                    let (expected, loss_time) = reference.detect(now, 9);
                    assert_eq!(lost, expected, "seed {seed} at {now}");
                    assert_eq!(state.loss_time(), loss_time.map(ms), "seed {seed} at {now}");
                    reference
                        .kept
                        .extend(lost.iter().map(|number| (*number, loss, until)));
                    reference.kept.sort_unstable();
                }
                _ => {}
            }
            let expected: Vec<_> = reference.outstanding.iter().map(|p| p.0).collect();
            assert_eq!(numbers(state.outstanding()), expected);
            assert_eq!(
                state.has_ack_eliciting_outstanding(),
                !expected.is_empty(),
                "seed {seed} at {now}"
            );
            let kept: Vec<_> = kept(&state).iter().map(|p| (p.0, p.2, p.1)).collect();
            assert_eq!(kept, reference.kept, "seed {seed} at {now}");
        }
    }
    assert!(late_accepts > 1_000, "{late_accepts}");
}
