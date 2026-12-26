use core::time::Duration;
use std::cell::Cell;

use super::*;

/// Issues connection IDs `[n; 8]` for n = 1, 2, …, with token `[n; 16]`;
/// a registration is its number.
#[derive(Default)]
struct CountingIssuer(Cell<u8>);

impl ConnectionIdIssuer for CountingIssuer {
    type Registration = u8;
    fn issue(&mut self) -> Result<IssuedConnectionId<u8>, ConnectionIdGenerationError> {
        let n = self.0.get() + 1;
        self.0.set(n);
        Ok(IssuedConnectionId {
            id: NonEmptyCid::new(ConnectionId::new(&[n; 8]).unwrap()).unwrap(),
            token: StatelessResetToken::new([n; 16]),
            registration: n,
        })
    }
}

type Strategy = SequenceMapLocalConnectionIdStrategy<u8, Duration>;

fn first() -> Option<IssuedConnectionId<u8>> {
    Some(IssuedConnectionId {
        id: NonEmptyCid::new(ConnectionId::new(&[0xaa; 8]).unwrap()).unwrap(),
        token: StatelessResetToken::new([0xaa; 16]),
        registration: 0,
    })
}

fn local(strategy: &mut Strategy) -> &mut impl LocalConnectionIdStrategy<(), Duration, u8> {
    strategy
}

fn made(first: Option<IssuedConnectionId<u8>>) -> Strategy {
    Strategy::new(match first {
        Some(first) => LocalConnectionIdStart::Initial {
            first,
            preferred: None,
        },
        None => LocalConnectionIdStart::Disabled,
    })
}

/// The connection ID of a preferred address: `[0xbb; 8]`.
fn preferred() -> Option<IssuedConnectionId<u8>> {
    Some(IssuedConnectionId {
        id: NonEmptyCid::new(ConnectionId::new(&[0xbb; 8]).unwrap()).unwrap(),
        token: StatelessResetToken::new([0xbb; 16]),
        registration: 0xbb,
    })
}

/// The sequence numbers whose NEW_CONNECTION_ID frame waits to be sent, in
/// order; each is then taken as written, as the sending call would write
/// it.
fn written(strategy: &mut Strategy) -> Vec<u64> {
    let waiting: Vec<u64> = local(strategy)
        .waiting_disclosures()
        .map(|disclosure| disclosure.sequence())
        .collect();
    for sequence in &waiting {
        assert!(strategy.mark_written(*sequence), "it waits to be written");
    }
    waiting
}

fn confirmed(limit: u64) -> (Strategy, CountingIssuer) {
    let mut strategy = made(first());
    let mut issuer = CountingIssuer::default();
    local(&mut strategy).on_issuable(&mut issuer, 2);
    assert!(
        written(&mut strategy).is_empty(),
        "nothing before the handshake is confirmed"
    );
    local(&mut strategy).on_issuable(&mut issuer, limit);
    local(&mut strategy).on_handshake_confirmed(&mut issuer);
    (strategy, issuer)
}

#[test]
fn the_connection_id_of_the_preferred_address_is_numbered_1_and_counts_as_issued() {
    let mut strategy = Strategy::new(LocalConnectionIdStart::Initial {
        first: first().unwrap(),
        preferred: preferred(),
    });
    assert_eq!(
        strategy.active().collect::<Vec<_>>(),
        [
            (
                0,
                NonEmptyCid::new(ConnectionId::new(&[0xaa; 8]).unwrap()).unwrap()
            ),
            (
                1,
                NonEmptyCid::new(ConnectionId::new(&[0xbb; 8]).unwrap()).unwrap()
            ),
        ]
    );
    assert!(
        written(&mut strategy).is_empty(),
        "the handshake disclosed both"
    );
    let mut issuer = CountingIssuer::default();
    local(&mut strategy).on_issuable(&mut issuer, 8);
    local(&mut strategy).on_handshake_confirmed(&mut issuer);
    assert_eq!(written(&mut strategy), [2, 3], "four in all, after it");
    assert_eq!(strategy.active().count(), 4);
}

#[test]
fn a_disabled_strategy_issues_no_ids() {
    let mut strategy = Strategy::new(LocalConnectionIdStart::Disabled);
    assert_eq!(strategy.active().count(), 0);
    let mut issuer = CountingIssuer::default();
    local(&mut strategy).on_issuable(&mut issuer, 8);
    local(&mut strategy).on_handshake_confirmed(&mut issuer);
    assert!(written(&mut strategy).is_empty());
}

#[test]
fn an_additional_path_issues_from_zero_and_has_no_handshake_id() {
    let mut strategy = Strategy::new(LocalConnectionIdStart::Additional);
    let mut issuer = CountingIssuer::default();
    assert_eq!(strategy.active().count(), 0);
    assert!(!local(&mut strategy).on_issuable(&mut issuer, 2));
    assert!(local(&mut strategy).on_handshake_confirmed(&mut issuer));
    assert_eq!(active(&strategy), [0, 1]);
    assert_eq!(written(&mut strategy), [0, 1]);
}

#[test]
fn it_issues_up_to_the_smaller_limit_once_confirmed() {
    let (mut strategy, _) = confirmed(8);
    assert_eq!(written(&mut strategy), [1, 2, 3]);
    assert_eq!(strategy.active().count(), 4);
    let (mut strategy, _) = confirmed(2);
    assert_eq!(written(&mut strategy), [1]);
    assert_eq!(strategy.active().count(), 2);
}

#[test]
fn a_generation_failure_leaves_disclosure_and_retirement_work_intact() {
    struct ScriptedIssuer<I>(I);

    impl<I> ConnectionIdIssuer for ScriptedIssuer<I>
    where
        I: Iterator<Item = Result<IssuedConnectionId<u8>, ConnectionIdGenerationError>>,
    {
        type Registration = u8;

        fn issue(&mut self) -> Result<IssuedConnectionId<u8>, ConnectionIdGenerationError> {
            self.0.next().expect("unexpected issuance attempt")
        }
    }

    let mut strategy = made(first());
    let mut counting = CountingIssuer::default();
    let mut issuer =
        ScriptedIssuer([counting.issue(), Err(ConnectionIdGenerationError::Repeated)].into_iter());
    assert!(!local(&mut strategy).on_issuable(&mut issuer, 4));
    assert!(local(&mut strategy).on_handshake_confirmed(&mut issuer));
    assert_eq!(
        strategy.issuance_error(),
        Some(ConnectionIdGenerationError::Repeated)
    );
    assert_eq!(active(&strategy), [0, 1]);
    assert_eq!(written(&mut strategy), [1]);
    assert!(!local(&mut strategy).on_issuable(&mut issuer, 8));

    let now = Duration::from_secs(1);
    let pto = Duration::from_millis(100);
    let destination = ConnectionId::new(&[0xaa; 8]).unwrap();
    assert_eq!(
        local(&mut strategy).on_retired_by_peer(&mut issuer, 1, &destination, now, pto),
        Ok(true),
    );
    assert_eq!(active(&strategy), [0]);
    assert_eq!(
        local(&mut strategy).on_retired_by_peer(&mut issuer, 2, &destination, now, pto),
        Err(RetiredByPeerViolationError::NotIssued { sequence: 2 }),
    );
    assert!(strategy.is_registered(1));
    assert!(local(&mut strategy).on_deadline(&mut issuer, now + pto * 3));
    assert!(!strategy.is_registered(1));
}

#[test]
fn a_retired_one_is_replaced_and_deregistered_after_three_probe_timeouts() {
    let (mut strategy, mut issuer) = confirmed(8);
    assert_eq!(written(&mut strategy), [1, 2, 3]);
    let pto = Duration::from_millis(100);
    let now = Duration::from_secs(1);
    let other = ConnectionId::new(&[2; 8]).unwrap();
    local(&mut strategy)
        .on_retired_by_peer(&mut issuer, 1, &other, now, pto)
        .unwrap();
    assert_eq!(written(&mut strategy), [4], "one more is issued");
    assert!(strategy.is_registered(1));
    assert_eq!(
        LocalConnectionIdStrategy::<(), _, u8>::next_deadline(&strategy),
        Some(now + pto * 3)
    );
    local(&mut strategy).on_deadline(&mut issuer, now + pto * 3);
    assert!(!strategy.is_registered(1));
    // the frame repeated after the registration was dropped
    local(&mut strategy)
        .on_retired_by_peer(&mut issuer, 1, &other, now, pto)
        .unwrap();
    assert!(written(&mut strategy).is_empty());
}

#[test]
fn retiring_with_the_maximum_probe_timeout_schedules_deregistration() {
    let (mut strategy, mut issuer) = confirmed(8);
    assert_eq!(written(&mut strategy), [1, 2, 3]);
    let now = Duration::from_secs(1);
    let other = ConnectionId::new(&[2; 8]).unwrap();
    local(&mut strategy)
        .on_retired_by_peer(&mut issuer, 1, &other, now, Duration::MAX)
        .unwrap();
    let deadline = local(&mut strategy).next_deadline().unwrap();
    assert!(deadline > now);
    assert!(strategy.is_registered(1));
    local(&mut strategy).on_deadline(&mut issuer, deadline);
    assert!(!strategy.is_registered(1));
}

#[test]
fn retiring_what_was_never_sent_or_its_own_destination_is_a_violation() {
    let (mut strategy, mut issuer) = confirmed(8);
    assert_eq!(written(&mut strategy), [1, 2, 3]);
    let pto = Duration::from_millis(100);
    let other = ConnectionId::new(&[9; 8]).unwrap();
    assert_eq!(
        local(&mut strategy).on_retired_by_peer(&mut issuer, 4, &other, pto, pto),
        Err(RetiredByPeerViolationError::NotIssued { sequence: 4 })
    );
    let own = ConnectionId::new(&[2; 8]).unwrap();
    assert_eq!(
        local(&mut strategy).on_retired_by_peer(&mut issuer, 2, &own, pto, pto),
        Err(RetiredByPeerViolationError::RetiresItsPacketsDestination { sequence: 2 })
    );
}

/// The peer can retire only what it was sent: a connection ID issued whose
/// frame was not written yet is as one never issued, and one whose frame was
/// lost is not.
#[test]
fn retiring_what_was_issued_but_not_sent_is_a_violation() {
    let (mut strategy, mut issuer) = confirmed(8);
    let pto = Duration::from_millis(100);
    let other = ConnectionId::new(&[9; 8]).unwrap();
    assert!(strategy.mark_written(1));
    assert!(strategy.mark_written(2));
    assert_eq!(
        local(&mut strategy).on_retired_by_peer(&mut issuer, 3, &other, pto, pto),
        Err(RetiredByPeerViolationError::NotIssued { sequence: 3 })
    );
    strategy.on_lost(2);
    assert_eq!(
        local(&mut strategy).on_retired_by_peer(&mut issuer, 2, &other, pto, pto),
        Ok(true)
    );
}

/// The peer retires each connection ID as soon as it gets it: twelve stay
/// registered, and issuing goes on once the first registrations are dropped.
#[test]
fn a_peer_that_keeps_retiring_waits_once_twelve_are_registered() {
    let (mut strategy, mut issuer) = confirmed(8);
    let pto = Duration::from_millis(100);
    let start = Duration::from_secs(1);
    let other = ConnectionId::new(&[99; 8]).unwrap();
    let mut now = start;
    let mut retired = 0;
    loop {
        let sent = written(&mut strategy);
        if sent.is_empty() {
            break;
        }
        for sequence in sent {
            now += Duration::from_millis(1);
            local(&mut strategy)
                .on_retired_by_peer(&mut issuer, sequence, &other, now, pto)
                .unwrap();
            retired += 1;
        }
    }
    let registered = |strategy: &Strategy| {
        (0..100)
            .filter(|&each| strategy.is_registered(each))
            .count()
    };
    assert_eq!(retired, 11, "all but that of the handshake");
    assert_eq!(registered(&strategy), Strategy::REGISTERED_LIMIT);
    assert_eq!(active(&strategy), [0]);

    let first = LocalConnectionIdStrategy::<(), _, u8>::next_deadline(&strategy).unwrap();
    assert_eq!(first, start + Duration::from_millis(1) + pto * 3);
    assert!(local(&mut strategy).on_deadline(&mut issuer, first));
    assert_eq!(active(&strategy), [0, 12], "one was dropped, one is issued");
    assert!(local(&mut strategy).on_deadline(&mut issuer, now + pto * 3));
    assert_eq!(active(&strategy), [0, 12, 13, 14]);
    assert_eq!(written(&mut strategy), [12, 13, 14]);
}

#[test]
fn a_zero_length_connection_issues_nothing_and_takes_no_retirement() {
    let mut strategy = made(None);
    let mut issuer = CountingIssuer::default();
    local(&mut strategy).on_issuable(&mut issuer, 8);
    local(&mut strategy).on_handshake_confirmed(&mut issuer);
    assert!(written(&mut strategy).is_empty());
    assert_eq!(
        local(&mut strategy).on_retired_by_peer(
            &mut issuer,
            0,
            &ConnectionId::EMPTY,
            Duration::ZERO,
            Duration::ZERO
        ),
        Err(RetiredByPeerViolationError::ZeroLength)
    );
}

#[test]
fn a_lost_frame_waits_again_until_acknowledged_or_retired() {
    let (mut strategy, mut issuer) = confirmed(8);
    assert_eq!(written(&mut strategy), [1, 2, 3]);
    strategy.lost(
        PacketNumberSpaceKind::ApplicationData,
        &NewConnectionIdSummary { sequence: 2 },
    );
    assert_eq!(written(&mut strategy), [2]);
    strategy.delivered(
        PacketNumberSpaceKind::ApplicationData,
        NewConnectionIdSummary { sequence: 2 },
    );
    strategy.lost(
        PacketNumberSpaceKind::ApplicationData,
        &NewConnectionIdSummary { sequence: 2 },
    );
    assert!(
        written(&mut strategy).is_empty(),
        "not again once acknowledged"
    );
    // one retired by the peer while its frame is in flight
    let pto = Duration::from_millis(100);
    let other = ConnectionId::new(&[9; 8]).unwrap();
    local(&mut strategy)
        .on_retired_by_peer(&mut issuer, 3, &other, pto, pto)
        .unwrap();
    assert_eq!(written(&mut strategy), [4], "its replacement");
    strategy.lost(
        PacketNumberSpaceKind::ApplicationData,
        &NewConnectionIdSummary { sequence: 3 },
    );
    assert!(written(&mut strategy).is_empty(), "not again once retired");
}

#[test]
fn the_frame_carries_the_issued_values_and_retire_prior_to_zero() {
    let id = NonEmptyCid::new(ConnectionId::new(&[3; 8]).unwrap()).unwrap();
    let frame = new_connection_id_frame(3, id, StatelessResetToken::new([3; 16]));
    assert_eq!(frame.sequence_number().get().get(), 3);
    assert_eq!(frame.retire_prior_to().get().get(), 0);
}

#[test]
fn the_events_report_whether_the_queries_changed() {
    let mut strategy = made(first());
    let mut issuer = CountingIssuer::default();
    assert!(
        !local(&mut strategy).on_issuable(&mut issuer, 8),
        "nothing is issued before the handshake is confirmed"
    );
    assert!(local(&mut strategy).on_handshake_confirmed(&mut issuer));
    assert!(
        !local(&mut strategy).on_issuable(&mut issuer, 8),
        "already issued up to the limit"
    );
    assert_eq!(written(&mut strategy), [1, 2, 3]);
    let pto = Duration::from_millis(100);
    let now = Duration::from_secs(1);
    let other = ConnectionId::new(&[2; 8]).unwrap();
    assert_eq!(
        local(&mut strategy).on_retired_by_peer(&mut issuer, 1, &other, now, pto),
        Ok(true)
    );
    assert_eq!(
        local(&mut strategy).on_retired_by_peer(&mut issuer, 1, &other, now, pto),
        Ok(false),
        "a repeated frame"
    );
    assert!(!local(&mut strategy).on_deadline(&mut issuer, now));
    assert!(local(&mut strategy).on_deadline(&mut issuer, now + pto * 3));
}

/// The sequence numbers of the connection IDs active.
fn active(strategy: &Strategy) -> Vec<u64> {
    strategy.active().map(|(sequence, _)| sequence).collect()
}

/// A rejected 0-RTT tells a lower limit: the connection IDs beyond it that
/// the peer has not acknowledged are withdrawn, the last issued first, and
/// the numbering goes on from the last one kept.
#[test]
fn a_rejected_0rtt_withdraws_the_last_ones_beyond_the_new_limit() {
    let (mut strategy, mut issuer) = confirmed(4);
    assert_eq!(written(&mut strategy), [1, 2, 3]);
    assert!(local(&mut strategy).on_zero_rtt_rejected(&mut issuer, 2));
    assert_eq!(active(&strategy), [0, 1]);
    assert!(!strategy.is_registered(2) && !strategy.is_registered(3));
    assert!(written(&mut strategy).is_empty(), "within the new limit");
    // a limit that grows again issues from 2 on
    local(&mut strategy).on_issuable(&mut issuer, 4);
    assert_eq!(written(&mut strategy), [2, 3]);
    assert_eq!(active(&strategy), [0, 1, 2, 3]);
}

/// One the peer acknowledged is not withdrawn, nor any below it, which
/// keeps the numbers one after the other; at or under the new limit,
/// nothing changes.
#[test]
fn a_rejected_0rtt_keeps_what_the_peer_acknowledged() {
    let (mut strategy, mut issuer) = confirmed(4);
    assert_eq!(written(&mut strategy), [1, 2, 3]);
    strategy.delivered(
        PacketNumberSpaceKind::ApplicationData,
        NewConnectionIdSummary { sequence: 3 },
    );
    assert!(!local(&mut strategy).on_zero_rtt_rejected(&mut issuer, 2));
    assert_eq!(active(&strategy), [0, 1, 2, 3]);
    let (mut strategy, mut issuer) = confirmed(4);
    assert_eq!(written(&mut strategy), [1, 2, 3]);
    assert!(!local(&mut strategy).on_zero_rtt_rejected(&mut issuer, 4));
    assert_eq!(active(&strategy), [0, 1, 2, 3]);
}

#[test]
fn domain_pending_disclosure_lifecycle_works_without_frame_encoding() {
    let (mut strategy, _issuer) = confirmed(3);
    let pending = PendingNewConnectionIds::peek_pending(&strategy, 1).unwrap();
    assert_eq!(pending.sequence(), VarInt::from(1u8));
    assert_eq!(pending.retire_prior_to(), VarInt::ZERO);
    assert!(PendingNewConnectionIds::mark_written(&mut strategy, 1));
    assert!(
        PendingNewConnectionIds::peek_pending(&strategy, 1).is_none(),
        "in-flight disclosure is no longer waiting"
    );
    assert!(!PendingNewConnectionIds::mark_written(&mut strategy, 1));

    // Lost returns it to waiting; delivered marks it acknowledged.
    PendingNewConnectionIds::on_lost(&mut strategy, 1);
    assert_eq!(
        PendingNewConnectionIds::peek_pending(&strategy, 1).unwrap(),
        pending
    );
    assert!(PendingNewConnectionIds::mark_written(&mut strategy, 1));
    PendingNewConnectionIds::on_delivered(&mut strategy, 1);
    PendingNewConnectionIds::on_lost(&mut strategy, 1);
    assert!(PendingNewConnectionIds::peek_pending(&strategy, 1).is_none());

    // Generic supply helper writes a caller-chosen frame and marks written.
    use nitori_hetero::sum::Sum1;
    use sakuya_recovery_v1::send_journals::PacketSendAttempt;
    use sakuya_wire_v1::packet_number::PacketNumber;

    #[derive(Default)]
    struct Writer {
        buf: bytes::BytesMut,
        written: Vec<u64>,
    }

    enum NeverAttempt {}
    impl PacketSendAttempt for NeverAttempt {
        type Summary = Sum1<Sum1<NewConnectionIdSummary>>;
        type Sealed = ();
        fn packet_number(&self) -> PacketNumber {
            match *self {}
        }
        fn record_frame(&mut self, _: Self::Summary, _: bool, _: bool) {
            match *self {}
        }
        fn seal(self, _: usize, _: bool, _: sakuya_link::EcnMarking) -> Option<()> {
            match self {}
        }
    }

    impl PacketWriting for &mut Writer {
        type Attempt = NeverAttempt;
        type FillToken = ();
        fn room(&self, _: sakuya_wire_v1::frame::write::FlightClass) -> usize {
            usize::MAX
        }
        fn buffer(&mut self) -> &mut bytes::BytesMut {
            &mut self.buf
        }
        fn buffer_len(&self) -> usize {
            self.buf.len()
        }
        fn frame_written(&mut self, summary: SummaryOf<Self>, _: bool, _: bool, _: bool) {
            self.written.push(summary.extract().extract().sequence);
        }
        fn close(&mut self) {}
        fn conclude(&mut self, _: bool) {}
    }

    let mut writer = Writer::default();
    {
        let packet: OpenPacket<
            _,
            sakuya_wire_v1::frame::write::InFlightClass,
            crate::write::NotLast,
        > = OpenPacket::new(&mut writer, &());
        let _ = supply_new_connection_id_with(
            &mut strategy,
            2,
            packet,
            |p| p.new_connection_id_frame(),
            |p| NewConnectionIdSummary {
                sequence: p.sequence().get(),
            },
        );
    }
    assert_eq!(writer.written, [2]);
    assert!(PendingNewConnectionIds::peek_pending(&strategy, 2).is_none());
}

#[test]
fn pending_new_connection_id_rejects_retire_prior_to_above_sequence() {
    let id = NonEmptyCid::new(ConnectionId::new(&[1; 8]).unwrap()).unwrap();
    let token = StatelessResetToken::new([2; 16]);
    let seq = VarInt::from(1u8);
    let rpt = VarInt::from(2u8);

    let err = PendingNewConnectionId::new(seq, rpt, id, token).unwrap_err();
    assert_eq!(err, RetirePriorToError::check(seq, rpt).unwrap_err());

    let ok = PendingNewConnectionId::new(rpt, rpt, id, token).unwrap();
    assert_eq!(ok.sequence(), rpt);
    assert_eq!(ok.retire_prior_to(), rpt);
    assert_eq!(ok.id(), id);
    assert_eq!(ok.reset_token(), token);
    let frame = ok.new_connection_id_frame();
    assert_eq!(frame.sequence_number().get(), rpt);
    assert_eq!(frame.retire_prior_to().get(), rpt);
}
