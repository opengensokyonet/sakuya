//! The sequence-keyed destination connection ID strategy, event by event.

use std::{cell::RefCell, rc::Rc};

use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind::ApplicationData;

use sakuya_link::{BindingId, LinkId};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::connection_id::NonEmptyCid;
use sakuya_wire_v1::{
    frame::new_connection_id::NewConnectionIdFrame, transport_error::TransportErrorCode,
};

use super::*;

/// The instants of these tests; the strategy never uses them.
type Instant = u64;

/// A registrar that keeps the tokens registered and not yet revoked.
#[derive(Debug, Default)]
struct Registrar(Rc<RefCell<Vec<StatelessResetToken>>>);

/// One registration of a [`Registrar`].
#[derive(Debug)]
struct Registration(Rc<RefCell<Vec<StatelessResetToken>>>, StatelessResetToken);

impl Drop for Registration {
    fn drop(&mut self) {
        let mut live = self.0.borrow_mut();
        let position = live.iter().position(|token| *token == self.1).unwrap();
        live.remove(position);
    }
}

impl ResetTokenRegistrar for Registrar {
    type Registration = Registration;

    fn register(&mut self, token: StatelessResetToken) -> Registration {
        self.0.borrow_mut().push(token);
        Registration(Rc::clone(&self.0), token)
    }
}

impl Registrar {
    fn live(&self) -> Vec<StatelessResetToken> {
        self.0.borrow().clone()
    }
}

type Strategy = SequenceMapDestinationConnectionIdStrategy<u8, Registrar>;

fn cid(sequence: u8) -> ConnectionId {
    ConnectionId::new(&[sequence + 0x10; 8]).unwrap()
}

fn token(sequence: u8) -> StatelessResetToken {
    StatelessResetToken::new([sequence + 0x80; 16])
}

fn limit(value: u8) -> ActiveConnectionIdLimit {
    ActiveConnectionIdLimit::new(VarInt::from(value)).unwrap()
}

/// A strategy whose peer's handshake connection ID is `cid(0)` with
/// `token(0)`, under `active_limit`, tracking `retirement_limit`
/// retirements.
fn strategy(active_limit: u8, retirement_limit: usize) -> Strategy {
    started(
        cid(0),
        Some(token(0)),
        limit(active_limit),
        retirement_limit,
    )
}

fn frame_with(
    sequence: u8,
    retire_prior_to: u8,
    id: ConnectionId,
    token: StatelessResetToken,
) -> NewConnectionIdFrame {
    NewConnectionIdFrame::new(
        VarIntField::shortest(VarInt::from(sequence)),
        VarIntField::shortest(VarInt::from(retire_prior_to)),
        NonEmptyCid::new(id).unwrap(),
        token,
    )
    .unwrap()
}

fn frame(sequence: u8, retire_prior_to: u8) -> NewConnectionIdFrame {
    frame_with(sequence, retire_prior_to, cid(sequence), token(sequence))
}

/// The sequence numbers whose RETIRE_CONNECTION_ID frame waits to be sent,
/// in order; each is then taken as written, as the sending call would
/// write it.
fn published(strategy: &mut Strategy) -> Vec<u64> {
    let waiting: Vec<u64> =
        DestinationConnectionIdStrategy::<u8, Instant, Registrar>::waiting_retirements(strategy)
            .map(|retirement| retirement.sequence())
            .collect();
    for &sequence in &waiting {
        *strategy
            .retirement_frame(sequence)
            .expect("a waiting retirement is not acknowledged") = RetirementFrame::InFlight;
    }
    waiting
}

fn receive(
    strategy: &mut Strategy,
    frame: NewConnectionIdFrame,
) -> Result<(), NewConnectionIdViolationError> {
    <Strategy as DestinationConnectionIdStrategy<u8, Instant, Registrar>>::on_new_connection_id(
        strategy,
        NewConnectionId::from(&frame),
    )
    .map(|_| ())
}

fn offer(strategy: &Strategy, link_path: u8) -> Vec<u64> {
    <Strategy as DestinationConnectionIdStrategy<u8, Instant, Registrar>>::offer(
        strategy, &link_path,
    )
    .map(|offered| offered.sequence)
    .collect()
}

fn used(strategy: &mut Strategy, registrar: &mut Registrar, sequence: u64, link_path: u8) {
    <Strategy as DestinationConnectionIdStrategy<u8, Instant, Registrar>>::on_used(
        strategy, registrar, sequence, &link_path, 1200,
    );
}

fn added(strategy: &mut Strategy, link_path: u8, peer_switched_local_id: bool) {
    <Strategy as DestinationConnectionIdStrategy<u8, Instant, Registrar>>::on_link_path_added(
        strategy,
        &link_path,
        peer_switched_local_id,
    );
}

fn address_changed(strategy: &mut Strategy, link_path: u8, other: u8) -> bool {
    <Strategy as DestinationConnectionIdStrategy<u8, Instant, Registrar>>::on_peer_address_changed(
        strategy, &link_path, &other,
    )
}

fn ended(strategy: &mut Strategy, link_path: u8) {
    <Strategy as DestinationConnectionIdStrategy<u8, Instant, Registrar>>::on_link_path_ended(
        strategy, &link_path,
    );
}

/// The packet with the RETIRE_CONNECTION_ID frame for `sequence` was
/// acknowledged.
fn retirement_delivered(strategy: &mut Strategy, sequence: u64) {
    FrameSource::delivered(
        strategy,
        ApplicationData,
        RetireConnectionIdSummary { sequence },
    );
}

/// The packet with the RETIRE_CONNECTION_ID frame for `sequence` was
/// declared lost.
fn retirement_lost(strategy: &mut Strategy, sequence: u64) {
    FrameSource::lost(
        strategy,
        ApplicationData,
        &RetireConnectionIdSummary { sequence },
    );
}

/// The sequence numbers whose retirement waits for acknowledgment.
fn unacknowledged(strategy: &Strategy) -> Vec<u64> {
    match &strategy.issuance {
        Issuance::Sequenced(retirements) => retirements.unacknowledged.keys().copied().collect(),
        Issuance::ZeroLength => Vec::new(),
    }
}

const NONE: [u64; 0] = [];

#[test]
fn offers_bound_connection_ids_then_unused_ones() {
    let mut registrar = Registrar::default();
    let mut strategy = strategy(4, 8);
    receive(&mut strategy, frame(1, 0)).unwrap();
    receive(&mut strategy, frame(2, 0)).unwrap();
    assert_eq!(offer(&strategy, 1), [0, 1, 2]);

    used(&mut strategy, &mut registrar, 1, 1);
    assert_eq!(offer(&strategy, 1), [1, 0, 2]);
    assert_eq!(offer(&strategy, 2), [0, 2]);
}

/// The shortest length for `link_path`, checked against the offer.
fn shortest(strategy: &Strategy, link_path: u8) -> Option<usize> {
    let shortest =
        <Strategy as DestinationConnectionIdStrategy<u8, Instant, Registrar>>::shortest_offered_len(
            strategy, &link_path,
        );
    let offered = <Strategy as DestinationConnectionIdStrategy<u8, Instant, Registrar>>::offer(
        strategy, &link_path,
    );
    assert_eq!(shortest, offered.map(|offered| offered.id.len()).min());
    shortest
}

/// The shortest length counts what is offered for the link path and nothing
/// else, wherever it lies in the offer.
#[test]
fn the_shortest_offered_length_is_that_of_the_offer() {
    let of_len = |sequence: u8, len: usize| {
        let id = ConnectionId::new(&vec![sequence; len]).unwrap();
        frame_with(sequence, 0, id, token(sequence))
    };
    let mut registrar = Registrar::default();
    let mut strategy = strategy(4, 4);
    let handshake = cid(0).len();
    assert_eq!(shortest(&strategy, 1), Some(handshake));
    receive(&mut strategy, of_len(1, handshake + 2)).unwrap();
    assert_eq!(shortest(&strategy, 1), Some(handshake));
    receive(&mut strategy, of_len(2, handshake - 3)).unwrap();
    assert_eq!(shortest(&strategy, 1), Some(handshake - 3));
    used(&mut strategy, &mut registrar, 2, 1);
    assert_eq!(shortest(&strategy, 1), Some(handshake - 3), "bound to it");
    assert_eq!(shortest(&strategy, 2), Some(handshake), "bound to another");
    used(&mut strategy, &mut registrar, 0, 1);
    assert_eq!(shortest(&strategy, 2), Some(handshake + 2));
    used(&mut strategy, &mut registrar, 1, 1);
    assert_eq!(shortest(&strategy, 2), None);
}

#[test]
fn a_connection_id_used_on_another_link_path_is_not_offered() {
    let mut registrar = Registrar::default();
    let mut strategy = strategy(4, 8);
    receive(&mut strategy, frame(1, 0)).unwrap();
    used(&mut strategy, &mut registrar, 0, 1);

    added(&mut strategy, 2, false);
    assert_eq!(offer(&strategy, 2), [1]);
    used(&mut strategy, &mut registrar, 1, 2);
    added(&mut strategy, 3, true);
    assert_eq!(offer(&strategy, 3), NONE);
}

#[test]
fn a_change_of_the_peers_address_alone_keeps_the_connection_id_in_use() {
    let mut strategy = strategy(4, 8);
    let [mut first, mut second, mut third] = [(); 3].map(|()| Registrar::default());
    receive(&mut strategy, frame(1, 0)).unwrap();
    receive(&mut strategy, frame(2, 0)).unwrap();
    used(&mut strategy, &mut first, 1, 1);

    assert!(address_changed(&mut strategy, 2, 1));
    assert!(!address_changed(&mut strategy, 2, 1), "it is bound already");
    assert_eq!(offer(&strategy, 2), [1, 0, 2]);
    // changed again before anything was sent
    assert!(address_changed(&mut strategy, 3, 2));
    assert_eq!(offer(&strategy, 3), [1, 0, 2]);
    assert_eq!(second.live(), []);
    used(&mut strategy, &mut second, 1, 2);
    used(&mut strategy, &mut third, 1, 3);
    assert_eq!(second.live(), [token(1)]);

    ended(&mut strategy, 1);
    assert_eq!(first.live(), []);
    ended(&mut strategy, 2);
    assert_eq!(published(&mut strategy), NONE);
    assert_eq!(offer(&strategy, 3), [1, 0, 2]);
    ended(&mut strategy, 3);
    assert_eq!(third.live(), []);
    assert_eq!(published(&mut strategy), [1]);
}

#[test]
fn a_link_path_with_a_connection_id_of_its_own_keeps_it_when_the_peers_address_changes() {
    let mut registrar = Registrar::default();
    let mut strategy = strategy(4, 8);
    receive(&mut strategy, frame(1, 0)).unwrap();
    used(&mut strategy, &mut registrar, 0, 1);
    used(&mut strategy, &mut registrar, 1, 2);
    assert!(!address_changed(&mut strategy, 2, 1));
    assert_eq!(offer(&strategy, 2), [1]);
    assert!(!address_changed(&mut strategy, 4, 3), "nothing is in use");
}

#[test]
fn a_token_is_registered_on_first_use_on_each_link_path() {
    let mut registrar = Registrar::default();
    let mut strategy = strategy(4, 8);
    receive(&mut strategy, frame(1, 0)).unwrap();
    drop(offer(&strategy, 1));
    assert_eq!(registrar.live(), []);

    used(&mut strategy, &mut registrar, 1, 1);
    used(&mut strategy, &mut registrar, 1, 1);
    assert_eq!(registrar.live(), [token(1)]);

    let mut other = Registrar::default();
    used(&mut strategy, &mut other, 1, 2);
    assert_eq!(other.live(), [token(1)]);
}

#[test]
fn a_handshake_connection_id_without_a_token_registers_nothing() {
    let mut registrar = Registrar::default();
    let mut strategy = started(cid(0), None, limit(2), 4);
    used(&mut strategy, &mut registrar, 0, 1);
    assert_eq!(registrar.live(), []);
    assert_eq!(offer(&strategy, 1), [0]);
}

#[test]
fn the_handshake_token_learned_later_is_registered_on_the_next_use() {
    let mut registrar = Registrar::default();
    let mut strategy = started(cid(0), None, limit(2), 4);
    used(&mut strategy, &mut registrar, 0, 1);
    <Strategy as DestinationConnectionIdStrategy<u8, Instant, Registrar>>::on_handshake_reset_token(
        &mut strategy,
        token(0),
    );
    assert_eq!(registrar.live(), [], "not before it is used again");
    used(&mut strategy, &mut registrar, 0, 1);
    used(&mut strategy, &mut registrar, 0, 1);
    assert_eq!(registrar.live(), [token(0)]);
    // a token already known stays
    <Strategy as DestinationConnectionIdStrategy<u8, Instant, Registrar>>::on_handshake_reset_token(
        &mut strategy,
        token(1),
    );
    let mut other = Registrar::default();
    used(&mut strategy, &mut other, 0, 2);
    assert_eq!(other.live(), [token(0)]);
}

#[test]
fn retire_prior_to_retires_before_adding() {
    let mut registrar = Registrar::default();
    let mut strategy = strategy(2, 4);
    receive(&mut strategy, frame(1, 0)).unwrap();
    used(&mut strategy, &mut registrar, 0, 1);
    assert_eq!(registrar.live(), [token(0)]);

    // Two are active; the third fits because the first is retired before.
    receive(&mut strategy, frame(2, 1)).unwrap();
    assert_eq!(offer(&strategy, 1), [1, 2]);
    assert_eq!(published(&mut strategy), [0]);
    assert_eq!(registrar.live(), []);
}

#[test]
fn a_smaller_retire_prior_to_has_no_effect() {
    let mut strategy = strategy(4, 4);
    receive(&mut strategy, frame(2, 2)).unwrap();
    receive(&mut strategy, frame(3, 1)).unwrap();
    assert_eq!(offer(&strategy, 1), [2, 3]);
    assert_eq!(published(&mut strategy), [0]);
}

#[test]
fn a_connection_id_below_retire_prior_to_is_retired_at_once() {
    let mut strategy = strategy(2, 4);
    receive(&mut strategy, frame(3, 3)).unwrap();
    assert_eq!(published(&mut strategy), [0]);

    receive(&mut strategy, frame(1, 0)).unwrap();
    assert_eq!(offer(&strategy, 1), [3]);
    assert_eq!(published(&mut strategy), [1]);
    // Its retirement is started once.
    receive(&mut strategy, frame(1, 0)).unwrap();
    assert_eq!(published(&mut strategy), NONE);
    assert_eq!(unacknowledged(&strategy), [0, 1]);
}

#[test]
fn more_active_connection_ids_than_the_limit_is_a_violation() {
    let mut strategy = strategy(2, 4);
    receive(&mut strategy, frame(1, 0)).unwrap();
    let error = receive(&mut strategy, frame(2, 0)).unwrap_err();
    let NewConnectionIdViolationError::ActiveLimitExceeded { source } = error else {
        panic!("{error:?}");
    };
    assert_eq!((source.active(), source.limit()), (3, limit(2)));
    assert_eq!(
        error.transport_error_code(),
        TransportErrorCode::CONNECTION_ID_LIMIT_ERROR
    );
}

#[test]
fn more_unacknowledged_retirements_than_tracked_is_a_violation() {
    let mut strategy = strategy(2, 1);
    receive(&mut strategy, frame(1, 0)).unwrap();
    let error = receive(&mut strategy, frame(2, 2)).unwrap_err();
    let NewConnectionIdViolationError::RetirementLimitExceeded { source } = error else {
        panic!("{error:?}");
    };
    assert_eq!((source.unacknowledged(), source.limit()), (2, 1));
    assert_eq!(
        error.transport_error_code(),
        TransportErrorCode::CONNECTION_ID_LIMIT_ERROR
    );
}

#[test]
fn retirements_count_until_acknowledged_and_lost_frames_wait_again() {
    let mut strategy = strategy(2, 2);
    receive(&mut strategy, frame(1, 0)).unwrap();
    receive(&mut strategy, frame(2, 2)).unwrap();
    assert_eq!(published(&mut strategy), [0, 1]);

    retirement_lost(&mut strategy, 1);
    assert_eq!(published(&mut strategy), [1]);
    retirement_delivered(&mut strategy, 0);
    assert_eq!(unacknowledged(&strategy), [1]);
    // A copy of an acknowledged frame lost late is not sent again.
    retirement_lost(&mut strategy, 0);
    assert_eq!(published(&mut strategy), NONE);

    // One retirement still waits; one more is within the two tracked.
    receive(&mut strategy, frame(3, 3)).unwrap();
    assert_eq!(published(&mut strategy), [2]);
    assert_eq!(unacknowledged(&strategy), [1, 2]);
    assert!(matches!(
        receive(&mut strategy, frame(4, 4)),
        Err(NewConnectionIdViolationError::RetirementLimitExceeded { .. })
    ));
}

#[test]
fn a_repeated_frame_is_accepted_and_adds_nothing() {
    let mut strategy = strategy(2, 4);
    receive(&mut strategy, frame(1, 0)).unwrap();
    receive(&mut strategy, frame(1, 0)).unwrap();
    assert_eq!(offer(&strategy, 1), [0, 1]);
}

#[test]
fn a_reused_sequence_number_is_a_violation() {
    let mut strategy = strategy(4, 4);
    receive(&mut strategy, frame(1, 0)).unwrap();
    let error = receive(&mut strategy, frame_with(1, 0, cid(9), token(1))).unwrap_err();
    let NewConnectionIdViolationError::SequenceNumberReused { source } = error else {
        panic!("{error:?}");
    };
    assert_eq!(
        (source.sequence(), source.known(), source.received()),
        (1, cid(1), cid(9))
    );
    assert_eq!(
        error.transport_error_code(),
        TransportErrorCode::PROTOCOL_VIOLATION
    );
}

#[test]
fn a_connection_id_with_another_sequence_number_is_a_violation() {
    let mut strategy = strategy(4, 4);
    receive(&mut strategy, frame(1, 0)).unwrap();
    let error = receive(&mut strategy, frame_with(2, 0, cid(1), token(2))).unwrap_err();
    let NewConnectionIdViolationError::ConnectionIdResequenced { source } = error else {
        panic!("{error:?}");
    };
    assert_eq!(
        (
            source.id(),
            source.known_sequence(),
            source.received_sequence()
        ),
        (cid(1), 1, 2)
    );
    assert_eq!(
        error.transport_error_code(),
        TransportErrorCode::PROTOCOL_VIOLATION
    );
}

#[test]
fn a_changed_reset_token_is_a_violation() {
    let mut strategy = strategy(4, 4);
    receive(&mut strategy, frame(1, 0)).unwrap();
    let error = receive(&mut strategy, frame_with(1, 0, cid(1), token(9))).unwrap_err();
    let NewConnectionIdViolationError::ResetTokenChanged { source } = error else {
        panic!("{error:?}");
    };
    assert_eq!((source.sequence(), source.id()), (1, cid(1)));
    assert_eq!(
        error.transport_error_code(),
        TransportErrorCode::PROTOCOL_VIOLATION
    );
}

#[test]
fn a_reset_token_for_two_connection_ids_is_a_violation() {
    let mut strategy = strategy(4, 4);
    receive(&mut strategy, frame(1, 0)).unwrap();
    let error = receive(&mut strategy, frame_with(2, 0, cid(2), token(1))).unwrap_err();
    let NewConnectionIdViolationError::ResetTokenReused { source } = error else {
        panic!("{error:?}");
    };
    assert_eq!((source.sequence(), source.other_sequence()), (2, 1));
    assert_eq!(
        error.transport_error_code(),
        TransportErrorCode::PROTOCOL_VIOLATION
    );

    // The handshake connection ID's token counts too.
    let mut strategy = self::strategy(4, 4);
    assert!(matches!(
        receive(&mut strategy, frame_with(1, 0, cid(1), token(0))),
        Err(NewConnectionIdViolationError::ResetTokenReused { .. })
    ));
}

#[test]
fn an_ended_link_path_retires_what_only_it_used() {
    let mut registrar = Registrar::default();
    let mut strategy = strategy(4, 4);
    receive(&mut strategy, frame(1, 0)).unwrap();
    receive(&mut strategy, frame(2, 0)).unwrap();
    used(&mut strategy, &mut registrar, 1, 1);
    assert_eq!(registrar.live(), [token(1)]);

    ended(&mut strategy, 1);
    assert_eq!(registrar.live(), []);
    assert_eq!(published(&mut strategy), [1]);
    assert_eq!(offer(&strategy, 2), [0, 2]);

    // A late copy of its NEW_CONNECTION_ID does not bring it back.
    receive(&mut strategy, frame(1, 0)).unwrap();
    assert_eq!(offer(&strategy, 2), [0, 2]);
}

#[test]
fn an_ended_link_path_keeps_a_connection_id_another_one_uses() {
    let mut first = Registrar::default();
    let mut second = Registrar::default();
    let mut strategy = strategy(4, 4);
    used(&mut strategy, &mut first, 0, 1);
    used(&mut strategy, &mut second, 0, 2);

    ended(&mut strategy, 1);
    assert_eq!(first.live(), []);
    assert_eq!(second.live(), [token(0)]);
    assert_eq!(published(&mut strategy), NONE);
    assert_eq!(offer(&strategy, 2), [0]);
}

#[test]
fn a_zero_length_connection_id_serves_every_link_path_and_is_never_retired() {
    let mut registrar = Registrar::default();
    let mut strategy = started(ConnectionId::EMPTY, Some(token(0)), limit(2), 4);
    used(&mut strategy, &mut registrar, 0, 1);
    assert_eq!(offer(&strategy, 2), [0]);
    assert_eq!(shortest(&strategy, 2), Some(0));
    assert_eq!(registrar.live(), [token(0)]);

    ended(&mut strategy, 1);
    assert_eq!(registrar.live(), []);
    assert_eq!(published(&mut strategy), NONE);
    assert_eq!(offer(&strategy, 2), [0]);

    let error = receive(&mut strategy, frame(1, 0)).unwrap_err();
    let NewConnectionIdViolationError::ZeroLengthInUse { source } = error else {
        panic!("{error:?}");
    };
    assert_eq!(source.sequence(), 1);
    assert_eq!(
        error.transport_error_code(),
        TransportErrorCode::PROTOCOL_VIOLATION
    );
}

#[test]
fn it_has_no_deadline() {
    let strategy = strategy(2, 4);
    assert_eq!(
        <Strategy as DestinationConnectionIdStrategy<u8, Instant, Registrar>>::next_deadline(
            &strategy
        ),
        None
    );
}

#[test]
fn link_ids_identify_link_paths() {
    type LinkPath = LinkId<(), ()>;
    let binding = BindingId::new();
    let first = LinkPath::new::<()>((), (), &binding);
    let second = LinkPath::new::<()>((), (), &binding);
    let mut registrar = Registrar::default();
    let mut strategy = started::<LinkPath, Registrar>(cid(0), Some(token(0)), limit(2), 4);
    DestinationConnectionIdStrategy::<LinkPath, Instant, Registrar>::on_used(
        &mut strategy,
        &mut registrar,
        0,
        &first,
        1200,
    );
    let offered =
        DestinationConnectionIdStrategy::<LinkPath, Instant, Registrar>::offer(&strategy, &second)
            .count();
    assert_eq!(offered, 0);
}

#[test]
fn nothing_is_offered_before_the_handshake_connection_id() {
    let config = SequenceMapDestinationConnectionIdStrategyConfig::new(4);
    let mut strategy = Strategy::new(&config, limit(2));
    assert_eq!(offer(&strategy, 1), NONE);
    DestinationConnectionIdStrategy::<u8, Instant, Registrar>::on_handshake_connection_id(
        &mut strategy,
        cid(0),
    );
    assert_eq!(offer(&strategy, 1), [0]);
}

#[test]
fn a_new_handshake_connection_id_replaces_the_one_numbered_0() {
    let mut registrar = Registrar::default();
    let mut strategy = strategy(2, 4);
    used(&mut strategy, &mut registrar, 0, 1);
    assert_eq!(registrar.live(), [token(0)]);

    DestinationConnectionIdStrategy::<u8, Instant, Registrar>::on_handshake_connection_id(
        &mut strategy,
        cid(9),
    );
    // what was bound to the one replaced goes with it
    assert_eq!(registrar.live(), []);
    let offered: Vec<_> =
        DestinationConnectionIdStrategy::<u8, Instant, Registrar>::offer(&strategy, &1)
            .map(|offered| (offered.sequence, offered.id))
            .collect();
    assert_eq!(offered, [(0, cid(9))]);
    assert_eq!(published(&mut strategy), NONE);
}

#[test]
fn the_events_report_whether_the_queries_changed() {
    let mut registrar = Registrar::default();
    let mut strategy = strategy(4, 8);
    assert_eq!(
        DestinationConnectionIdStrategy::<u8, Instant, Registrar>::on_new_connection_id(
            &mut strategy,
            NewConnectionId::from(&frame(1, 0))
        ),
        Ok(true)
    );
    assert_eq!(
        DestinationConnectionIdStrategy::<u8, Instant, Registrar>::on_new_connection_id(
            &mut strategy,
            NewConnectionId::from(&frame(1, 0))
        ),
        Ok(false),
        "a repeated frame"
    );
    assert!(
        DestinationConnectionIdStrategy::<u8, Instant, Registrar>::on_used(
            &mut strategy,
            &mut registrar,
            1,
            &1,
            1200
        )
    );
    assert!(
        !DestinationConnectionIdStrategy::<u8, Instant, Registrar>::on_used(
            &mut strategy,
            &mut registrar,
            1,
            &1,
            1200
        ),
        "already bound"
    );
    assert!(
        DestinationConnectionIdStrategy::<u8, Instant, Registrar>::on_link_path_ended(
            &mut strategy,
            &1
        )
    );
    assert!(
        !DestinationConnectionIdStrategy::<u8, Instant, Registrar>::on_link_path_ended(
            &mut strategy,
            &1
        ),
        "nothing was bound to it"
    );
    assert!(
        DestinationConnectionIdStrategy::<u8, Instant, Registrar>::on_handshake_connection_id(
            &mut strategy,
            cid(9)
        )
    );
}

#[test]
fn domain_pending_retirement_lifecycle_and_generic_supply_work() {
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
        type Summary = Sum1<Sum1<RetireConnectionIdSummary>>;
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

    let mut strategy = strategy(4, 4);
    receive(&mut strategy, frame(1, 1)).unwrap();

    assert_eq!(
        PendingRetireConnectionIds::peek_pending(&strategy, 0),
        Some(PendingRetireConnectionId::new(VarInt::ZERO))
    );
    let mut writer = Writer::default();
    let packet: OpenPacket<_, sakuya_wire_v1::frame::write::InFlightClass, crate::write::NotLast> =
        OpenPacket::new(&mut writer, &());
    let _ = supply_retire_connection_id_with(
        &mut strategy,
        0,
        packet,
        PendingRetireConnectionId::retire_connection_id_frame,
        |p| RetireConnectionIdSummary {
            sequence: p.sequence().get(),
        },
    );
    assert_eq!(writer.written, [0]);
    assert!(PendingRetireConnectionIds::peek_pending(&strategy, 0).is_none());

    PendingRetireConnectionIds::on_lost(&mut strategy, 0);
    assert_eq!(
        PendingRetireConnectionIds::peek_pending(&strategy, 0),
        Some(PendingRetireConnectionId::new(VarInt::ZERO))
    );
    assert!(PendingRetireConnectionIds::mark_written(&mut strategy, 0));
    PendingRetireConnectionIds::on_delivered(&mut strategy, 0);
    PendingRetireConnectionIds::on_lost(&mut strategy, 0);
    assert!(PendingRetireConnectionIds::peek_pending(&strategy, 0).is_none());
}

#[test]
fn an_acknowledged_late_disclosure_never_uses_another_retirement_slot() {
    for full in [false, true] {
        let mut strategy = strategy(2, 1);
        receive(&mut strategy, frame(4, 4)).unwrap();
        assert_eq!(published(&mut strategy), [0]);
        retirement_delivered(&mut strategy, 0);
        receive(&mut strategy, frame(1, 0)).unwrap();
        assert_eq!(published(&mut strategy), [1]);
        retirement_delivered(&mut strategy, 1);
        if full {
            receive(&mut strategy, frame(3, 0)).unwrap();
        }
        let before = unacknowledged(&strategy);
        receive(&mut strategy, frame(1, 0)).unwrap();
        assert_eq!(offer(&strategy, 1), [4]);
        assert_eq!(unacknowledged(&strategy), before);
        assert_eq!(published(&mut strategy), before);
    }
}

#[test]
fn retirement_history_compacts_without_inventing_disclosures() {
    let mut history = Disclosures::default();
    for id in 0..4096 {
        assert_eq!(history.record(id, 2), Ok(true));
    }
    assert_eq!(history.prefix, 4096);
    assert!(history.runs.is_empty());
    for id in [4098, 4100, 4101] {
        assert_eq!(history.record(id, 2), Ok(true));
    }
    assert!(!history.contains(4099));
    assert_eq!(history.record(4100, 2), Ok(false));
    let before = history.runs.clone();
    assert_eq!(history.record(4103, 2), Err(HistoryFullError));
    assert_eq!(history.runs, before);
    for id in [4099, 4097, 4096] {
        assert_eq!(history.record(id, 2), Ok(true));
    }
    assert_eq!(history.prefix, 4102);
    assert!(history.runs.is_empty());
    assert_eq!(history.record(4103, 2), Ok(true));
    assert!(!history.contains(4102));
}

#[test]
fn repeated_link_retirements_leave_only_the_disclosed_prefix() {
    let mut strategy = strategy(2, 1);
    let mut registrar = Registrar::default();
    for id in 1..=100 {
        receive(&mut strategy, frame(id, 0)).unwrap();
        used(&mut strategy, &mut registrar, u64::from(id), 1);
        ended(&mut strategy, 1);
        assert_eq!(published(&mut strategy), [u64::from(id)]);
        retirement_delivered(&mut strategy, u64::from(id));
        receive(&mut strategy, frame(id, 0)).unwrap();
        assert_eq!(offer(&strategy, 1), [0]);
        let r = strategy.retirements().unwrap();
        assert!(r.disclosed.runs.is_empty());
        assert!(r.unacknowledged.is_empty());
    }
}

#[test]
fn sparse_history_refuses_a_new_run_but_can_still_close_a_gap() {
    let mut strategy = strategy(2, 1);
    let mut registrar = Registrar::default();
    for i in 1..=64 {
        let id = 2 * i;
        receive(&mut strategy, frame_with(id, 0, cid(i), token(i))).unwrap();
        used(&mut strategy, &mut registrar, id.into(), 1);
        ended(&mut strategy, 1);
        assert_eq!(published(&mut strategy), [u64::from(id)]);
        retirement_delivered(&mut strategy, id.into());
    }
    let extra = frame_with(130, 0, cid(65), token(65));
    let error = receive(&mut strategy, extra).unwrap_err();
    assert_eq!(
        error.transport_error_code(),
        TransportErrorCode::CONNECTION_ID_LIMIT_ERROR
    );
    let NewConnectionIdViolationError::RetirementLimitExceeded { source } = error else {
        panic!("{error:?}")
    };
    assert_eq!((source.unacknowledged(), source.limit()), (0, 1));
    assert_eq!(offer(&strategy, 1), [0]);
    assert!(unacknowledged(&strategy).is_empty());
    receive(&mut strategy, frame_with(1, 0, cid(66), token(66))).unwrap();
    assert_eq!(offer(&strategy, 1), [0, 1]);
    assert_eq!(strategy.retirements().unwrap().disclosed.runs.len(), 63);
}

#[test]
fn a_duplicate_does_not_inherit_excess_retirements_from_an_ended_link() {
    let mut strategy = strategy(2, 1);
    receive(&mut strategy, frame(4, 4)).unwrap();
    assert_eq!(published(&mut strategy), [0]);
    retirement_delivered(&mut strategy, 0);
    receive(&mut strategy, frame(1, 0)).unwrap();
    assert_eq!(published(&mut strategy), [1]);
    retirement_delivered(&mut strategy, 1);
    receive(&mut strategy, frame(5, 4)).unwrap();
    receive(&mut strategy, frame(3, 0)).unwrap();
    assert_eq!(unacknowledged(&strategy), [3]);
    let mut registrar = Registrar::default();
    used(&mut strategy, &mut registrar, 5, 7);
    ended(&mut strategy, 7);
    assert_eq!(unacknowledged(&strategy), [3, 5]);
    assert_eq!(offer(&strategy, 7), [4]);
    receive(&mut strategy, frame(1, 0)).unwrap();
    assert_eq!(offer(&strategy, 7), [4]);
    assert_eq!(unacknowledged(&strategy), [3, 5]);
    assert_eq!(published(&mut strategy), [3, 5]);
    // A known sequence that retires another ID is still subject to the limit.
    let error = receive(&mut strategy, frame(5, 5)).unwrap_err();
    assert!(
        matches!(error,NewConnectionIdViolationError::RetirementLimitExceeded {source}
        if (source.unacknowledged(),source.limit())==(3,1))
    );
}
