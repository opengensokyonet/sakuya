//! The checks every destination connection ID strategy passes.

use sakuya_connection::connection_id::{
    DestinationConnectionIdStrategy,
    sequence_map::{
        SequenceMapDestinationConnectionIdStrategy,
        SequenceMapDestinationConnectionIdStrategyConfig,
    },
};
use sakuya_connection_id_strategy_checks as strategy_checks;
use sakuya_wire_v1::{
    connection_id::{ConnectionId, StatelessResetToken},
    transport_parameters::integer::ActiveConnectionIdLimit,
};
use strategy_checks::RecordingResetTokenRegistrar;

type Instant = u64;

type Checked = SequenceMapDestinationConnectionIdStrategy<u8, RecordingResetTokenRegistrar>;

/// The strategy under check, tracking twice the limit in retirements
/// as RFC 9000 §5.1.2 recommends.
fn new(
    first: ConnectionId,
    first_token: Option<StatelessResetToken>,
    active_limit: ActiveConnectionIdLimit,
) -> Checked {
    let tracked = usize::try_from(active_limit.get().get()).unwrap() * 2;
    let config = SequenceMapDestinationConnectionIdStrategyConfig::new(tracked);
    let mut strategy = Checked::new(&config, active_limit);
    DestinationConnectionIdStrategy::<u8, Instant, _>::on_handshake_connection_id(
        &mut strategy,
        first,
    );
    if let Some(token) = first_token {
        assert!(!first.is_empty());
        DestinationConnectionIdStrategy::<u8, Instant, _>::on_handshake_reset_token(
            &mut strategy,
            token,
        );
    }
    strategy
}

#[test]
fn active_connection_id_limit() {
    strategy_checks::check_active_connection_id_limit::<Instant, u8, _, _>(new);
}

#[test]
fn repeated_new_connection_id() {
    strategy_checks::check_repeated_new_connection_id::<Instant, u8, _, _>(new, 1);
}

#[test]
fn zero_length_rejects_new_connection_id() {
    strategy_checks::check_zero_length_rejects_new_connection_id::<Instant, u8, _, _>(new);
}

#[test]
fn retire_prior_to_leaves_offers() {
    strategy_checks::check_retire_prior_to_leaves_offers::<Instant, u8, _, _>(new, [1, 2]);
}

#[test]
fn no_reuse_across_link_paths() {
    strategy_checks::check_no_reuse_across_link_paths::<Instant, u8, _, _>(new, [1, 2]);
}

#[test]
fn change_of_peer_address_alone() {
    strategy_checks::check_change_of_peer_address_alone::<Instant, u8, _, _>(new, [1, 2]);
}

#[test]
fn token_registered_after_use() {
    strategy_checks::check_token_registered_after_use::<Instant, u8, _, _>(new, 1);
}

#[test]
fn link_path_end_revokes() {
    strategy_checks::check_link_path_end_revokes::<Instant, u8, _, _>(new, [1, 2]);
}

#[test]
fn retire_prior_to_leaves_retirements_waiting() {
    strategy_checks::check_retire_prior_to_leaves_retirements_waiting::<Instant, u8, _, _>(new);
}

#[test]
fn lost_retirement_waits_again() {
    strategy_checks::check_lost_retirement_waits_again::<Instant, u8, _, _>(new);
}

mod variants;
