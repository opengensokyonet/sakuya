use super::*;
use crate::paths::budget::{OnePathAtATime, PathBudget};
use HandshakeConfirmation::{Confirmed, NotConfirmed};
use core::{cell::Cell, num::NonZeroU64};
use sakuya_connection::share::PathAdmission;
use sakuya_var_int::VarInt;
use sakuya_wire_multipath::transport_parameter::InitialMaxPathId;
use sakuya_wire_v1::connection_id::ConnectionId;

fn parameter(limit: u32) -> Option<InitialMaxPathId> {
    Some(InitialMaxPathId::new(PathId::new(limit)))
}

fn id(path: u32) -> PathId {
    PathId::new(path)
}

// A negotiated table whose factory allows every path ID up to the limits.
fn table(budget: PathBudget, peer: u32) -> PathTable<OnePathAtATime> {
    let cid = ConnectionId::new(b"cid").unwrap();
    let paths = Paths::negotiate(Some(budget), OnePathAtATime, parameter(peer), cid, cid, 12)
        .unwrap()
        .unwrap();
    PathTable::from_negotiated(paths, PathId::MAX)
}

fn budget(local: u32) -> PathBudget {
    PathBudget::new(NonZeroU64::new(u64::from(local) + 1).unwrap(), None).unwrap()
}

fn paths(table: &mut PathTable<OnePathAtATime>) -> &mut Paths<OnePathAtATime> {
    table.paths_mut().expect("the table is negotiated")
}

// Prepare the next path as the connection does, and run its logical path
// start, which consumes the permission.
fn prepare_started(
    table: &mut PathTable<OnePathAtATime>,
    admissions: &mut PathAdmissions,
) -> PathId {
    let path = table
        .prepare(Confirmed, admissions)
        .expect("a path to prepare");
    assert!(admissions.admit(&path));
    path
}

// Whether the ID let a prepared path go on.
fn disclosed(table: &mut PathTable<OnePathAtATime>, path: PathId) -> bool {
    paths(table).received_peer_id(path)
}

// Claim the next path, counting how often the sender is woken.
fn next(
    table: &mut PathTable<OnePathAtATime>,
    admissions: &PathAdmissions,
) -> (Result<PathId, OpenPathError>, u32) {
    let woken = Cell::new(0);
    let result = table.claim_next(Confirmed, admissions, || woken.set(woken.get() + 1));
    (result, woken.get())
}

fn blocked(reason: OpenPathBlocked) -> Result<PathId, OpenPathError> {
    Err(OpenPathBlockedError { reason }.into())
}

#[test]
fn the_smallest_prepared_path_is_claimed_and_never_twice() {
    let mut table = table(budget(3), 3);
    let mut admissions = PathAdmissions::default();
    for expected in [1, 2, 3] {
        assert_eq!(prepare_started(&mut table, &mut admissions), id(expected));
        disclosed(&mut table, id(expected));
    }
    // A claim is visible to the next one: the same edit claims two paths.
    assert_eq!(next(&mut table, &admissions).0, Ok(id(1)));
    assert_eq!(next(&mut table, &admissions).0, Ok(id(2)));
    assert_eq!(paths(&mut table).state(id(1)), Some(State::Claimed));
    assert_eq!(paths(&mut table).state(id(2)), Some(State::Claimed));
    assert_eq!(paths(&mut table).state(id(3)), Some(State::Prepared));
    assert_eq!(next(&mut table, &admissions).0, Ok(id(3)));
    assert_eq!(
        next(&mut table, &admissions).0,
        blocked(OpenPathBlocked::PeerPathLimit)
    );
    // A claimed path opens as a prepared one does.
    assert!(paths(&mut table).validated(id(2)));
    assert_eq!(paths(&mut table).state(id(2)), Some(State::Open));
    assert!(!paths(&mut table).validated(id(2)));
    // Abandoning a claimed path leaves its phase.
    assert!(paths(&mut table).sent_abandon(&mut admissions, id(1)));
    assert_eq!(paths(&mut table).state(id(1)), None);
}

#[test]
fn an_unconfirmed_handshake_or_unfinished_negotiation_blocks() {
    let mut waiting = PathTable::new_negotiating(Some(budget(2)), OnePathAtATime);
    let admissions = PathAdmissions::default();
    for confirmation in [Confirmed, NotConfirmed] {
        assert_eq!(
            waiting.claim_next(confirmation, &admissions, || ()),
            blocked(OpenPathBlocked::HandshakeUnconfirmed)
        );
    }
    let mut table = table(budget(2), 2);
    assert_eq!(
        table.claim_next(NotConfirmed, &admissions, || ()),
        blocked(OpenPathBlocked::HandshakeUnconfirmed)
    );
}

#[test]
fn without_multipath_no_path_is_claimed() {
    let mut single = PathTable::<OnePathAtATime>::single_path();
    let admissions = PathAdmissions::default();
    assert_eq!(
        single.claim_next(Confirmed, &admissions, || ()),
        Err(MultipathNotNegotiatedError.into())
    );
    assert_eq!(
        single.claim(id(1), &admissions),
        Err(MultipathNotNegotiatedError.into())
    );
}

#[test]
fn the_peers_limit_blocks_and_sends_paths_blocked_once() {
    let mut table = table(budget(3), 0);
    let admissions = PathAdmissions::default();
    assert_eq!(
        next(&mut table, &admissions),
        (blocked(OpenPathBlocked::PeerPathLimit), 1)
    );
    assert!(paths(&mut table).pending_paths_blocked().is_some());
    // The hint is already pending: no second wake.
    assert_eq!(
        next(&mut table, &admissions),
        (blocked(OpenPathBlocked::PeerPathLimit), 0)
    );
}

#[test]
fn the_local_limit_blocks_and_asks_the_policy_for_another_id() {
    let reserved = PathBudget::new(NonZeroU64::new(2).unwrap(), parameter(0)).unwrap();
    let mut table = table(reserved, 5);
    let admissions = PathAdmissions::default();
    assert_eq!(
        next(&mut table, &admissions),
        (blocked(OpenPathBlocked::LocalPathLimit), 1)
    );
    assert!(paths(&mut table).pending_max_path_id().is_some());
    assert!(paths(&mut table).pending_paths_blocked().is_none());
    assert_eq!(
        next(&mut table, &admissions),
        (blocked(OpenPathBlocked::LocalPathLimit), 0)
    );
}

#[test]
fn a_missing_first_peer_id_blocks_and_sends_path_cids_blocked_once() {
    let mut table = table(budget(2), 2);
    let mut admissions = PathAdmissions::default();
    let path = prepare_started(&mut table, &mut admissions);
    assert_eq!(
        next(&mut table, &admissions),
        (blocked(OpenPathBlocked::NoPeerConnectionId), 1)
    );
    let hint = paths(&mut table).pending_first_ids().next().unwrap();
    assert_eq!(hint.path_id().get(), path);
    assert_eq!(hint.next_sequence_number().get(), VarInt::ZERO);
    assert_eq!(
        next(&mut table, &admissions),
        (blocked(OpenPathBlocked::NoPeerConnectionId), 0)
    );
    assert_eq!(paths(&mut table).state(path), Some(State::Prepared));
    // The acknowledged hint is no ID: still blocked, and no new hint.
    paths(&mut table).delivered_first_id_hint(path);
    assert_eq!(
        next(&mut table, &admissions),
        (blocked(OpenPathBlocked::NoPeerConnectionId), 0)
    );
    assert!(disclosed(&mut table, path));
    // A second ID is not the first: nothing new goes on.
    assert!(!disclosed(&mut table, path));
    assert_eq!(next(&mut table, &admissions), (Ok(path), 0));
    // Nor does an ID for a claimed path.
    let mut table = self::table(budget(2), 2);
    let mut admissions = PathAdmissions::default();
    let path = prepare_started(&mut table, &mut admissions);
    assert_eq!(table.claim(path, &admissions), Ok(()));
    assert!(!disclosed(&mut table, path));
}

#[test]
fn a_path_in_preparation_blocks_until_its_logical_path_starts() {
    let mut table = table(budget(2), 2);
    let mut admissions = PathAdmissions::default();
    let path = table.prepare(Confirmed, &mut admissions).unwrap();
    disclosed(&mut table, path);
    assert_eq!(
        next(&mut table, &admissions),
        (blocked(OpenPathBlocked::Preparing), 0)
    );
    assert_eq!(paths(&mut table).state(path), Some(State::Prepared));
    assert!(admissions.admit(&path));
    assert_eq!(next(&mut table, &admissions), (Ok(path), 0));
}

#[test]
fn a_path_not_yet_prepared_blocks_as_preparing_unless_the_factory_stops_short() {
    let mut table = table(budget(3), 3);
    let admissions = PathAdmissions::default();
    assert_eq!(
        next(&mut table, &admissions),
        (blocked(OpenPathBlocked::Preparing), 0)
    );
    // A factory that prepares no further holds the open under the local
    // limit, and no increase of that helps.
    let (_, prepare_through) = table.negotiated_state_mut().unwrap();
    *prepare_through = PathId::ZERO;
    assert_eq!(
        next(&mut table, &admissions),
        (blocked(OpenPathBlocked::LocalPathLimit), 0)
    );
    assert!(paths(&mut table).pending_max_path_id().is_none());
}

#[test]
fn a_path_whose_connection_ids_cannot_be_issued_is_not_claimed() {
    let mut table = table(budget(2), 2);
    let mut admissions = PathAdmissions::default();
    let path = prepare_started(&mut table, &mut admissions);
    disclosed(&mut table, path);
    table.update_local_ids(path, true);
    assert_eq!(
        next(&mut table, &admissions),
        (Err(PathConnectionIdsExhaustedError.into()), 0)
    );
    assert_eq!(paths(&mut table).state(path), Some(State::Prepared));
    assert_eq!(
        table.claim(path, &admissions),
        Err(PathConnectionIdsExhaustedError.into())
    );
    // Only a prepared path is noted: path zero is open, the next is unused.
    table.update_local_ids(PathId::ZERO, true);
    table.update_local_ids(id(2), true);
    assert!(paths(&mut table).no_local_ids.iter().eq([&path]));
    // Abandoning the path forgets it.
    assert!(paths(&mut table).sent_abandon(&mut admissions, path));
    assert!(paths(&mut table).no_local_ids.is_empty());
}

#[test]
fn a_path_with_local_ids_is_claimed_beside_one_without() {
    let mut table = table(budget(3), 3);
    let mut admissions = PathAdmissions::default();
    let first = prepare_started(&mut table, &mut admissions);
    disclosed(&mut table, first);
    let second = prepare_started(&mut table, &mut admissions);
    disclosed(&mut table, second);
    table.update_local_ids(second, true);
    // Only the smallest prepared path counts: the first opens.
    assert_eq!(next(&mut table, &admissions), (Ok(first), 0));
    assert_eq!(
        next(&mut table, &admissions),
        (Err(PathConnectionIdsExhaustedError.into()), 0)
    );
    // A claimed path is not noted, and opening forgets nothing else.
    table.update_local_ids(first, true);
    assert!(paths(&mut table).validated(first));
    assert!(paths(&mut table).no_local_ids.iter().eq([&second]));
}

#[test]
fn a_claimed_path_is_no_longer_there_to_open() {
    let mut table = table(budget(3), 1);
    let mut admissions = PathAdmissions::default();
    let path = prepare_started(&mut table, &mut admissions);
    disclosed(&mut table, path);
    assert_eq!(next(&mut table, &admissions), (Ok(path), 0));
    // Only the peer's limit is left, and that calls for a hint.
    assert_eq!(
        next(&mut table, &admissions),
        (blocked(OpenPathBlocked::PeerPathLimit), 1)
    );
    assert!(paths(&mut table).pending_paths_blocked().is_some());
}

#[test]
fn a_named_path_is_claimed_once_when_prepared() {
    let mut table = table(budget(3), 3);
    let mut admissions = PathAdmissions::default();
    assert_eq!(
        table.claim(id(1), &admissions),
        Err(ClaimPathError::NotPrepared)
    );
    let first = table.prepare(Confirmed, &mut admissions).unwrap();
    assert_eq!(
        table.claim(first, &admissions),
        Err(ClaimPathError::NotPrepared)
    );
    assert!(admissions.admit(&first));
    // Out of order is the client's choice: the second is not prepared yet.
    assert_eq!(
        table.claim(id(2), &admissions),
        Err(ClaimPathError::NotPrepared)
    );
    assert_eq!(table.claim(first, &admissions), Ok(()));
    assert_eq!(paths(&mut table).state(first), Some(State::Claimed));
    assert_eq!(table.claim(first, &admissions), Err(ClaimPathError::Taken));
    // Path zero is open from the start.
    assert_eq!(
        table.claim(PathId::ZERO, &admissions),
        Err(ClaimPathError::Taken)
    );
    assert!(paths(&mut table).validated(first));
    assert_eq!(table.claim(first, &admissions), Err(ClaimPathError::Taken));
    let second = prepare_started(&mut table, &mut admissions);
    assert_eq!(table.claim(second, &admissions), Ok(()));
    assert!(paths(&mut table).sent_abandon(&mut admissions, second));
    assert_eq!(table.claim(second, &admissions), Err(ClaimPathError::Taken));
    let mut waiting = PathTable::new_negotiating(None, OnePathAtATime);
    assert_eq!(
        waiting.claim(id(1), &admissions),
        Err(ClaimPathError::NotPrepared)
    );
}

#[test]
fn a_claimed_path_still_learns_its_first_peer_id() {
    let mut table = table(budget(2), 2);
    let mut admissions = PathAdmissions::default();
    let path = prepare_started(&mut table, &mut admissions);
    assert_eq!(table.claim(path, &admissions), Ok(()));
    assert!(table.request_first_peer_id(path));
    assert!(paths(&mut table).pending_first_ids().next().is_some());
    disclosed(&mut table, path);
    assert!(paths(&mut table).pending_first_ids().next().is_none());
    assert!(!table.request_first_peer_id(path));
}

#[test]
fn losing_the_last_local_id_does_not_hide_another_prepared_path() {
    let mut table = table(budget(2), 2);
    let mut admissions = PathAdmissions::default();
    let first = prepare_started(&mut table, &mut admissions);
    let second = prepare_started(&mut table, &mut admissions);
    disclosed(&mut table, first);
    disclosed(&mut table, second);
    assert!(table.update_local_ids(first, true));
    assert!(!table.update_local_ids(first, true));
    assert_eq!(
        table.claim(first, &admissions),
        Err(PathConnectionIdsExhaustedError.into())
    );
    assert_eq!(next(&mut table, &admissions), (Ok(second), 0));
    assert_eq!(
        next(&mut table, &admissions),
        (Err(PathConnectionIdsExhaustedError.into()), 0)
    );
}
