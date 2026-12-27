use super::*;
use sakuya_connection::v1::{close::TransportClose, confirmation::HandshakeConfirmation::*};
use sakuya_var_int::VarIntField;
use sakuya_wire_v1::transport_error::TransportErrorCode;

type Table = Paths;

fn ids() -> ConnectionId {
    ConnectionId::new(b"cid").unwrap()
}

fn parameter(limit: u32) -> Option<InitialMaxPathId> {
    Some(InitialMaxPathId::new(PathId::new(limit)))
}

fn budget(limit: u32) -> PathBudget {
    PathBudget::new(
        core::num::NonZeroU64::new(u64::from(limit) + 1).unwrap(),
        None,
    )
    .unwrap()
}

fn table(local: u32, peer: u32) -> Table {
    Table::negotiate(
        Some(budget(local)),
        OnePathAtATime,
        parameter(peer),
        ids(),
        ids(),
        12,
    )
    .unwrap()
    .unwrap()
}

fn prepare(paths: &mut Table) -> Option<PathId> {
    paths
        .prepare_next(
            Confirmed,
            PathId::MAX,
            &mut PathAdmissions::default(),
            |_| Ok::<_, !>(()),
        )
        .unwrap()
}

fn field(path: u32) -> VarIntField<PathId> {
    VarIntField::shortest(PathId::new(path))
}

fn abandon(path: u32) -> PathAbandonFrame {
    PathAbandonFrame::new(
        field(path),
        VarIntField::shortest(TransportErrorCode::NO_ERROR),
    )
}

#[test]
fn absence_and_zero_have_different_meanings() {
    for (local, peer) in [(None, None), (parameter(1), None), (None, parameter(1))] {
        assert!(
            Table::negotiate(
                local.map(|value| budget(value.get().get())),
                OnePathAtATime,
                peer,
                ids(),
                ids(),
                12
            )
            .unwrap()
            .is_none()
        );
    }
    let reserved = PathBudget::new(core::num::NonZeroU64::new(2).unwrap(), parameter(0)).unwrap();
    let mut paths = Table::negotiate(
        Some(reserved),
        OnePathAtATime,
        parameter(0),
        ids(),
        ids(),
        12,
    )
    .unwrap()
    .unwrap();
    assert_eq!(paths.state(PathId::ZERO), Some(State::Open));
    assert_eq!(prepare(&mut paths), None);
    assert!(paths.local_open_blocked());
    paths.sent_max_path_id(&paths.pending_max_path_id().unwrap());
    assert_eq!(prepare(&mut paths), None);
    assert!(
        paths
            .receive_max_path_id(&MaxPathIdFrame::new(field(1)))
            .unwrap()
    );
    assert_eq!(prepare(&mut paths), Some(PathId::new(1)));
}

#[test]
fn invalid_negotiation_maps_to_transport_errors() {
    for (source, destination) in [(ConnectionId::EMPTY, ids()), (ids(), ConnectionId::EMPTY)] {
        let error = Table::negotiate(None, OnePathAtATime, parameter(0), source, destination, 12)
            .unwrap_err();
        assert_eq!(error.code(), TransportErrorCode::PROTOCOL_VIOLATION);
        assert_eq!(error.frame_type(), None);
    }
    let error = Table::negotiate(
        Some(budget(1)),
        OnePathAtATime,
        parameter(1),
        ids(),
        ids(),
        11,
    )
    .unwrap_err();
    assert_eq!(error.code(), TransportErrorCode::TRANSPORT_PARAMETER_ERROR);
}

#[test]
fn preparation_is_incremental_confirmed_and_bounded_by_both_peers_and_the_factory() {
    let mut paths = table(u32::MAX, u32::MAX);
    assert_eq!(paths.nodes.len(), 1);
    assert_eq!(
        paths.prepare_next::<()>(
            NotConfirmed,
            PathId::MAX,
            &mut PathAdmissions::default(),
            |_| unreachable!()
        ),
        Ok(None)
    );
    assert_eq!(
        paths.prepare_next(
            Confirmed,
            PathId::MAX,
            &mut PathAdmissions::default(),
            |_| Err("full")
        ),
        Err("full")
    );
    assert_eq!(paths.nodes.len(), 1);
    assert_eq!(prepare(&mut paths), Some(PathId::new(1)));
    assert_eq!(paths.nodes.len(), 2);
    assert_eq!(
        paths.prepare_next::<()>(
            Confirmed,
            PathId::new(1),
            &mut PathAdmissions::default(),
            |_| unreachable!()
        ),
        Ok(None)
    );
    for mut paths in [table(1, 4), table(4, 1)] {
        assert_eq!(prepare(&mut paths), Some(PathId::new(1)));
        assert_eq!(prepare(&mut paths), None);
    }
}

#[test]
fn reordered_limits_never_shrink_or_reissue_paths() {
    let mut paths = table(3, 1);
    assert!(
        paths
            .receive_max_path_id(&MaxPathIdFrame::new(field(3)))
            .unwrap()
    );
    for earlier in [3, 2, 1] {
        assert!(
            !paths
                .receive_max_path_id(&MaxPathIdFrame::new(field(earlier)))
                .unwrap()
        );
    }
    let invalid = MaxPathIdFrame::new(field(0));
    let error = paths.receive_max_path_id(&invalid).unwrap_err();
    assert_eq!(error.frame_type(), Some(invalid.type_value()));
    assert_eq!(error.code(), TransportErrorCode::PROTOCOL_VIOLATION);
    for path in 1..=3 {
        assert_eq!(prepare(&mut paths), Some(PathId::new(path)));
    }
    assert_eq!(prepare(&mut paths), None);
}

#[test]
fn blocked_reports_are_checked_against_the_target_and_do_not_raise_limits() {
    let mut paths = table(2, 1);
    let path = prepare(&mut paths).unwrap();
    assert!(
        !paths
            .receive_paths_blocked(&PathsBlockedFrame::new(field(1)))
            .unwrap()
    );
    assert!(
        paths
            .receive_paths_blocked(&PathsBlockedFrame::new(field(2)))
            .unwrap()
    );
    let high = PathsBlockedFrame::new(field(3));
    assert_eq!(
        paths.receive_paths_blocked(&high).unwrap_err().frame_type(),
        Some(high.type_value())
    );
    let blocked = |id, seq| {
        PathCidsBlockedFrame::new(field(id), VarIntField::shortest(VarInt::from_u32(seq)))
    };
    assert!(
        paths
            .receive_path_cids_blocked(&blocked(1, 2), |id| {
                assert_eq!(id, path);
                VarInt::from_u32(2)
            })
            .unwrap()
    );
    assert!(matches!(
        paths.receive_path_cids_blocked(&blocked(1, 3), |_| VarInt::from_u32(2)),
        Err(ConnectionError::BlockedSequenceExceeded { .. })
    ));
    assert!(matches!(
        paths.receive_path_cids_blocked(&blocked(3, 0), |_| unreachable!()),
        Err(ConnectionError::PathLimitExceeded { .. })
    ));
    assert!(matches!(
        paths.receive_path_cids_blocked(&blocked(2, 1), |_| unreachable!()),
        Err(ConnectionError::BlockedSequenceExceeded { .. })
    ));
    assert!(paths.sent_abandon(&mut PathAdmissions::default(), path));
    // The entry, without its send side, ignores the hint.
    assert_eq!(paths.target(path), PathIdStatus::Held);
    assert!(!paths.retired(path));
    assert_eq!(prepare(&mut paths), None);
}

#[test]
fn peer_can_abandon_an_unused_id_before_the_limits_converge() {
    let mut paths = table(3, 0);
    assert_eq!(
        paths
            .receive_abandon(&mut PathAdmissions::default(), &abandon(2))
            .unwrap(),
        PeerAbandonAction::Respond
    );
    // The entry of the answer is still there.
    assert_eq!(
        paths
            .receive_abandon(&mut PathAdmissions::default(), &abandon(2))
            .unwrap(),
        PeerAbandonAction::Answered
    );
    assert!(
        paths
            .receive_abandon(&mut PathAdmissions::default(), &abandon(4))
            .is_err()
    );
    paths
        .receive_max_path_id(&MaxPathIdFrame::new(field(3)))
        .unwrap();
    assert_eq!(prepare(&mut paths), Some(PathId::new(1)));
    assert_eq!(prepare(&mut paths), Some(PathId::new(3)));
    assert!(paths.skipped.is_empty());
    assert_eq!(
        paths
            .receive_abandon(&mut PathAdmissions::default(), &abandon(2))
            .unwrap(),
        PeerAbandonAction::Answered
    );
    assert!(paths.release_slot(PathId::new(2)));
    assert_eq!(
        paths
            .receive_abandon(&mut PathAdmissions::default(), &abandon(2))
            .unwrap(),
        PeerAbandonAction::Ignore
    );
}

#[test]
fn unanswered_abandonment_holds_the_slot_until_the_entry_ends_once() {
    let mut paths = table(3, 3);
    let path = prepare(&mut paths).unwrap();
    assert!(paths.validated(path));
    assert!(!paths.validated(path));
    assert!(paths.sent_abandon(&mut PathAdmissions::default(), path));
    assert!(!paths.sent_abandon(&mut PathAdmissions::default(), path));
    assert!(!paths.validated(path));
    assert_eq!(paths.state(path), None);
    assert!(paths.has_open_path());
    // The tree tells an answer from a repeated abandonment.
    for _ in 0..2 {
        assert_eq!(
            paths
                .receive_abandon(&mut PathAdmissions::default(), &abandon(1))
                .unwrap(),
            PeerAbandonAction::Answered
        );
        assert_eq!(paths.state(path), None);
        assert!(!paths.retired(path));
    }
    assert!(paths.release_slot(path));
    assert!(!paths.release_slot(path));
    assert!(paths.retired(path));
    assert_eq!(
        paths
            .receive_abandon(&mut PathAdmissions::default(), &abandon(1))
            .unwrap(),
        PeerAbandonAction::Ignore
    );
    assert_eq!(prepare(&mut paths), Some(PathId::new(2)));
}

#[test]
fn peer_closing_path_zero_keeps_a_validated_alternative() {
    let mut paths = table(1, 1);
    let extra = prepare(&mut paths).unwrap();
    assert!(paths.validated(extra));
    assert_eq!(
        paths
            .receive_abandon(&mut PathAdmissions::default(), &abandon(0))
            .unwrap(),
        PeerAbandonAction::Respond
    );
    assert!(!paths.sent_abandon(&mut PathAdmissions::default(), PathId::ZERO));
    assert!(paths.has_open_path());
    assert!(paths.sent_abandon(&mut PathAdmissions::default(), extra));
    assert!(!paths.has_open_path());
}

#[test]
fn budget_includes_path_zero_and_can_reserve_capacity() {
    use super::budget::PathBudgetError;
    use core::num::NonZeroU64;
    let two = NonZeroU64::new(2).unwrap();
    assert_eq!(
        PathBudget::new(two, parameter(2)),
        Err(PathBudgetError::InitialLimit)
    );
    assert_eq!(
        PathBudget::new(two, None).unwrap().initial().get(),
        PathId::new(1)
    );
    assert_eq!(
        PathBudget::new(NonZeroU64::MAX, None),
        Err(PathBudgetError::TooManyPaths),
    );
    assert_eq!(budget(u32::MAX).initial().get(), PathId::MAX);
    assert_eq!(budget(0).initial().get(), PathId::ZERO);
}

#[test]
fn only_a_current_block_opens_one_reserved_slot_until_advertised() {
    let reserved = PathBudget::new(core::num::NonZeroU64::new(3).unwrap(), parameter(0)).unwrap();
    let mut paths = Table::negotiate(
        Some(reserved),
        OnePathAtATime,
        parameter(10),
        ids(),
        ids(),
        12,
    )
    .unwrap()
    .unwrap();
    let blocked = PathsBlockedFrame::new(field(0));
    assert!(paths.receive_paths_blocked(&blocked).unwrap());
    assert!(paths.receive_paths_blocked(&blocked).unwrap());
    assert!(!paths.local_open_blocked());
    assert_eq!(prepare(&mut paths), None);
    let first = paths.pending_max_path_id().unwrap();
    assert_eq!(first.maximum_path_id().get(), PathId::new(1));
    paths.sent_max_path_id(&first);
    assert_eq!(prepare(&mut paths), Some(PathId::new(1)));
    assert!(!paths.receive_paths_blocked(&blocked).unwrap());
    assert!(paths.pending_max_path_id().is_none());
    assert!(paths.local_open_blocked());
    let second = paths.pending_max_path_id().unwrap();
    assert_eq!(second.maximum_path_id().get(), PathId::new(2));
    paths.sent_max_path_id(&second);
    paths.sent_max_path_id(&first);
    assert_eq!(prepare(&mut paths), Some(PathId::new(2)));
    assert!(!paths.local_open_blocked());
    assert_eq!(prepare(&mut paths), None);
}

#[test]
fn an_abandoned_path_is_charged_until_its_entry_ends_then_replaced_once() {
    let mut paths = table(1, 8);
    let path = prepare(&mut paths).unwrap();
    assert!(paths.sent_abandon(&mut PathAdmissions::default(), path));
    assert!(!paths.local_open_blocked());
    paths
        .receive_abandon(&mut PathAdmissions::default(), &abandon(1))
        .unwrap();
    assert!(!paths.local_open_blocked());
    assert!(paths.pending_max_path_id().is_none());
    assert!(paths.release_slot(path));
    assert!(!paths.release_slot(path));
    let grant = paths.pending_max_path_id().unwrap();
    assert_eq!(grant.maximum_path_id().get(), PathId::new(2));
    paths.sent_max_path_id(&grant);
    assert_eq!(prepare(&mut paths), Some(PathId::new(2)));
    assert_eq!(prepare(&mut paths), None);
    assert!(paths.retired(path));
}

// The entry answering the abandonment of an ID never prepared holds a
// slot (CD「两层路径的生命周期」): its end releases it.
#[test]
fn an_id_never_prepared_holds_a_slot_for_its_answer() {
    let mut paths = table(1, 0);
    assert_eq!(
        paths
            .receive_abandon(&mut PathAdmissions::default(), &abandon(1))
            .unwrap(),
        PeerAbandonAction::Respond
    );
    assert!(paths.pending_max_path_id().is_none());
    assert!(paths.release_slot(PathId::new(1)));
    assert!(!paths.release_slot(PathId::new(1)));
    let grant = paths.pending_max_path_id().unwrap();
    assert_eq!(grant.maximum_path_id().get(), PathId::new(2));
}

// The preparation cursor crosses a hole whose answer is not acknowledged
// yet: the hole's entry still holds its slot, so the local limit stays.
// Only the end of that entry raises it.
#[test]
fn crossing_an_answered_hole_frees_no_slot_until_its_entry_ends() {
    let mut paths = table(2, 2);
    let hole = PathId::new(1);
    assert_eq!(
        paths
            .receive_abandon(&mut PathAdmissions::default(), &abandon(1))
            .unwrap(),
        PeerAbandonAction::Respond
    );
    assert_eq!(prepare(&mut paths), Some(PathId::new(2)));
    assert!(paths.skipped.is_empty());
    assert!(paths.pending_max_path_id().is_none());
    assert!(!paths.local_open_blocked());
    assert!(paths.pending_max_path_id().is_none());
    assert!(paths.release_slot(hole));
    let grant = paths.pending_max_path_id().unwrap();
    assert_eq!(grant.maximum_path_id().get(), PathId::new(3));
    assert!(paths.retired(hole));
}

// A hole whose entry ended before the cursor reaches it costs nothing:
// the release raised the limit, and crossing it raises nothing more.
#[test]
fn a_hole_released_before_the_cursor_reaches_it_is_reclaimed_once() {
    let mut paths = table(2, 2);
    let hole = PathId::new(2);
    paths
        .receive_abandon(&mut PathAdmissions::default(), &abandon(2))
        .unwrap();
    assert!(paths.release_slot(hole));
    let grant = paths.pending_max_path_id().unwrap();
    assert_eq!(grant.maximum_path_id().get(), PathId::new(3));
    paths.sent_max_path_id(&grant);
    paths
        .receive_max_path_id(&MaxPathIdFrame::new(field(3)))
        .unwrap();
    assert_eq!(prepare(&mut paths), Some(PathId::new(1)));
    assert_eq!(prepare(&mut paths), Some(PathId::new(3)));
    assert!(paths.pending_max_path_id().is_none());
    assert!(!paths.local_open_blocked());
    assert_eq!(prepare(&mut paths), None);
}

#[test]
fn an_aggressive_policy_cannot_overcommit_or_reuse_path_ids() {
    #[derive(Debug)]
    struct All;
    impl PathLimitPolicy for All {
        fn increase(&mut self, _: Demand, _: PathId, _: PathId) -> PathId {
            PathId::MAX
        }
    }
    let reserved = PathBudget::new(core::num::NonZeroU64::new(4).unwrap(), parameter(0)).unwrap();
    let mut paths = Paths::<_>::negotiate(Some(reserved), All, parameter(20), ids(), ids(), 12)
        .unwrap()
        .unwrap();
    assert!(paths.local_open_blocked());
    let grant = paths.pending_max_path_id().unwrap();
    assert_eq!(grant.maximum_path_id().get(), PathId::new(3));
    paths.sent_max_path_id(&grant);
    assert!(!paths.local_open_blocked());
    assert_eq!(reserved.ceiling(PathId::MAX, 0, 0), PathId::MAX);
}

#[test]
fn max_path_id_feedback_only_affects_the_latest_outstanding_increase() {
    let reserved = PathBudget::new(core::num::NonZeroU64::new(3).unwrap(), parameter(0)).unwrap();
    let mut paths = Table::negotiate(
        Some(reserved),
        OnePathAtATime,
        parameter(10),
        ids(),
        ids(),
        12,
    )
    .unwrap()
    .unwrap();
    assert!(paths.local_open_blocked());
    let first = paths.pending_max_path_id().unwrap();
    paths.sent_max_path_id(&first);
    paths.lost_max_path_id(PathId::new(1));
    assert_eq!(
        paths.pending_max_path_id().unwrap().maximum_path_id().get(),
        PathId::new(1)
    );
    assert!(paths.local_open_blocked());
    paths.delivered_max_path_id(PathId::new(1));
    let second = paths.pending_max_path_id().unwrap();
    assert_eq!(second.maximum_path_id().get(), PathId::new(2));
    paths.sent_max_path_id(&second);
    paths.lost_max_path_id(PathId::new(1));
    assert!(paths.pending_max_path_id().is_none());
    paths.lost_max_path_id(PathId::new(2));
    assert!(paths.pending_max_path_id().is_some());
    paths.delivered_max_path_id(PathId::new(2));
    paths.lost_max_path_id(PathId::new(2));
    assert!(paths.pending_max_path_id().is_none());
}

#[test]
fn only_live_admissions_can_allocate_a_receiver() {
    let mut admissions = PathAdmissions::default();
    let mut paths = table(4, 4);
    assert!(admissions.admit(&PathId::ZERO));
    assert!(!admissions.admit(&PathId::ZERO));
    assert!(!admissions.admit(&PathId::new(1)));
    assert_eq!(
        paths.prepare_next(
            NotConfirmed,
            PathId::MAX,
            &mut admissions,
            |_| -> Result<(), !> { unreachable!() }
        ),
        Ok(None)
    );
    assert_eq!(
        paths.prepare_next(Confirmed, PathId::MAX, &mut admissions, |_| Err(
            "queue full"
        )),
        Err("queue full")
    );
    assert!(!admissions.admit(&PathId::new(1)));

    let mut submitted = Vec::new();
    for _ in 0..3 {
        paths
            .prepare_next(Confirmed, PathId::MAX, &mut admissions, |id| {
                submitted.push(id);
                Ok::<_, !>(())
            })
            .unwrap();
    }
    assert!(paths.sent_abandon(&mut admissions, submitted[0]));
    paths.receive_abandon(&mut admissions, &abandon(2)).unwrap();
    assert!(!admissions.admit(&submitted[0]));
    assert!(!admissions.admit(&submitted[1]));
    assert!(admissions.admit(&submitted[2]));
    assert!(!admissions.admit(&submitted[2]));
    assert!(!admissions.admit(&PathId::new(4)));
    assert!(admissions.pending.is_empty());
}

#[test]
fn the_running_factory_sees_only_advertised_limits_and_cannot_exceed_them() {
    #[derive(Default)]
    struct Select {
        limit: u32,
        calls: Vec<(PathId, PathId, bool)>,
    }
    impl ConnectionIdFactory for Select {
        type Config = u32;
        fn new(limit: &u32) -> Self {
            Self {
                limit: *limit,
                ..Self::default()
            }
        }
    }
    impl MultipathConnectionIdFactory for Select {
        fn prepare_up_to(&mut self, peer: PathId, local: PathId, confirmed: bool) -> PathId {
            self.calls.push((peer, local, confirmed));
            PathId::new(self.limit)
        }
    }
    let mut paths = Table::negotiate(
        Some(PathBudget::new(core::num::NonZeroU64::new(5).unwrap(), parameter(2)).unwrap()),
        OnePathAtATime,
        parameter(4),
        ids(),
        ids(),
        12,
    )
    .unwrap()
    .unwrap();
    let mut factory = Select::new(&u32::MAX);
    assert_eq!(
        paths.preparation_limit(NotConfirmed, &mut factory),
        PathId::ZERO
    );
    assert!(paths.local_open_blocked());
    assert_eq!(
        paths.preparation_limit(Confirmed, &mut factory),
        PathId::new(2)
    );
    let frame = paths.pending_max_path_id().unwrap();
    paths.sent_max_path_id(&frame);
    assert_eq!(
        paths.preparation_limit(Confirmed, &mut factory),
        PathId::new(3)
    );
    factory.limit = 1;
    assert_eq!(
        paths.preparation_limit(Confirmed, &mut factory),
        PathId::new(1)
    );
    assert_eq!(
        factory.calls,
        [
            (PathId::new(4), PathId::new(2), false),
            (PathId::new(4), PathId::new(2), true),
            (PathId::new(4), PathId::new(3), true),
            (PathId::new(4), PathId::new(3), true),
        ]
    );
    let mut builtin = SequenceMapConnectionIdFactory::new(&Default::default());
    assert_eq!(
        paths.preparation_limit(Confirmed, &mut builtin),
        PathId::new(3)
    );
    assert_eq!(
        table(5, 1).preparation_limit(Confirmed, &mut builtin),
        PathId::new(1)
    );
}

#[test]
fn an_unused_path_answered_once_holds_its_slot_until_the_entry_ends() {
    let mut paths = table(1, 0);
    let mut admissions = PathAdmissions::default();
    for expected in [PeerAbandonAction::Respond, PeerAbandonAction::Answered] {
        assert_eq!(
            paths.receive_abandon(&mut admissions, &abandon(1)).unwrap(),
            expected
        );
    }
    let key = PathId::new(1);
    assert_eq!(paths.state(key), None);
    assert_eq!(paths.target(key), PathIdStatus::Held);
    assert!(paths.release_slot(key));
    assert!(paths.retired(key));
    assert!(!paths.release_slot(key));
    assert_eq!(
        paths.receive_abandon(&mut admissions, &abandon(1)).unwrap(),
        PeerAbandonAction::Ignore
    );
}

#[test]
fn abandoning_an_unused_id_locally_skips_it() {
    let mut paths = table(3, 3);
    let skipped = PathId::new(2);
    assert!(!paths.sent_abandon(&mut PathAdmissions::default(), skipped));
    assert!(paths.ignores_ids(skipped));
    assert_eq!(prepare(&mut paths), Some(PathId::new(1)));
    // The entry carrying the frame held its slot until now.
    assert!(paths.release_slot(skipped));
    assert!(paths.retired(skipped));
}

#[test]
fn hints_never_follow_a_superseded_limit_or_a_missing_connection_id() {
    let mut paths = table(3, 0);
    assert!(paths.request_path_id());
    assert!(!paths.request_path_id());
    assert_eq!(
        paths.pending_paths_blocked(),
        Some(PathsBlockedFrame::new(field(0)))
    );
    paths.sent_paths_blocked();
    assert!(!paths.request_path_id());
    paths.lost_paths_blocked(PathId::ZERO);
    assert!(paths.pending_paths_blocked().is_none());
    assert!(paths.request_path_id());
    paths.delivered_paths_blocked(PathId::ZERO);
    assert!(paths.pending_paths_blocked().is_none());
    assert!(!paths.request_path_id());

    paths
        .receive_max_path_id(&MaxPathIdFrame::new(field(1)))
        .unwrap();
    assert!(!paths.request_path_id());
    assert_eq!(prepare(&mut paths), Some(PathId::new(1)));
    assert!(!paths.request_path_id());
    assert!(paths.validated(PathId::new(1)));
    assert!(paths.request_path_id());
    paths.delivered_paths_blocked(PathId::ZERO);
    assert_eq!(
        paths.pending_paths_blocked(),
        Some(PathsBlockedFrame::new(field(1)))
    );
    paths
        .receive_max_path_id(&MaxPathIdFrame::new(field(2)))
        .unwrap();
    paths.lost_paths_blocked(PathId::new(1));
    assert!(paths.pending_paths_blocked().is_none());
}

#[test]
fn a_first_id_hint_is_only_for_a_prepared_path_without_any_disclosure() {
    let mut paths = table(3, 3);
    let target = PathId::new(1);
    let early = PathId::new(2);
    assert!(!paths.need_first_peer_id(PathId::ZERO));
    assert!(!paths.need_first_peer_id(target));
    paths.received_peer_id(early);
    assert_eq!(prepare(&mut paths), Some(target));
    assert_eq!(prepare(&mut paths), Some(early));
    assert!(!paths.need_first_peer_id(early));
    assert!(paths.need_first_peer_id(target));
    assert!(!paths.need_first_peer_id(target));
    let hint = paths.pending_first_ids().next().unwrap();
    assert_eq!(hint.path_id().get(), target);
    assert_eq!(hint.next_sequence_number().get(), VarInt::ZERO);
    assert!(paths.pending_paths_blocked().is_none());
    assert!(paths.pending_max_path_id().is_none());
    paths.sent_first_id_hint(target);
    paths.lost_first_id_hint(target);
    assert!(paths.need_first_peer_id(target));
    paths.delivered_first_id_hint(target);
    assert!(!paths.need_first_peer_id(target));
    assert!(paths.pending_first_ids().next().is_none());
    paths.received_peer_id(target);
    paths.lost_first_id_hint(target);
    assert!(!paths.need_first_peer_id(target));
    assert!(paths.sent_abandon(&mut PathAdmissions::default(), target));
    paths.delivered_first_id_hint(target);
    assert!(!paths.need_first_peer_id(target));
}

#[test]
fn a_peer_disclosure_or_abandonment_withdraws_only_its_own_hint() {
    let mut paths = table(2, 2);
    let first = prepare(&mut paths).unwrap();
    let second = prepare(&mut paths).unwrap();
    assert!(paths.need_first_peer_id(first));
    assert!(paths.need_first_peer_id(second));
    assert_eq!(paths.pending_first_ids().count(), 2);
    paths.received_peer_id(first);
    assert_eq!(
        paths.pending_first_ids().next().unwrap().path_id().get(),
        second
    );
    paths
        .receive_abandon(&mut PathAdmissions::default(), &abandon(2))
        .unwrap();
    assert!(paths.pending_first_ids().next().is_none());
}

#[test]
fn target_and_limits_report_all_four_statuses_and_current_bounds() {
    let mut paths = table(2, 3);
    let mut admissions = PathAdmissions::default();
    assert_eq!(paths.local_limit(), PathId::new(2));
    assert_eq!(paths.peer_limit(), PathId::new(3));
    assert_eq!(paths.target(PathId::ZERO), PathIdStatus::Live(State::Open));

    let p1 = paths
        .prepare_next(Confirmed, PathId::new(3), &mut admissions, |_| {
            Ok::<_, !>(())
        })
        .unwrap()
        .unwrap();
    assert_eq!(paths.target(p1), PathIdStatus::Live(State::Prepared));
    assert_eq!(paths.target(PathId::new(2)), PathIdStatus::Unused);

    assert!(paths.sent_abandon(&mut admissions, p1));
    assert_eq!(paths.target(p1), PathIdStatus::Held);

    paths.release_slot(p1);
    assert_eq!(paths.target(p1), PathIdStatus::Ended);
}

#[test]
fn a_stalled_factory_skips_a_long_prefix_and_charges_outstanding_answers() {
    let mut paths = table(2, 4096);
    let mut admissions = PathAdmissions::default();
    for id in 1..=2048 {
        paths
            .receive_abandon(&mut admissions, &abandon(id))
            .unwrap();
        assert!(paths.skipped.is_empty());
        assert_eq!(paths.ceiling(), PathId::new(id + 1));
        assert!(paths.release_slot(PathId::new(id)));
        paths.sent_max_path_id(&paths.pending_max_path_id().unwrap());
    }
    assert_eq!(paths.prepared_through, PathId::ZERO);
    assert_eq!(prepare(&mut paths), Some(PathId::new(2049)));
    assert!(!paths.local_open_blocked());
    assert!(paths.retired(PathId::new(2048)));
}

#[test]
fn sparse_abandonments_pause_increases_until_runs_merge() {
    let n = u32::try_from(SPARSE_RUN_BUDGET).unwrap();
    let mut paths = table(2 * n + 2, 2 * n + 2);
    let mut admissions = PathAdmissions::default();
    for i in 1..=n {
        paths
            .receive_abandon(&mut admissions, &abandon(2 * i))
            .unwrap();
        assert_eq!(paths.release_slot(PathId::new(2 * i)), i < n);
        if let Some(frame) = paths.pending_max_path_id() {
            paths.sent_max_path_id(&frame);
        }
    }
    assert!(!paths.local_open_blocked());
    assert_eq!(paths.target(PathId::new(3)), PathIdStatus::Unused);
    paths.receive_abandon(&mut admissions, &abandon(3)).unwrap();
    assert_eq!(paths.skipped.len(), SPARSE_RUN_BUDGET - 1);
    assert!(paths.release_slot(PathId::new(3)));
    assert_eq!(prepare(&mut paths), Some(PathId::new(1)));
    assert_eq!(prepare(&mut paths), Some(PathId::new(5)));
    assert!(!paths.release_slot(PathId::new(2)));
}
