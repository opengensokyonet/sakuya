//! Requests addressed to nodes that end, are missing or are dropped.

use nitori_driver::request::{HandleRequest, UndeliveredReason};

use super::*;

#[test]
fn expired_reservations_do_not_construct_path_components() {
    let mut d = driver();
    ask(&mut d, [add_path(u32::MAX), add_path(1)]);
    assert_eq!(log(), ["build LogicalPath"]);
    assert_eq!(paths(&mut d), [1]);
}

#[test]
fn ending_the_connection_cancels_queued_path_creation() {
    let mut d = driver();
    ask(
        &mut d,
        [
            to_conn(ConnectionRequest::test_end_connection()),
            add_path(1),
        ],
    );
    assert_eq!(log(), ["end Connection ()"]);
}

#[test]
#[should_panic(expected = "a logical path request must name a live path in its batch")]
fn ending_a_link_path_at_a_nonexistent_logical_path_panics() {
    let mut d = driver();
    ask(&mut d, [end_link_path(1, &link_id())]);
}

#[test]
#[should_panic(expected = "recovery end request targets a nonexistent link path")]
fn ending_recovery_at_a_nonexistent_link_path_panics() {
    let mut d = driver();
    ask(&mut d, [add_path(1), end_recovery(1, &link_id())]);
}

#[test]
fn ending_a_logical_path_obsoletes_queued_requests_for_its_subtree() {
    let mut d = driver();
    let a = link_id();
    let (on_a, _) = start(&a, 1);
    ask(
        &mut d,
        [add_path(1), add_link_path(1, &a, on_a), add_recovery(1, &a)],
    );
    log();

    ask(
        &mut d,
        [
            to_conn(ConnectionRequest::EndLogicalPath(key(1))),
            end_link_path(1, &a),
            move_recovery(1, &a, &link_id()),
            add_recovery(1, &a),
            end_recovery(1, &a),
        ],
    );

    assert_eq!(
        log(),
        [
            "end Recovery above",
            "end LinkPath above",
            "end LogicalPath ()",
            "end LinkEntry ()",
        ],
    );
    assert!(paths(&mut d).is_empty());
    assert!(entries(&mut d).is_empty());
}

#[test]
fn ending_the_connection_obsoletes_queued_rebuilds_additions_and_releases() {
    let mut d = driver();
    let a = link_id();
    let (on_a, existing) = start(&a, 1);
    ask(
        &mut d,
        [
            to_conn(ConnectionRequest::test_add_established()),
            add_path(1),
            add_link_path(1, &a, on_a),
        ],
    );
    log();

    // Ending the link path itself queues the release after this request.
    ask(&mut d, [to_conn(ConnectionRequest::test_end_connection())]);

    assert_eq!(
        log(),
        [
            "end Established above",
            "end LinkPath above",
            "end LogicalPath above",
            "end LinkEntry above",
            "end Connection ()",
        ],
        "the link path's ensuing entry release has no further work",
    );
    drop(d.take_ended().expect("the root ended"));
    assert_eq!(Rc::strong_count(&existing), 1, "the existing entry is gone");
    assert_eq!(
        d.operate(&KeyAddress::here(), |ConnView { .. }| ()),
        Err(OperateError::Ended),
    );
}

#[test]
fn adding_a_link_path_after_ending_the_connection_is_ignored() {
    let mut d = driver();
    ask(&mut d, [add_path(1)]);
    let a = link_id();
    let (initial, guard) = start(&a, 1);
    log();
    ask(
        &mut d,
        [
            to_conn(ConnectionRequest::test_end_connection()),
            add_link_path(1, &a, initial),
        ],
    );
    assert_eq!(
        Rc::strong_count(&guard),
        1,
        "the undelivered start is dropped"
    );
    assert_eq!(log(), ["end LogicalPath above", "end Connection ()"]);
}

#[test]
#[should_panic(expected = "cannot rebuild the established layer after the connection ended")]
fn rebuilding_the_established_layer_after_ending_the_connection_panics() {
    let mut d = driver();
    ask(&mut d, [to_conn(ConnectionRequest::test_add_established())]);
    ask(
        &mut d,
        [
            to_conn(ConnectionRequest::test_end_connection()),
            to_conn(ConnectionRequest::test_rebuild_established()),
        ],
    );
}

#[test]
#[should_panic(expected = "a rebuild request needs the established layer it replaces")]
fn rebuilding_the_established_layer_after_ending_it_panics() {
    let mut d = driver();
    ask(&mut d, [to_conn(ConnectionRequest::test_add_established())]);
    ask(
        &mut d,
        [
            to_conn(ConnectionRequest::test_end_established()),
            to_conn(ConnectionRequest::test_rebuild_established()),
        ],
    );
}

#[test]
fn all_three_handlers_accept_the_driver_dropped_reason() {
    let a = link_id();
    let (initial, guard) = start(&a, 1);
    let reason = UndeliveredReason::DriverDropped;
    // Exercise the three handlers with the driver's terminal reason. A
    // driver drop only queues the root's release in this composition.
    <Conn as HandleRequest<Conn, ConnectionPriority>>::undelivered(
        NodeRequest::<Conn, Conn>::new(
            KeyAddress::here(),
            ConnectionRequest::AddLinkPath {
                path: key(1),
                link: a.clone(),
                start: initial,
            },
        ),
        reason,
    );
    <Path as HandleRequest<Path, ConnectionPriority>>::undelivered(
        NodeRequest::new(Path::at(key(1)), LogicalPathRequest::EndLinkPath(a.clone())),
        reason,
    );
    <LinkPath as HandleRequest<LinkPath, ConnectionPriority>>::undelivered(
        NodeRequest::new(link_path_at(1, &a), LinkPathRequest::EndRecovery),
        reason,
    );
    assert_eq!(Rc::strong_count(&guard), 1, "the queued start is dropped");
}

// An abandoned path's send side has ended: a link path asked for it, such
// as a candidate whose connect completes after the abandonment, is not
// built, nor is its link's entry (RFC 10069 §3.4).
#[test]
fn a_path_without_its_send_side_takes_no_link_path() {
    let mut d = driver();
    let a = link_id();
    let (first, guard) = start(&a, 1);
    ask(&mut d, [add_path(1)]);
    ask(&mut d, [to_conn(ConnectionRequest::EndSendSide(key(1)))]);
    assert_eq!(log(), ["build LogicalPath"]);
    ask(&mut d, [add_link_path(1, &a, first)]);
    assert_eq!(log(), Vec::<String>::new(), "nothing is built");
    assert_eq!(link_paths(&mut d, 1), []);
    assert_eq!(entries(&mut d), []);
    assert_eq!(Rc::strong_count(&guard), 1, "the start's link was dropped");
    assert_eq!(paths(&mut d), [1], "the logical path keeps receiving");
}

#[test]
fn ping_selects_the_active_link_path_of_just_the_requested_path_until_abandonment() {
    use nitori_driver::driver::ViewField;
    use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind::ApplicationData;
    use sakuya_wire_v1::transport_error::TransportErrorCode;

    let mut d = driver();
    let shared = link_id();
    let other = link_id();
    let (mut candidate, _) = start(&other, 1);
    candidate.role = sakuya_connection::role::LinkPathInitialRole::Candidate {
        activate_on_validation: false,
    };
    let ping = |n| to_conn(ConnectionRequest::PingPath { path: key(n) });
    let pending = |d: &mut Driver<Q>, n, link: &Id| {
        d.operate(&link_path_at(n, link), |view| {
            ViewField::<PendingProbePings>::field(&view).is_pending(ApplicationData)
        })
        .unwrap()
        .unwrap()
    };
    ask(
        &mut d,
        [
            ping(1),
            add_path(1),
            add_path(2),
            add_link_path(1, &other, candidate),
            add_link_path(2, &shared, start(&shared, 2).0),
            ping(1),
            add_link_path(1, &shared, start(&shared, 3).0),
        ],
    );
    assert!(!pending(&mut d, 1, &shared));
    assert!(!pending(&mut d, 1, &other));
    ask(&mut d, [ping(1)]);
    assert!(pending(&mut d, 1, &shared));
    assert!(!pending(&mut d, 1, &other));
    assert!(!pending(&mut d, 2, &shared));

    ask(
        &mut d,
        [
            to_conn(ConnectionRequest::AbandonPath {
                path: key(1),
                error: TransportErrorCode::NO_ERROR,
            }),
            ping(1),
            ping(2),
        ],
    );
    assert!(!pending(&mut d, 1, &shared));
    assert!(pending(&mut d, 2, &shared));
    ask(
        &mut d,
        [to_conn(ConnectionRequest::EndSendSide(key(2))), ping(2)],
    );
    assert!(!pending(&mut d, 2, &shared));
}
