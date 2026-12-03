//! Requests addressed to nodes that end, are missing or are dropped.

use nitori_driver::request::{HandleRequest, UndeliveredReason};

use super::*;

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
            to_conn(ConnectionRequest::AddEstablished),
            add_path(1),
            add_link_path(1, &a, on_a),
        ],
    );
    log();

    // Ending the link path itself queues the release after this request.
    ask(&mut d, [to_conn(ConnectionRequest::EndConnection)]);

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
    assert_eq!(Rc::strong_count(&existing), 1, "the existing entry is gone");
    assert_eq!(
        d.operate(&KeyAddress::here(), |ConnView { .. }| ()),
        Err(OperateError::Ended),
    );
}

#[test]
#[should_panic(expected = "cannot add a link path after the connection ended")]
fn adding_a_link_path_after_ending_the_connection_panics() {
    let mut d = driver();
    ask(&mut d, [add_path(1)]);
    let a = link_id();
    let (initial, _) = start(&a, 1);
    ask(
        &mut d,
        [
            to_conn(ConnectionRequest::EndConnection),
            add_link_path(1, &a, initial),
        ],
    );
}

#[test]
#[should_panic(expected = "cannot rebuild the established layer after the connection ended")]
fn rebuilding_the_established_layer_after_ending_the_connection_panics() {
    let mut d = driver();
    ask(&mut d, [to_conn(ConnectionRequest::AddEstablished)]);
    ask(
        &mut d,
        [
            to_conn(ConnectionRequest::EndConnection),
            to_conn(ConnectionRequest::RebuildEstablished),
        ],
    );
}

#[test]
#[should_panic(expected = "a rebuild request needs the established layer it replaces")]
fn rebuilding_the_established_layer_after_ending_it_panics() {
    let mut d = driver();
    ask(&mut d, [to_conn(ConnectionRequest::AddEstablished)]);
    ask(
        &mut d,
        [
            to_conn(ConnectionRequest::EndEstablished),
            to_conn(ConnectionRequest::RebuildEstablished),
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
        NodeRequest::new(
            KeyAddress::<Conn, Conn>::child::<Path, _>(key(1)),
            LogicalPathRequest::EndLinkPath(a.clone()),
        ),
        reason,
    );
    <LinkPath as HandleRequest<LinkPath, ConnectionPriority>>::undelivered(
        NodeRequest::new(link_path_at(1, &a), LinkPathRequest::EndRecovery),
        reason,
    );
    assert_eq!(Rc::strong_count(&guard), 1, "the queued start is dropped");
}
