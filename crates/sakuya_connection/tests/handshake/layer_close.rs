//! Closing the connection from the handle of an established layer: it closes
//! while the layer is the connection's, and leaves a connection alone that
//! went on without the layer.

use std::task::Poll;

use nitori_driver::{request::NodeRequest, structure::KeyAddress};
use nitori_hetero::list_pat;
use sakuya_connection::{
    kind::{ConnectionRequest, StartInitialPath},
    prelude::*,
    v1::{CloseCauseOf, close::LocalCloseCause},
};
use sakuya_stream_v1::connection::{CloseReason, LayerEnd};

use super::{
    Parts, ServerChoices,
    common::AppClose,
    fixtures::poll_now,
    loopback::{Options, ServerRoot, handshake},
};

/// Whether the connection closed for the application's `error`.
fn closed_with(closed: &Poll<CloseReason<CloseCauseOf<ServerChoices, Parts>>>, error: u32) -> bool {
    matches!(
        closed,
        Poll::Ready(CloseReason::Local(cause))
            if matches!(&**cause, LocalCloseCause::Application(AppClose(code)) if *code == error)
    )
}

#[test]
fn a_layer_of_the_connection_closes_it() {
    let mut checked = false;
    handshake(Options::default(), |run| {
        let Poll::Ready(layer) = run.server_established() else {
            return false;
        };
        let handle = run.server_handle().expect("the server runs");
        assert!(poll_now(handle.closed()).is_pending());

        layer.close_connection(AppClose(7));
        // the first reason stays
        layer.close_connection(AppClose(8));
        assert!(closed_with(&poll_now(handle.closed()), 7));
        checked = true;
        true
    });
    assert!(checked);
}

/// The layer ends as one of rejected 0-RTT does, and another takes its place.
#[test]
fn a_layer_that_was_replaced_does_not_close_the_connection() {
    let root = KeyAddress::<ServerRoot, ServerRoot>::here();
    let mut checked = false;
    handshake(Options::default(), |run| {
        let Poll::Ready(layer) = run.server_established() else {
            return false;
        };
        if !run.confirmed() {
            return false;
        }
        run.server()
            .expect("the server runs")
            .borrow_mut()
            .test_lend::<_, StartInitialPath<ServerChoices, Parts>, _>(
                &root,
                |list_pat![requests, _]| {
                    requests.push(NodeRequest::new(
                        root.clone(),
                        ConnectionRequest::test_rebuild_established(),
                    ));
                },
            )
            .expect("the server runs")
            .expect("the server has its root");
        assert!(matches!(
            poll_now(layer.ended()),
            Poll::Ready(LayerEnd::ZeroRttRejected)
        ));

        let handle = run.server_handle().expect("the server runs");
        layer.close_connection(AppClose(7));
        assert!(poll_now(handle.closed()).is_pending());
        handle.close(AppClose(8));
        assert!(closed_with(&poll_now(handle.closed()), 8));
        checked = true;
        true
    });
    assert!(checked);
}
