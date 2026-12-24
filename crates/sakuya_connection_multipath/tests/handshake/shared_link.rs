//! A client that opens path one from the address of path zero and then falls
//! silent: how the server ends.

use core::time::Duration;

use nitori_driver::structure::KeyAddress;
use sakuya_connection::{
    kind::{Connection, LinkPath, LogicalPath, PathEntry, Recovery},
    prelude::CloseConnection as _,
};
use sakuya_connection_multipath::application::OpenPaths as _;
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_multipath::path_id::PathId;

use super::{
    ADDITIONAL_PATH, TestLink, advance_to,
    claim_cap::fixture::{ExtParts, ExtServerChoices},
    common,
    path_status::{Cuts, Net},
};

#[test]
fn a_server_ends_after_a_client_with_two_paths_from_one_address_falls_silent() {
    let net = Net::prepared();
    // The ends disclose their connection IDs for path one.
    net.run(30, Cuts::default());
    let _path = net
        .client
        .try_open_path(TestLink(net.pair.client_link.clone()))
        .expect("path one is prepared");
    net.run(50, Cuts::default());

    // The client's packets alone gave the server path one, on the link path
    // zero uses, with a recovery layer of its own.
    type Root = Connection<ExtServerChoices, ExtParts>;
    let recovery = |path: PathId| {
        let at = KeyAddress::<Root, Root>::below::<PathEntry<ExtServerChoices, ExtParts>, _, _>(
            path,
            KeyAddress::below::<LogicalPath<ExtServerChoices, ExtParts>, _, _>(
                (),
                KeyAddress::below::<LinkPath<ExtServerChoices, ExtParts>, _, _>(
                    net.pair.server_link.clone(),
                    KeyAddress::child::<Recovery<ExtServerChoices, ExtParts>, _>(()),
                ),
            ),
        );
        net.pair.server.borrow_mut().operate(&at, |_| ())
    };
    assert_eq!(recovery(PathId::ZERO), Ok(Some(())));
    assert_eq!(recovery(ADDITIONAL_PATH), Ok(Some(())));

    advance_to(common::now() + Duration::from_secs(600));
    assert!(
        net.pair
            .server_outer
            .poll(&mut *net.pair.server_driver.borrow_mut())
            .is_ready(),
        "the idle timeout ends the connection"
    );
    let closed = common::Outer::new().poll(&mut core::pin::pin!(net.server.closed()));
    assert!(matches!(
        closed,
        core::task::Poll::Ready(CloseReason::IdleTimeout)
    ));
}
