//! Two logical paths over one link: how the connection ends with both.

use super::*;

/// Path one over the link of path zero, as when the peer opens it from the
/// address it already uses, with a recovery layer of its own.
fn on_one_link() -> TwoLinks {
    use sakuya_connection::kind::{LinkPath, Recovery};

    let mut links = TwoLinks::prepared();
    links.extra = links.path_zero.clone();
    links.add_path_one();
    links.poll();
    let recovery = Path::below(
        ADDITIONAL_PATH,
        KeyAddress::below::<LinkPath<ClientChoices, Parts>, _, _>(
            links.path_zero.clone(),
            KeyAddress::child::<Recovery<ClientChoices, Parts>, _>(()),
        ),
    );
    assert_eq!(
        links.client.borrow_mut().operate(&recovery, |_| ()),
        Ok(Some(()))
    );
    links
}

#[test]
fn a_connection_with_two_paths_over_one_link_ends_with_its_idle_timeout() {
    let links = on_one_link();
    let handle = ConnectionHandle::new(Rc::clone(&links.client)).unwrap();
    advance_to(common::now() + Duration::from_secs(600));
    assert!(
        links
            .outer
            .poll(&mut *links.client_driver.borrow_mut())
            .is_ready(),
        "the idle timeout ends the connection"
    );
    assert!(matches!(ready(handle.closed()), CloseReason::IdleTimeout));
}

#[test]
fn a_connection_with_two_paths_over_one_link_ends_with_the_link() {
    let links = on_one_link();
    let handle = ConnectionHandle::new(Rc::clone(&links.client)).unwrap();
    common::end_link(&links.path_zero);
    assert!(
        links
            .outer
            .poll(&mut *links.client_driver.borrow_mut())
            .is_ready(),
        "nothing is left to send on"
    );
    let CloseReason::Local(cause) = ready(handle.closed()) else {
        panic!("the connection closes for its last link")
    };
    assert!(matches!(
        *cause,
        sakuya_connection::v1::close::LocalCloseCause::LinkEnded(_)
    ));
}

#[test]
fn a_connection_with_two_paths_over_one_link_can_be_let_go() {
    let links = on_one_link();
    drop(links);
}
