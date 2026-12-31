//! Closing the connection while an abandoned path's link path settles.

use super::*;
use sakuya_connection::send_strategy::LinkPathRoleKind;

// The role of the client's link path over `link` on `path`.
fn role(links: &TwoLinks, path: PathId, link: &TestLinkId) -> LinkPathRoleKind {
    let mut client = links.client.borrow_mut();
    link_role!(client, ClientChoices, path, link).expect("the link path is there")
}

// The senders whose 1-RTT keys the client discarded.
fn one_rtt_discarded() -> Vec<Role> {
    use sakuya_wire_v1::encryption_level::EncryptionLevel;

    common::events::recorded(Role::Client)
        .into_iter()
        .filter_map(|event| match event {
            common::events::Recorded::KeyDiscarded(key) if key.level == EncryptionLevel::OneRtt => {
                Some(key.sender)
            }
            _ => None,
        })
        .collect()
}

// The peer abandons path one, and the application closes the connection
// while path one's link path still settles. Path one sends nothing more,
// not even a close packet (RFC 10069 §3.4): its link path drains, while
// path zero's closes with its own close packet. Closing then keeps only
// the receive half of the 1-RTT keys.
#[test]
fn closing_while_an_abandoned_path_settles_keeps_only_the_receive_keys() {
    use sakuya_connection::v1::application_handles::connection::ConnectionHandle;

    let mut links = TwoLinks::new();
    let mut payload = Vec::new();
    abandon(&mut payload);
    links.deliver(2000, &payload);
    assert!(!links.has_send_side());
    let extra = links.extra.clone();
    let path_zero = links.path_zero.clone();
    assert_eq!(
        role(&links, ADDITIONAL_PATH, &extra),
        LinkPathRoleKind::Settling
    );
    assert_eq!(one_rtt_discarded(), []);

    ConnectionHandle::new(links.client.clone())
        .unwrap()
        .close(common::AppClose(7));
    links.poll();
    assert_eq!(one_rtt_discarded(), [Role::Client]);
    assert_eq!(
        role(&links, PathId::ZERO, &path_zero),
        LinkPathRoleKind::Closing
    );
    assert_eq!(
        role(&links, ADDITIONAL_PATH, &extra),
        LinkPathRoleKind::Draining
    );
}
