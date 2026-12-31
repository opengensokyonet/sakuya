//! Change the owner while the link still borrows the unsent suffix.

use super::*;

#[test]
fn sharing_a_running_driver_keeps_the_pending_send_and_its_timer() {
    let mut server = probe_server(16, true);
    receive_ack_eliciting_pair(&mut server);
    common::plan_sends([
        common::SendOutcome::Accept(1),
        common::SendOutcome::Hold(usize::MAX),
    ]);
    server.poll();
    assert_eq!(common::take_batch_sizes(), [3, 2]);
    let prefix = common::take_sent();
    let [(_, ack)] = prefix.as_slice() else {
        panic!("the link accepted only the first datagram");
    };
    assert_eq!(
        read_ack(&open_short(ack, 0)).largest_acknowledged().get(),
        PacketNumber::new(1).unwrap()
    );

    // Transfer the actual running driver. The next poll uses a different
    // task, but must not initiate another send of the borrowed datagrams.
    let mut shared = server.driver;
    let owner = Outer::new();
    assert!(owner.poll(&mut shared).is_pending());
    assert!(common::take_batch_sizes().is_empty());
    assert!(common::take_sent().is_empty());
    advance_to(ms(1100));
    let old_wakes = server.outer.wakes();
    let new_wakes = owner.wakes();
    common::release_held_send();
    assert_eq!(server.outer.wakes(), old_wakes);
    assert!(owner.wakes() > new_wakes);
    assert!(owner.poll(&mut shared).is_pending());
    assert!(common::take_batch_sizes().is_empty());
    let suffix = common::take_sent();
    let [(first_at, first), (second_at, second)] = suffix.as_slice() else {
        panic!("the link accepted the original pair of probes");
    };
    assert_eq!((*first_at, *second_at), (ms(1100), ms(1100)));
    open_ping(first, 1);
    open_ping(second, 2);

    // A timeout follows acceptance of the suffix, even when the new
    // task has no other work that would bring it back into the driver.
    advance_to(ms(3097));
    assert!(owner.poll(&mut shared).is_pending());
    assert!(common::take_sent().is_empty());
    let wakes = owner.wakes();
    advance_to(ms(3098));
    assert!(owner.wakes() > wakes);
    assert!(owner.poll(&mut shared).is_pending());
    let next = common::take_sent();
    let [(_, first), (_, second)] = next.as_slice() else {
        panic!("exactly two more probes at the next timeout");
    };
    open_ping(first, 3);
    open_ping(second, 4);
}
