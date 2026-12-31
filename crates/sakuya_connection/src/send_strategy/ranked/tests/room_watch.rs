//! The wait for the datagram room to change: the generation moves, and the
//! wakers waiting are woken, at each input that may change an answer, and
//! at none other.
use core::sync::atomic::Ordering;

use super::*;

fn woken(count: &Arc<CountingWaker>) -> usize {
    count.0.load(Ordering::SeqCst)
}

/// A core with one active link path told its limits and overheads.
fn watched() -> (Core, Planner) {
    setup(&[], 12_000)
}

#[test]
fn nothing_told_changes_nothing() {
    let (mut core, mut planner) = watched();
    let seen = core.datagram_room_generation();
    let (count, waker) = waker();
    core.wake_on_datagram_room_change(&waker);
    // what was told again, and what no input of the room is
    let _ = planner.observe(limits(12_000));
    let _ = planner.observe(overheads());
    let _ = planner.observe(limits(3_000));
    let _ = planner.observe(PacketOverheads {
        initial: Some(41),
        handshake: None,
        zero_rtt: Some(7),
        expands_every_initial: true,
        ..overheads()
    });
    let _ = planner.role_changed(&mut core, LinkPathRoleKind::Active, &mut Vec::new());
    assert_eq!(core.datagram_room_generation(), seen);
    assert_eq!(woken(&count), 0);
}

#[test]
fn a_link_path_added_changes_the_room() {
    let (mut core, _planner) = watched();
    let seen = core.datagram_room_generation();
    let (count, waker) = waker();
    core.wake_on_datagram_room_change(&waker);
    let _other = core.add_link_path(2, LinkPathRoleKind::Candidate);
    assert_ne!(core.datagram_room_generation(), seen);
    assert_eq!(woken(&count), 1);
}

#[test]
fn a_new_role_changes_the_room() {
    let (mut core, mut planner) = watched();
    let seen = core.datagram_room_generation();
    let (count, waker) = waker();
    core.wake_on_datagram_room_change(&waker);
    let _ = planner.role_changed(&mut core, LinkPathRoleKind::Settling, &mut Vec::new());
    assert_ne!(core.datagram_room_generation(), seen);
    assert_eq!(woken(&count), 1);
}

#[test]
fn a_link_path_ended_changes_the_room() {
    let (mut core, planner) = watched();
    let seen = core.datagram_room_generation();
    let (count, waker) = waker();
    core.wake_on_datagram_room_change(&waker);
    planner.ended(&mut core, &mut Vec::new());
    assert_ne!(core.datagram_room_generation(), seen);
    assert_eq!(woken(&count), 1);
}

#[test]
fn no_more_active_link_paths_changes_the_room() {
    let (mut core, _planner) = watched();
    let seen = core.datagram_room_generation();
    let (count, waker) = waker();
    core.wake_on_datagram_room_change(&waker);
    core.no_more_active_link_paths(CloseReason::IdleTimeout);
    assert_ne!(core.datagram_room_generation(), seen);
    assert_eq!(woken(&count), 1);
}

#[test]
fn close_changes_the_generation_before_the_loan_releases_the_waiter() {
    let (mut core, _planner) = watched();
    let seen = core.datagram_room_generation();
    let (count, waker) = waker();
    let queue = crate::shared::writer_wakes::Queue::default();
    core.wake_on_datagram_room_change(&queue.terminal_task(&waker));
    let loan = queue.hold();
    core.no_more_active_link_paths(CloseReason::IdleTimeout);
    assert_ne!(core.datagram_room_generation(), seen);
    assert_eq!(woken(&count), 0);
    drop(loan);
    assert_eq!(woken(&count), 1);
}

#[test]
fn keys_and_confirmation_change_the_room_once() {
    let (mut core, _planner) = watched();
    let seen = core.datagram_room_generation();
    let _ = core.send_keys_available(EncryptionLevel::OneRtt);
    let after_keys = core.datagram_room_generation();
    assert_ne!(after_keys, seen);
    let _ = core.send_keys_available(EncryptionLevel::OneRtt);
    assert_eq!(core.datagram_room_generation(), after_keys);
    let _ = core.handshake_confirmed();
    let after_confirmation = core.datagram_room_generation();
    assert_ne!(after_confirmation, after_keys);
    let _ = core.handshake_confirmed();
    assert_eq!(core.datagram_room_generation(), after_confirmation);
}

#[test]
fn each_limit_of_the_room_changes_it() {
    let changes: [fn(&mut DatagramLimits); 3] = [
        |limits| limits.link_ceiling = Some(1452),
        |limits| limits.peer_max_udp_payload = 1400,
        |limits| limits.pmtu_conclusion = 1350,
    ];
    for change in changes {
        let (mut core, mut planner) = watched();
        let seen = core.datagram_room_generation();
        let (count, waker) = waker();
        core.wake_on_datagram_room_change(&waker);
        let mut told = limits(12_000);
        change(&mut told);
        let _ = planner.observe(told);
        assert_ne!(core.datagram_room_generation(), seen);
        assert_eq!(woken(&count), 1);
    }
}

#[test]
fn the_first_limits_told_change_the_room() {
    let mut core = Core::new();
    let mut planner = core.add_link_path(1, LinkPathRoleKind::Active);
    let seen = core.datagram_room_generation();
    let _ = planner.observe(limits(12_000));
    assert_ne!(core.datagram_room_generation(), seen);
}

#[test]
fn a_one_rtt_overhead_changes_the_room() {
    let (mut core, mut planner) = watched();
    let seen = core.datagram_room_generation();
    let (count, waker) = waker();
    core.wake_on_datagram_room_change(&waker);
    let _ = planner.observe(PacketOverheads {
        one_rtt: Some(34),
        ..overheads()
    });
    assert_ne!(core.datagram_room_generation(), seen);
    assert_eq!(woken(&count), 1);
}

#[test]
fn a_waker_waiting_twice_is_woken_once() {
    let (mut core, _planner) = watched();
    let (count, waker) = waker();
    core.wake_on_datagram_room_change(&waker);
    core.wake_on_datagram_room_change(&waker);
    core.wake_on_datagram_room_change(&waker.clone());
    let _other = core.add_link_path(2, LinkPathRoleKind::Candidate);
    assert_eq!(woken(&count), 1);
}

#[test]
fn another_task_is_woken_as_well() {
    let (mut core, _planner) = watched();
    let (first, first_waker) = waker();
    let (second, second_waker) = waker();
    core.wake_on_datagram_room_change(&first_waker);
    core.wake_on_datagram_room_change(&second_waker);
    let _other = core.add_link_path(2, LinkPathRoleKind::Candidate);
    assert_eq!((woken(&first), woken(&second)), (1, 1));
}

#[test]
fn a_waker_is_woken_for_one_change_and_waits_again_on_asking() {
    let (mut core, _planner) = watched();
    let (count, waker) = waker();
    core.wake_on_datagram_room_change(&waker);
    let _a = core.add_link_path(2, LinkPathRoleKind::Candidate);
    let _b = core.add_link_path(3, LinkPathRoleKind::Candidate);
    assert_eq!(woken(&count), 1);
    core.wake_on_datagram_room_change(&waker);
    let _c = core.add_link_path(4, LinkPathRoleKind::Candidate);
    assert_eq!(woken(&count), 2);
}

#[test]
fn a_change_after_the_read_is_seen_by_the_generation_read_before() {
    let (mut core, _planner) = watched();
    let seen = core.datagram_room_generation();
    let _room = core.frame_room(&AnyActiveLinkPath, core::iter::empty());
    let _other = core.add_link_path(2, LinkPathRoleKind::Active);
    assert_ne!(core.datagram_room_generation(), seen);
}
