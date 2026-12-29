use super::*;

/// The logical path most tests use.
const PATH: u8 = 0;

fn addr(port: u16) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 1], port))
}

/// The sequence number and address due on the link path over `link`.
fn due(link_paths: &LinkPaths<u8, u16, (u8, u16)>, link: u16) -> Option<(u64, SocketAddr)> {
    link_paths
        .due(|path| *path == PATH, &link)
        .map(|frame| (frame.sequence_number().get().get(), frame.address()))
}

/// Send what is due on `link`, and say which report it was.
fn send(link_paths: &mut LinkPaths<u8, u16, (u8, u16)>, link: u16) -> VarInt {
    let sequence_number = link_paths
        .due(|path| *path == PATH, &link)
        .expect("a report is due")
        .sequence_number()
        .get();
    link_paths.written(sequence_number);
    sequence_number
}

/// A peer that wants reports, on an active link path over the link 1.
fn reporting() -> LinkPaths<u8, u16, (u8, u16)> {
    let mut link_paths = LinkPaths::default();
    assert_eq!(
        link_paths.started(&PATH, &1, (PATH, 1), Some(addr(1)), true),
        ReportsDue::Unchanged,
    );
    assert_eq!(due(&link_paths, 1), None);
    assert_eq!(link_paths.start_reporting(), ReportsDue::Due);
    link_paths
}

#[test]
fn a_link_path_is_reported_once() {
    let mut link_paths = reporting();
    assert_eq!(due(&link_paths, 1), Some((0, addr(1))));
    assert_eq!(link_paths.start_reporting(), ReportsDue::Unchanged);
    let first = send(&mut link_paths, 1);
    assert_eq!(due(&link_paths, 1), None);
    link_paths.delivered(first);
    assert_eq!(link_paths.lost(first), ReportsDue::Unchanged);
    assert_eq!(link_paths.activated(&PATH, Some(&1)), ReportsDue::Unchanged);
    assert_eq!(due(&link_paths, 1), None);
}

#[test]
fn a_lost_report_is_sent_again_on_its_link_path_only() {
    let mut link_paths = reporting();
    let _ = link_paths.started(&PATH, &2, (PATH, 2), Some(addr(2)), false);
    send(&mut link_paths, 2);
    let sent = send(&mut link_paths, 1);
    assert_eq!(link_paths.lost(sent), ReportsDue::Due);
    assert_eq!(link_paths.lost(sent), ReportsDue::Unchanged);
    assert_eq!(due(&link_paths, 1), Some((2, addr(1))));
    assert_eq!(due(&link_paths, 2), None);
}

#[test]
fn a_late_acknowledgment_settles_a_report_that_is_due_again() {
    let mut link_paths = reporting();
    let first = send(&mut link_paths, 1);
    assert_eq!(link_paths.lost(first), ReportsDue::Due);
    link_paths.delivered(first);
    assert_eq!(due(&link_paths, 1), None);
}

#[test]
fn a_candidate_repeats_its_report_with_each_challenge_until_it_arrives() {
    let mut link_paths = reporting();
    let _ = link_paths.started(&PATH, &2, (PATH, 2), Some(addr(2)), false);
    let second = send(&mut link_paths, 2);
    link_paths.challenge_due(&PATH, &2);
    assert_eq!(due(&link_paths, 2), Some((1, addr(2))));
    send(&mut link_paths, 2);
    link_paths.delivered(second);
    link_paths.challenge_due(&PATH, &2);
    assert_eq!(due(&link_paths, 2), None);

    // The active link path has loss detection for that.
    send(&mut link_paths, 1);
    link_paths.challenge_due(&PATH, &1);
    assert_eq!(due(&link_paths, 1), None);
}

#[test]
fn the_active_link_path_has_a_newer_report_than_a_candidate() {
    let mut link_paths = reporting();
    let first = send(&mut link_paths, 1);
    link_paths.delivered(first);
    assert_eq!(
        link_paths.started(&PATH, &2, (PATH, 2), Some(addr(2)), false),
        ReportsDue::Due,
    );
    assert_eq!(due(&link_paths, 2), Some((1, addr(2))));
    assert_eq!(due(&link_paths, 1), Some((2, addr(1))));

    // It is not reported again for what becomes of the candidate.
    send(&mut link_paths, 1);
    let second = send(&mut link_paths, 2);
    link_paths.delivered(second);
    link_paths.ended(&PATH, &2);
    assert_eq!(due(&link_paths, 1), None);
}

#[test]
fn a_candidate_that_becomes_active_gets_the_newest_report() {
    let mut link_paths = reporting();
    send(&mut link_paths, 1);
    let _ = link_paths.started(&PATH, &2, (PATH, 2), Some(addr(2)), false);
    let second = send(&mut link_paths, 2);
    let third = send(&mut link_paths, 1);
    link_paths.delivered(second);
    assert_eq!(link_paths.activated(&PATH, Some(&2)), ReportsDue::Due);
    assert_eq!(due(&link_paths, 2), Some((3, addr(2))));

    // The link path it left is reported no more, though its report is lost.
    assert_eq!(link_paths.lost(third), ReportsDue::Unchanged);
    assert_eq!(due(&link_paths, 1), None);
}

#[test]
fn a_candidate_with_the_newest_report_repeats_it_when_it_becomes_active() {
    // The active link path has no address to report.
    let mut link_paths = LinkPaths::default();
    let _ = link_paths.started(&PATH, &1, (PATH, 1), None, true);
    assert_eq!(link_paths.start_reporting(), ReportsDue::Unchanged);
    let _ = link_paths.started(&PATH, &2, (PATH, 2), Some(addr(2)), false);
    send(&mut link_paths, 2);
    assert_eq!(due(&link_paths, 2), None);
    assert_eq!(link_paths.activated(&PATH, Some(&2)), ReportsDue::Due);
    assert_eq!(due(&link_paths, 2), Some((0, addr(2))));
}

#[test]
fn going_back_to_a_link_path_reports_it_again() {
    let mut link_paths = reporting();
    let first = send(&mut link_paths, 1);
    link_paths.delivered(first);
    let _ = link_paths.started(&PATH, &2, (PATH, 2), Some(addr(2)), false);
    let _ = link_paths.activated(&PATH, Some(&2));
    // The link path left may end first, or the other one become active.
    let _ = link_paths.activated(&PATH, None);
    link_paths.ended(&PATH, &2);
    assert_eq!(link_paths.activated(&PATH, Some(&1)), ReportsDue::Due);
    assert_eq!(due(&link_paths, 1), Some((4, addr(1))));
}

#[test]
fn logical_paths_do_not_renew_each_others_reports() {
    let mut link_paths = reporting();
    send(&mut link_paths, 1);
    let _ = link_paths.started(&1, &1, (1, 1), Some(addr(1)), true);
    let _ = link_paths.started(&1, &2, (1, 2), Some(addr(2)), false);
    assert_eq!(due(&link_paths, 1), None);
    link_paths.ended(&1, &2);
    link_paths.ended(&1, &1);
    assert_eq!(link_paths.paths.len(), 1);
    assert_eq!(link_paths.link_for(&(PATH, 1)), Some(&1),);
    assert_eq!(link_paths.link_for(&(1, 2)), None);
}

#[test]
fn a_peer_without_an_address_is_not_reported() {
    let mut link_paths = LinkPaths::default();
    let _ = link_paths.started(&PATH, &1, (PATH, 1), None, true);
    assert_eq!(link_paths.start_reporting(), ReportsDue::Unchanged);
    assert_eq!(due(&link_paths, 1), None);
    // Another link path of the logical path has one.
    assert_eq!(
        link_paths.started(&PATH, &2, (PATH, 2), Some(addr(2)), false),
        ReportsDue::Due,
    );
    link_paths.ended(&PATH, &2);
}

#[test]
fn the_active_link_path_gets_the_newest_report_when_reporting_starts() {
    let mut link_paths = LinkPaths::default();
    let _ = link_paths.started(&PATH, &1, (PATH, 1), Some(addr(1)), true);
    let _ = link_paths.started(&PATH, &2, (PATH, 2), Some(addr(2)), false);
    assert_eq!(link_paths.start_reporting(), ReportsDue::Due);
    let [active, candidate] = [1, 2].map(|link| due(&link_paths, link).unwrap().0);
    assert!(active > candidate);
}
