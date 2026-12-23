//! Whether a packet sealed says that sending was limited by the
//! application (RFC 9002 §7.8): the state when it is sealed, and the end of
//! the datagram that takes the window down.

use super::*;
use crate::send_strategy::DatagramLimits;

/// A datagram that the planner left room for, and that nothing holds back.
fn room_for_a_datagram() -> DatagramLimits {
    DatagramLimits {
        link_ceiling: Some(1500),
        peer_max_udp_payload: 65527,
        pmtu_conclusion: 1200,
        anti_amplification_credit: None,
        congestion_window_left: 6000,
        path_challenge_window_left: 6000,
        nothing_in_flight: false,
        pacing_allowance: 2400,
        pacing_release_pending: false,
        probe_permits: 0,
        probe_timeout_backoff: 0,
    }
}

static LARGE: [u8; 1300] = [7; 1300];

fn seal_crypto(
    accounts: &mut Accounts,
    batch: &mut Batch,
    journals: &mut Journals,
    keys: &DirectionKeys<AwsLcBackend>,
    data: &'static [u8],
) {
    let mut datagram = accounts.start(batch, Role::Server, 1500, 1500, false);
    let packet = datagram
        .start_handshake_packet(journals.start_attempt(()), keys, None, scid())
        .unwrap();
    let mut open = packet.open::<InFlightClass>();
    // two bytes of length for the large data
    let frame = CryptoFrame::new(
        VarIntField::shortest(VarInt::ZERO),
        VarIntWidth::Two,
        Bytes::from_static(data),
    )
    .unwrap();
    open.write_frame(frame, Summary::Frame("crypto")).unwrap();
    drop(open);
    assert!(datagram.finish().is_some());
}

fn marked(batch: &mut Batch) -> bool {
    batch
        .take_first()
        .unwrap()
        .handshake
        .unwrap()
        .in_flight
        .unwrap()
        .app_limited
}

#[test]
fn a_packet_sealed_while_limited_by_the_application_says_so() {
    let keys = handshake_keys();
    let mut journals = Journals::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::new(2).unwrap());
    seal_crypto(&mut accounts, &mut batch, &mut journals, &keys, b"before");
    accounts
        .congestion
        .enter_app_limited(&room_for_a_datagram());
    seal_crypto(&mut accounts, &mut batch, &mut journals, &keys, b"after");
    assert!(!marked(&mut batch), "sealed before the planner left room");
    assert!(marked(&mut batch));
    // the window is not used up
    assert!(accounts.congestion.app_limited());
}

#[test]
fn the_datagram_that_takes_the_window_down_is_marked_but_not_the_next() {
    let keys = handshake_keys();
    let mut journals = Journals::new();
    let mut accounts = Accounts::new();
    accounts.pacer.window = Some(1500);
    let mut batch = Batch::new(NonZeroUsize::new(2).unwrap());
    accounts
        .congestion
        .enter_app_limited(&room_for_a_datagram());
    seal_crypto(&mut accounts, &mut batch, &mut journals, &keys, &LARGE);
    // fewer than 1200 bytes of the window of 1500 are left
    assert!(accounts.congestion.window_left(&accounts.pacer) < 1200);
    assert!(!accounts.congestion.app_limited());
    seal_crypto(&mut accounts, &mut batch, &mut journals, &keys, b"next");
    assert!(marked(&mut batch), "marked with the state before its end");
    assert!(!marked(&mut batch));
}
