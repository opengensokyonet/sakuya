//! Datagrams with several packets: the Initial of the attempt counts
//! wherever it is in the datagram, and one in a datagram too small for it
//! does not.

use sakuya_wire_v1::header::FIXED_BIT;

use super::*;

/// The client's source connection ID of the packets of [`initial`] and
/// [`zero_rtt`].
const CLIENT_SCID: [u8; 4] = [0xc1; 4];

/// One datagram of `packets`.
fn coalesced(packets: &[Vec<u8>]) -> Vec<u8> {
    packets.concat()
}

pub(super) fn initial_from(scid: &[u8], dcid: ConnectionId, token: &[u8], len: usize) -> Vec<u8> {
    let token = Bytes::copy_from_slice(token);
    datagram(
        |length| {
            LongPacketHeader::initial(
                dcid,
                cid(scid),
                VarIntWidth::Two,
                token.clone(),
                PacketNumberLength::One,
                length,
            )
            .unwrap()
        },
        len,
    )
}

pub(super) fn handshake(dcid: ConnectionId, len: usize) -> Vec<u8> {
    datagram(
        |length| {
            LongPacketHeader::handshake(dcid, cid(&CLIENT_SCID), PacketNumberLength::One, length)
        },
        len,
    )
}

fn invalid_retry_token(check: &Check) -> Vec<u8> {
    let mut token = check
        .tokens()
        .issue_retry(&peer(), &client_dcid(), VERSION, now())
        .unwrap()
        .to_vec();
    *token.last_mut().unwrap() ^= 1;
    token
}

fn admitted(outcome: FirstDatagramOutcome) -> (bool, ReturnedToken) {
    let FirstDatagramOutcome::Admit(admitted) = outcome else {
        panic!("not admitted: {outcome:?}");
    };
    (admitted.born_from_zero_rtt, admitted.token)
}

#[test]
fn an_invalid_retry_token_after_zero_rtt_closes_the_attempt() {
    let mut check = check();
    let token = invalid_retry_token(&check);
    let datagram = coalesced(&[
        zero_rtt(server_cid(), 100),
        protected_initial(server_cid(), &token, 1100),
    ]);
    assert_eq!(datagram.len(), 1200);
    let outcome = check.first_datagram(&datagram, Some(&peer()), IDLE, now());
    assert!(
        matches!(outcome, FirstDatagramOutcome::SendInvalidTokenClose(_)),
        "{outcome:?}"
    );
}

#[test]
fn an_initial_after_other_packets_is_checked_as_a_first_one() {
    let mut check = check();
    let token = AddressTokens::<SocketAddr>::new_token_issuer(check.tokens())
        .issue(&peer(), VERSION, now())
        .unwrap();
    // The Retry policy sees the Initial.
    let without_token = coalesced(&[
        zero_rtt(client_dcid(), 60),
        handshake(client_dcid(), 60),
        initial(client_dcid(), &[], 1080),
    ]);
    let outcome = check.first_datagram(&without_token, Some(&peer()), LOADED, now());
    let FirstDatagramOutcome::SendRetry(retry) = outcome else {
        panic!("no Retry: {outcome:?}");
    };
    verify_retry_integrity_tag(&AwsLcBackend, &client_dcid(), &retry).unwrap();
    // An attempt that has its Initial already is not born from 0-RTT, and
    // its NEW_TOKEN is recorded as used.
    let with_token = coalesced(&[
        zero_rtt(client_dcid(), 60),
        initial(client_dcid(), &token, 1140),
    ]);
    assert_eq!(
        admitted(check.first_datagram(&with_token, Some(&peer()), LOADED, now())),
        (false, ReturnedToken::NewToken(NewTokenAddress::Validated))
    );
    assert_eq!(check.used_new_tokens.len(), 1);
}

#[test]
fn an_initial_in_a_small_datagram_leaves_its_zero_rtt() {
    let mut check = check();
    let token = invalid_retry_token(&check);
    let early = zero_rtt(client_dcid(), 60);
    let initial = initial(client_dcid(), &token, 1139);
    for packets in [
        [early.clone(), initial.clone()],
        [initial.clone(), early.clone()],
    ] {
        let datagram = coalesced(&packets);
        assert_eq!(datagram.len(), 1199);
        assert_eq!(
            admitted(check.first_datagram(&datagram, Some(&peer()), LOADED, now())),
            (true, ReturnedToken::Absent)
        );
    }
    // Two Initials leave nothing.
    let outcome = check.first_datagram(
        &coalesced(&[initial.clone(), initial[..].to_vec()])[..1139],
        Some(&peer()),
        IDLE,
        now(),
    );
    assert_eq!(
        outcome,
        FirstDatagramOutcome::Release(ReleaseReason::TooSmall)
    );
}

#[test]
fn packets_of_other_attempts_in_the_datagram_are_ignored() {
    let mut check = check();
    let token = invalid_retry_token(&check);
    let early = || zero_rtt(client_dcid(), 60);
    let mut other_version = initial(client_dcid(), &token, 1140);
    other_version[1..5].copy_from_slice(&[0x6b, 0x33, 0x43, 0xcf]);
    let mut truncated = initial(client_dcid(), &token, 1141);
    truncated.pop();
    for (what, second) in [
        ("destination", initial(cid(&[9; 8]), &token, 1140)),
        (
            "source",
            initial_from(&[0xc2; 4], client_dcid(), &token, 1140),
        ),
        ("version", other_version),
        ("truncated", truncated),
        ("not a packet", vec![0; 1140]),
    ] {
        let datagram = coalesced(&[early(), second]);
        assert_eq!(datagram.len(), 1200, "{what}");
        assert_eq!(
            admitted(check.first_datagram(&datagram, Some(&peer()), LOADED, now())),
            (true, ReturnedToken::Absent),
            "{what}"
        );
    }
    // What is ignored does not hide what follows it.
    let datagram = coalesced(&[
        early(),
        initial(cid(&[9; 8]), &[], 100),
        protected_initial(client_dcid(), &token, 1040),
    ]);
    assert!(matches!(
        check.first_datagram(&datagram, Some(&peer()), IDLE, now()),
        FirstDatagramOutcome::SendInvalidTokenClose(_)
    ));
}

#[test]
fn a_late_initial_counts_wherever_it_is_in_its_datagram() {
    let mut check = check();
    let token = invalid_retry_token(&check);
    let after_early = |token: &[u8], len: usize| {
        coalesced(&[
            zero_rtt(client_dcid(), 60),
            protected_initial(client_dcid(), token, len - 60),
        ])
    };
    assert_eq!(
        check.late_initial(&after_early(&[], 1200), Some(&peer()), now()),
        LateInitialOutcome::Admit(ReturnedToken::Absent)
    );
    assert!(matches!(
        check.late_initial(&after_early(&token, 1200), Some(&peer()), now()),
        LateInitialOutcome::SendInvalidTokenClose(_)
    ));
    // Too small for an Initial, it carries 0-RTT only.
    assert_eq!(
        check.late_initial(&after_early(&token, 1199), Some(&peer()), now()),
        LateInitialOutcome::Release(ReleaseReason::Unreadable)
    );
}

/// `packet` with its Fixed Bit cleared.
pub(super) fn fixed_bit_cleared(mut packet: Vec<u8>) -> Vec<u8> {
    packet[0] &= !FIXED_BIT;
    packet
}

#[test]
fn an_initial_whose_fixed_bit_is_0_does_not_count() {
    let mut check = check();
    let bad = invalid_retry_token(&check);
    let early = || zero_rtt(client_dcid(), 60);
    // It does not hide the Initial after it.
    let datagram = coalesced(&[
        early(),
        fixed_bit_cleared(initial(client_dcid(), &[], 100)),
        protected_initial(client_dcid(), &bad, 1040),
    ]);
    assert_eq!(datagram.len(), 1200);
    let outcome = check.first_datagram(&datagram, Some(&peer()), IDLE, now());
    assert!(
        matches!(outcome, FirstDatagramOutcome::SendInvalidTokenClose(_)),
        "{outcome:?}"
    );
    // Alone after 0-RTT, it leaves the attempt without an Initial, both when
    // the attempt begins and when it waits for one.
    let datagram = coalesced(&[
        early(),
        fixed_bit_cleared(initial(client_dcid(), &[], 1140)),
    ]);
    assert_eq!(datagram.len(), 1200);
    assert_eq!(
        admitted(check.first_datagram(&datagram, Some(&peer()), LOADED, now())),
        (true, ReturnedToken::Absent)
    );
    assert_eq!(
        check.late_initial(&datagram, Some(&peer()), now()),
        LateInitialOutcome::Release(ReleaseReason::Unreadable)
    );
}

#[test]
fn the_first_of_several_initials_gives_the_token() {
    let mut check = check();
    let bad = invalid_retry_token(&check);
    let datagram = coalesced(&[
        initial(client_dcid(), &[], 200),
        initial(client_dcid(), &bad, 1000),
    ]);
    assert_eq!(
        admitted(check.first_datagram(&datagram, Some(&peer()), IDLE, now())),
        (false, ReturnedToken::Absent)
    );
    let datagram = coalesced(&[
        protected_initial(client_dcid(), &bad, 200),
        initial(client_dcid(), &[], 1000),
    ]);
    assert!(matches!(
        check.first_datagram(&datagram, Some(&peer()), IDLE, now()),
        FirstDatagramOutcome::SendInvalidTokenClose(_)
    ));
}

#[test]
fn clear_early_packets_and_coalesced_initials_follow_the_binding() {
    use sakuya_wire_v1::header::QuicBitReception;
    for clear_first in [true, false] {
        let mut check = check().with_quic_bit_reception(QuicBitReception::Either);
        let early = zero_rtt(client_dcid(), 60);
        let initial = initial(client_dcid(), &[], 1140);
        let datagram = if clear_first {
            coalesced(&[fixed_bit_cleared(early), initial])
        } else {
            coalesced(&[early, fixed_bit_cleared(initial)])
        };
        assert_eq!(
            admitted(check.first_datagram(&datagram, Some(&peer()), IDLE, now())),
            (false, ReturnedToken::Absent)
        );
        assert_eq!(
            check.late_initial(&datagram, Some(&peer()), now()),
            LateInitialOutcome::Admit(ReturnedToken::Absent)
        );
    }
    let mut check = check().with_quic_bit_reception(QuicBitReception::Either);
    let early = fixed_bit_cleared(zero_rtt(client_dcid(), 60));
    assert_eq!(
        admitted(check.first_datagram(&early, Some(&peer()), IDLE, now())),
        (true, ReturnedToken::Absent)
    );
    let packet = fixed_bit_cleared(initial(client_dcid(), &[], 1200));
    assert_eq!(
        check.late_initial(&packet, Some(&peer()), now()),
        LateInitialOutcome::Admit(ReturnedToken::Absent)
    );
    assert_eq!(
        admitted(check.first_datagram(&packet, Some(&peer()), IDLE, now())),
        (false, ReturnedToken::Absent)
    );
}
