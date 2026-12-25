use std::{net::SocketAddr, num::NonZeroUsize};

use bytes::Bytes;
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_datagram_routing_v1::route::recognizer::ConnectionIdGenerator;
use sakuya_packet_protection_v1::retry::verify_retry_integrity_tag;
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
use sakuya_wire::header::codec::read_long_header;
use sakuya_wire_v1::connection_id::{ConnectionId, NonEmptyCid, StatelessResetToken};
use sakuya_wire_v1::{
    header::{
        LongPacketHeader, TypeFields, VERSION,
        codec::{read_long_packet, write_long_packet_header},
    },
    packet_number::PacketNumberLength,
};
use time::UtcDateTime;

use super::{
    FirstDatagramOutcome, IncomingLoad, LateInitialOutcome, ReleaseReason, ReturnedToken,
    StatelessCheck,
};
mod coalesced;
mod packet_cutting;

use crate::{
    address_token::{
        AddressTokenKey, AddressTokenLifetimes, AddressTokens, AeadAddressTokens,
        ExactTokenAddressPolicy, NewTokenAddress, NewTokenIssuer,
    },
    quota::ServerQuotas,
    retry::LoadStatelessRetryPolicy,
};

/// Generates the connection ID in its configuration.
struct FixedGenerator(NonEmptyCid);

impl ConnectionIdGenerator for FixedGenerator {
    type Config = NonEmptyCid;

    fn new(config: &NonEmptyCid) -> Self {
        Self(*config)
    }

    fn generate(&mut self) -> (NonEmptyCid, StatelessResetToken) {
        (self.0, StatelessResetToken::from([0; 16]))
    }

    fn stateless_reset_token(_: &NonEmptyCid, _: &NonEmptyCid) -> Option<StatelessResetToken> {
        None
    }
}

type Check = StatelessCheck<
    AeadAddressTokens<AwsLcBackend>,
    LoadStatelessRetryPolicy,
    AwsLcBackend,
    FixedGenerator,
>;

fn cid(bytes: &[u8]) -> ConnectionId {
    ConnectionId::new(bytes).unwrap()
}

fn non_empty_cid(bytes: &[u8]) -> NonEmptyCid {
    NonEmptyCid::try_from(bytes).unwrap()
}

fn server_cid() -> ConnectionId {
    cid(&[0x5e; 8])
}

fn check() -> Check {
    check_generating(non_empty_cid(&[0x5e; 8]))
}

/// A check whose Retry packets give `retry_scid` as their source connection
/// ID.
fn check_generating(retry_scid: NonEmptyCid) -> Check {
    let tokens = AeadAddressTokens::new(
        AwsLcBackend,
        AddressTokenKey::from_bytes(&[3; AddressTokenKey::LEN]),
        AddressTokenLifetimes::default(),
        ExactTokenAddressPolicy,
    )
    .unwrap();
    StatelessCheck::new(
        tokens,
        LoadStatelessRetryPolicy::default(),
        AwsLcBackend,
        retry_scid,
        &ServerQuotas {
            incoming_queue_capacity: NonZeroUsize::new(8).unwrap(),
            zero_rtt_incoming_limit: 2,
            ..ServerQuotas::default()
        },
    )
}

fn now() -> UtcDateTime {
    UtcDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

fn peer() -> SocketAddr {
    "192.0.2.1:4433".parse().unwrap()
}

const IDLE: IncomingLoad = IncomingLoad {
    waiting: 0,
    waiting_born_from_zero_rtt: 0,
};

const LOADED: IncomingLoad = IncomingLoad {
    waiting: 5,
    waiting_born_from_zero_rtt: 0,
};

/// A datagram of `len` bytes holding one long packet with `header`, whose
/// Length covers the rest of the datagram.
fn datagram(header: impl Fn(VarIntField<VarInt>) -> LongPacketHeader, len: usize) -> Vec<u8> {
    let probe = header(VarIntField::new(VarInt::ZERO, VarIntWidth::Two).unwrap());
    let mut written = Vec::new();
    write_long_packet_header(&mut written, probe);
    let length = VarInt::try_from(len - written.len()).unwrap();
    let mut packet = Vec::new();
    write_long_packet_header(
        &mut packet,
        header(VarIntField::new(length, VarIntWidth::Two).unwrap()),
    );
    packet.resize(len, 0);
    packet
}

fn initial(dcid: ConnectionId, token: &[u8], len: usize) -> Vec<u8> {
    let token = Bytes::copy_from_slice(token);
    datagram(
        |length| {
            LongPacketHeader::initial(
                dcid,
                cid(&[0xc1; 4]),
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

/// A validly Initial-protected packet of `len` bytes whose payload is PADDING
/// frames, sealed with the client Initial keys derived from `dcid`.
fn protected_initial(dcid: ConnectionId, token: &[u8], len: usize) -> Vec<u8> {
    use sakuya_packet_protection_v1::{
        backend::AEAD_TAG_LEN,
        header_protection::HeaderProtectionKey,
        initial::{INITIAL_AEAD, InitialSecrets},
        packet_key::PacketKey,
        packet_number::TruncatedPacketNumber,
    };
    use sakuya_wire_v1::packet_number::PacketNumber;

    let secrets = InitialSecrets::derive(&AwsLcBackend, &dcid).unwrap();
    let packet_key = PacketKey::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.client).unwrap();
    let header_key =
        HeaderProtectionKey::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.client).unwrap();

    let pn = PacketNumber::ZERO;
    let truncated = TruncatedPacketNumber::encode(pn, None).unwrap();
    let pn_length = truncated.encoded_len();
    let token = Bytes::copy_from_slice(token);
    let probe = LongPacketHeader::initial(
        dcid,
        cid(&[0xc1; 4]),
        VarIntWidth::Two,
        token.clone(),
        pn_length,
        VarIntField::new(VarInt::ZERO, VarIntWidth::Two).unwrap(),
    )
    .unwrap();
    let mut probe_bytes = Vec::new();
    write_long_packet_header(&mut probe_bytes, probe);
    let length = VarInt::try_from(len - probe_bytes.len()).unwrap();
    let header = LongPacketHeader::initial(
        dcid,
        cid(&[0xc1; 4]),
        VarIntWidth::Two,
        token,
        pn_length,
        VarIntField::new(length, VarIntWidth::Two).unwrap(),
    )
    .unwrap();
    let pn_offset = header.packet_number_offset();
    let mut packet = Vec::with_capacity(len);
    write_long_packet_header(&mut packet, header);
    packet.extend_from_slice(truncated.as_bytes());
    let header_len = packet.len();
    assert!(len >= header_len + AEAD_TAG_LEN);
    packet.resize(len, 0);
    packet_key.seal(pn, &mut packet, header_len).unwrap();
    header_key.apply(&mut packet, pn_offset).unwrap();
    packet
}

fn zero_rtt(dcid: ConnectionId, len: usize) -> Vec<u8> {
    datagram(
        |length| LongPacketHeader::zero_rtt(dcid, cid(&[0xc1; 4]), PacketNumberLength::One, length),
        len,
    )
}

fn client_dcid() -> ConnectionId {
    cid(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08])
}

#[test]
fn a_small_initial_is_released() {
    let outcome = check().first_datagram(
        &initial(client_dcid(), &[], 1199),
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
fn an_initial_without_a_token_is_admitted_when_idle() {
    let outcome = check().first_datagram(
        &initial(client_dcid(), &[], 1200),
        Some(&peer()),
        IDLE,
        now(),
    );
    let FirstDatagramOutcome::Admit(admitted) = outcome else {
        panic!("not admitted: {outcome:?}");
    };
    assert!(!admitted.born_from_zero_rtt);
    assert_eq!(admitted.token, ReturnedToken::Absent);
}

/// The token of a Retry packet.
fn retry_token(retry: &[u8]) -> Bytes {
    let mut input = retry;
    let header = read_long_header(&mut input).unwrap();
    let packet = read_long_packet(&mut input, header).unwrap();
    let TypeFields::Retry { token, .. } = packet.into_fields() else {
        panic!("not a Retry packet");
    };
    Bytes::copy_from_slice(token)
}

/// The source connection ID of a Retry packet.
fn retry_scid(retry: &[u8]) -> ConnectionId {
    let mut input = retry;
    let header = read_long_header(&mut input).unwrap();
    *read_long_packet(&mut input, header).unwrap().scid()
}

#[test]
fn a_loaded_endpoint_retries_and_admits_the_returned_token() {
    let mut check = check();
    let outcome = check.first_datagram(
        &initial(client_dcid(), &[], 1200),
        Some(&peer()),
        LOADED,
        now(),
    );
    let FirstDatagramOutcome::SendRetry(retry) = outcome else {
        panic!("no Retry: {outcome:?}");
    };
    verify_retry_integrity_tag(&AwsLcBackend, &client_dcid(), &retry).unwrap();
    let token = retry_token(&retry);
    assert_eq!(retry_scid(&retry), server_cid());

    let outcome = check.first_datagram(
        &initial(server_cid(), &token, 1200),
        Some(&peer()),
        LOADED,
        now(),
    );
    let FirstDatagramOutcome::Admit(admitted) = outcome else {
        panic!("not admitted: {outcome:?}");
    };
    assert_eq!(
        admitted.token,
        ReturnedToken::Retry {
            original_dcid: client_dcid(),
            retry_scid: server_cid(),
        }
    );
}

#[test]
fn an_invalid_retry_token_closes_the_attempt() {
    let mut check = check();
    let retry = check
        .tokens()
        .issue_retry(&peer(), &client_dcid(), VERSION, now())
        .unwrap();
    let mut token = retry.to_vec();
    let last = token.len() - 1;
    token[last] ^= 1;
    let outcome = check.first_datagram(
        &protected_initial(server_cid(), &token, 1200),
        Some(&peer()),
        IDLE,
        now(),
    );
    assert!(matches!(
        outcome,
        FirstDatagramOutcome::SendInvalidTokenClose(_)
    ));
}

#[test]
fn sending_a_retry_instead_of_admitting_an_initial_leaves_its_new_token_unused() {
    use crate::retry::{StatelessRetryDecision, StatelessRetryInput, StatelessRetryPolicy};

    struct RetryWhenBusy;

    impl StatelessRetryPolicy<SocketAddr> for RetryWhenBusy {
        fn decide(&self, input: &StatelessRetryInput<'_, SocketAddr>) -> StatelessRetryDecision {
            if input.waiting_incoming > 0 {
                StatelessRetryDecision::SendRetry
            } else {
                StatelessRetryDecision::Continue
            }
        }
    }

    let mut check = StatelessCheck::<_, _, _, FixedGenerator>::new(
        check().tokens,
        RetryWhenBusy,
        AwsLcBackend,
        non_empty_cid(&[0x5e; 8]),
        &ServerQuotas::default(),
    );
    let token = AddressTokens::<SocketAddr>::new_token_issuer(check.tokens())
        .issue(&peer(), VERSION, now())
        .unwrap();
    let datagram = initial(client_dcid(), &token, 1200);
    let checked = check.datagrams.first_datagram_unrecorded(
        &check.tokens,
        &datagram,
        Some(&peer()),
        LOADED,
        now(),
        |valid| check.used_new_tokens.available(valid, now()),
    );
    assert!(matches!(
        checked.outcome,
        FirstDatagramOutcome::SendRetry(_)
    ));
    assert!(checked.new_token.is_none());
    assert!(matches!(
        check.first_datagram(&datagram, Some(&peer()), LOADED, now()),
        FirstDatagramOutcome::SendRetry(_)
    ));
    assert!(check.used_new_tokens.is_empty());

    // If the Retry was lost, the client's next Initial can still use
    // the same token.
    let FirstDatagramOutcome::Admit(admitted) =
        check.first_datagram(&datagram, Some(&peer()), IDLE, now())
    else {
        panic!("the retransmission should be admitted");
    };
    assert_eq!(
        admitted.token,
        ReturnedToken::NewToken(NewTokenAddress::Validated)
    );
}

#[test]
fn a_late_initial_can_use_a_new_token_while_another_attempt_is_still_deciding() {
    let mut check = check();
    let token = AddressTokens::<SocketAddr>::new_token_issuer(check.tokens())
        .issue(&peer(), VERSION, now())
        .unwrap();
    let first = initial(client_dcid(), &token, 1200);
    let pending = check.datagrams.first_datagram_unrecorded(
        &check.tokens,
        &first,
        Some(&peer()),
        IDLE,
        now(),
        |valid| check.used_new_tokens.available(valid, now()),
    );
    assert!(matches!(pending.outcome, FirstDatagramOutcome::Admit(_)));
    assert!(check.used_new_tokens.is_empty());

    let other = initial(cid(&[0x43; 8]), &token, 1200);
    assert_eq!(
        check.late_initial(&other, Some(&peer()), now()),
        LateInitialOutcome::Admit(ReturnedToken::NewToken(NewTokenAddress::Validated))
    );
    assert_eq!(
        pending
            .new_token
            .unwrap()
            .record(&mut check.used_new_tokens, now()),
        ReturnedToken::InvalidNewToken
    );
    assert_eq!(check.used_new_tokens.len(), 1);
}

#[test]
fn a_late_initial_does_not_reserve_or_extend_a_new_token() {
    let mut check = check();
    let token = AddressTokens::<SocketAddr>::new_token_issuer(check.tokens())
        .issue(&peer(), VERSION, now())
        .unwrap();
    let datagram = initial(client_dcid(), &token, 1200);
    let mut expires_at = None;
    let checked = check
        .datagrams
        .token_check(&check.tokens)
        .late_datagram_unrecorded(&datagram, Some(&peer()), now(), |valid| {
            expires_at = Some(valid.expires_at);
            check.used_new_tokens.available(valid, now())
        });
    assert_eq!(
        checked.outcome,
        LateInitialOutcome::Admit(ReturnedToken::NewToken(NewTokenAddress::Validated))
    );
    assert!(check.used_new_tokens.is_empty());
    assert_eq!(
        checked
            .new_token
            .unwrap()
            .record(&mut check.used_new_tokens, expires_at.unwrap()),
        ReturnedToken::InvalidNewToken
    );
    assert!(check.used_new_tokens.is_empty());
}

#[test]
fn an_older_sample_cannot_restore_address_validation_after_cleanup() {
    let mut check = check();
    let sampled = now();
    let token = AddressTokens::<SocketAddr>::new_token_issuer(check.tokens())
        .issue(&peer(), VERSION, sampled)
        .unwrap();
    let first = initial(client_dcid(), &token, 1200);
    let late = initial(cid(&[0x43; 8]), &token, 1200);
    let pending = check
        .datagrams
        .token_check(&check.tokens)
        .late_datagram_unrecorded(&late, Some(&peer()), sampled, |valid| {
            check.used_new_tokens.available(valid, sampled)
        })
        .new_token
        .expect("the late Initial inspected the token before it was used");
    assert!(check.used_new_tokens.is_empty());

    let FirstDatagramOutcome::Admit(winner) =
        check.first_datagram(&first, Some(&peer()), LOADED, sampled)
    else {
        panic!("the first registration can use the token");
    };
    assert_eq!(
        winner.token,
        ReturnedToken::NewToken(NewTokenAddress::Validated)
    );
    let valid = pending.validated();
    assert!(!check.used_new_tokens.available(valid, valid.expires_at));
    assert!(check.used_new_tokens.is_empty());

    // The delayed task still holds a pre-expiry sample. Neither committing
    // that decision nor checking the bytes again may recover validation.
    assert_eq!(
        pending.record(&mut check.used_new_tokens, sampled),
        ReturnedToken::InvalidNewToken
    );
    assert_eq!(
        check.late_initial(&late, Some(&peer()), sampled),
        LateInitialOutcome::Admit(ReturnedToken::InvalidNewToken)
    );
    let FirstDatagramOutcome::Admit(idle) =
        check.first_datagram(&first, Some(&peer()), IDLE, sampled)
    else {
        panic!("an idle server admits the unvalidated peer");
    };
    assert_eq!(idle.token, ReturnedToken::InvalidNewToken);
    assert!(matches!(
        check.first_datagram(&first, Some(&peer()), LOADED, sampled),
        FirstDatagramOutcome::SendRetry(_)
    ));
    assert!(check.used_new_tokens.is_empty());
}

#[test]
fn a_new_token_is_accepted_once() {
    let mut check = check();
    let token = AddressTokens::<SocketAddr>::new_token_issuer(check.tokens())
        .issue(&peer(), VERSION, now())
        .unwrap();
    let datagram = initial(client_dcid(), &token, 1200);
    let first = check.first_datagram(&datagram, Some(&peer()), LOADED, now());
    let FirstDatagramOutcome::Admit(admitted) = first else {
        panic!("not admitted: {first:?}");
    };
    assert_eq!(
        admitted.token,
        ReturnedToken::NewToken(NewTokenAddress::Validated)
    );

    // Accepted before, so the address counts as not validated, and the
    // loaded endpoint retries.
    let again = check.first_datagram(&datagram, Some(&peer()), LOADED, now());
    assert!(matches!(again, FirstDatagramOutcome::SendRetry(_)));
    let idle = check.first_datagram(&datagram, Some(&peer()), IDLE, now());
    let FirstDatagramOutcome::Admit(admitted) = idle else {
        panic!("not admitted: {idle:?}");
    };
    assert_eq!(admitted.token, ReturnedToken::InvalidNewToken);
}

#[test]
fn a_peer_a_token_cannot_be_bound_to_gets_no_retry() {
    let mut check = check();
    let token = AddressTokens::<SocketAddr>::new_token_issuer(check.tokens())
        .issue(&peer(), VERSION, now())
        .unwrap();
    let outcome = check.first_datagram::<SocketAddr>(
        &initial(client_dcid(), &token, 1200),
        None,
        LOADED,
        now(),
    );
    let FirstDatagramOutcome::Admit(admitted) = outcome else {
        panic!("not admitted: {outcome:?}");
    };
    assert_eq!(admitted.token, ReturnedToken::InvalidNewToken);
}

#[test]
fn a_first_initial_with_a_short_dcid_is_released() {
    let mut check = check();
    let token = AddressTokens::<SocketAddr>::new_token_issuer(check.tokens())
        .issue(&peer(), VERSION, now())
        .unwrap();
    for len in 0..8 {
        let dcid = cid(&client_dcid().as_bytes()[..len]);
        for token in [&[][..], &token[..], &[7; 20][..]] {
            for load in [IDLE, LOADED] {
                let datagram = protected_initial(dcid, token, 1200);
                assert_eq!(
                    check.first_datagram(&datagram, Some(&peer()), load, now()),
                    FirstDatagramOutcome::Release(ReleaseReason::InitialDcidTooShort),
                    "{len}-byte destination connection ID, {}-byte token",
                    token.len()
                );
            }
        }
    }

    // The released Initial left the NEW_TOKEN token unused.
    let outcome = check.first_datagram(
        &initial(client_dcid(), &token, 1200),
        Some(&peer()),
        LOADED,
        now(),
    );
    let FirstDatagramOutcome::Admit(admitted) = outcome else {
        panic!("not admitted: {outcome:?}");
    };
    assert_eq!(
        admitted.token,
        ReturnedToken::NewToken(NewTokenAddress::Validated)
    );
}

#[test]
fn an_initial_with_a_token_of_no_known_kind_is_admitted_when_it_opens() {
    let mut check = check();
    let token = [7; 20];
    let mut datagram = protected_initial(client_dcid(), &token, 1200);
    let outcome = check.first_datagram(&datagram, Some(&peer()), IDLE, now());
    let FirstDatagramOutcome::Admit(admitted) = outcome else {
        panic!("not admitted: {outcome:?}");
    };
    assert_eq!(admitted.token, ReturnedToken::InvalidNewToken);

    *datagram.last_mut().unwrap() ^= 1;
    assert_eq!(
        check.first_datagram(&datagram, Some(&peer()), IDLE, now()),
        FirstDatagramOutcome::Release(ReleaseReason::Unreadable)
    );
    assert_eq!(
        check.late_initial(&datagram, Some(&peer()), now()),
        LateInitialOutcome::Release(ReleaseReason::Unreadable)
    );
}

#[test]
fn an_initial_with_a_retry_token_is_admitted_whatever_its_dcid_length() {
    for scid in [non_empty_cid(&[0x5e]), non_empty_cid(&[0x5e; 4])] {
        let mut check = check_generating(scid);
        let outcome = check.first_datagram(
            &initial(client_dcid(), &[], 1200),
            Some(&peer()),
            LOADED,
            now(),
        );
        let FirstDatagramOutcome::SendRetry(retry) = outcome else {
            panic!("no Retry: {outcome:?}");
        };
        assert_eq!(retry_scid(&retry), scid.get());
        let token = retry_token(&retry);

        let outcome = check.first_datagram(
            &initial(scid.get(), &token, 1200),
            Some(&peer()),
            LOADED,
            now(),
        );
        let FirstDatagramOutcome::Admit(admitted) = outcome else {
            panic!("not admitted: {outcome:?}");
        };
        assert_eq!(
            admitted.token,
            ReturnedToken::Retry {
                original_dcid: client_dcid(),
                retry_scid: scid.get(),
            }
        );
    }

    let mut check = check();
    let token = check
        .tokens()
        .issue_retry(&peer(), &client_dcid(), VERSION, now())
        .unwrap();
    let outcome = check.first_datagram(
        &initial(ConnectionId::EMPTY, &token, 1200),
        Some(&peer()),
        LOADED,
        now(),
    );
    let FirstDatagramOutcome::Admit(admitted) = outcome else {
        panic!("not admitted: {outcome:?}");
    };
    assert_eq!(
        admitted.token,
        ReturnedToken::Retry {
            original_dcid: client_dcid(),
            retry_scid: ConnectionId::EMPTY,
        }
    );
}

#[test]
fn a_zero_rtt_first_packet_is_admitted_within_its_bounds() {
    let mut check = check();
    let small = zero_rtt(client_dcid(), 60);
    let outcome = check.first_datagram(&small, Some(&peer()), LOADED, now());
    let FirstDatagramOutcome::Admit(admitted) = outcome else {
        panic!("not admitted: {outcome:?}");
    };
    assert!(admitted.born_from_zero_rtt);
    assert_eq!(admitted.token, ReturnedToken::Absent);

    let short_dcid = zero_rtt(cid(&[1, 2, 3, 4]), 60);
    assert_eq!(
        check.first_datagram(&short_dcid, Some(&peer()), IDLE, now()),
        FirstDatagramOutcome::Release(ReleaseReason::ZeroRttDcidTooShort)
    );

    let full = IncomingLoad {
        waiting: 2,
        waiting_born_from_zero_rtt: 2,
    };
    assert_eq!(
        check.first_datagram(&small, Some(&peer()), full, now()),
        FirstDatagramOutcome::Release(ReleaseReason::ZeroRttIncomingLimitReached)
    );
}

#[test]
fn the_new_token_of_a_zero_rtt_attempt_is_recorded_when_its_initial_is_admitted() {
    let mut check = check();
    let token = AddressTokens::<SocketAddr>::new_token_issuer(check.tokens())
        .issue(&peer(), VERSION, now())
        .unwrap();
    let first = check.first_datagram(&zero_rtt(client_dcid(), 60), Some(&peer()), IDLE, now());
    let FirstDatagramOutcome::Admit(admitted) = first else {
        panic!("not admitted: {first:?}");
    };
    assert!(admitted.born_from_zero_rtt);
    assert!(check.used_new_tokens.is_empty());

    let initial = initial(client_dcid(), &token, 1200);
    assert_eq!(
        check.late_initial(&initial, Some(&peer()), now()),
        LateInitialOutcome::Admit(ReturnedToken::NewToken(NewTokenAddress::Validated))
    );
    assert_eq!(check.used_new_tokens.len(), 1);
}

#[test]
fn a_late_initial_is_checked_without_a_retry() {
    let mut check = check();
    let outcome = check.late_initial(&initial(client_dcid(), &[], 1200), Some(&peer()), now());
    assert_eq!(outcome, LateInitialOutcome::Admit(ReturnedToken::Absent));

    let mut token = check
        .tokens()
        .issue_retry(&peer(), &client_dcid(), VERSION, now())
        .unwrap()
        .to_vec();
    token[5] ^= 1;
    let outcome = check.late_initial(
        &protected_initial(server_cid(), &token, 1200),
        Some(&peer()),
        now(),
    );
    assert!(matches!(
        outcome,
        LateInitialOutcome::SendInvalidTokenClose(_)
    ));

    assert_eq!(
        check.late_initial(&zero_rtt(client_dcid(), 1200), Some(&peer()), now()),
        LateInitialOutcome::Release(ReleaseReason::Unreadable)
    );
    assert_eq!(
        check.late_initial(&initial(client_dcid(), &[], 1100), Some(&peer()), now()),
        LateInitialOutcome::Release(ReleaseReason::TooSmall)
    );
}

#[test]
fn an_unreadable_initial_with_an_invalid_retry_token_is_released() {
    let mut check = check();
    let mut token = check
        .tokens()
        .issue_retry(&peer(), &client_dcid(), VERSION, now())
        .unwrap()
        .to_vec();
    *token.last_mut().unwrap() ^= 1;

    let valid = protected_initial(server_cid(), &token, 1200);
    let mut tampered = valid.clone();
    *tampered.last_mut().unwrap() ^= 1;
    let unprotected = initial(server_cid(), &token, 1200);

    let mut coalesced_tampered = zero_rtt(server_cid(), 100);
    let mut second = protected_initial(server_cid(), &token, 1100);
    *second.last_mut().unwrap() ^= 1;
    coalesced_tampered.extend_from_slice(&second);
    assert_eq!(coalesced_tampered.len(), 1200);

    for (label, datagram) in [
        ("unprotected", &unprotected),
        ("tampered tag", &tampered),
        ("coalesced tampered", &coalesced_tampered),
    ] {
        assert_eq!(
            check.first_datagram(datagram, Some(&peer()), IDLE, now()),
            FirstDatagramOutcome::Release(ReleaseReason::Unreadable),
            "first datagram ({label}) must be released as unreadable"
        );
        assert_eq!(
            check.late_initial(datagram, Some(&peer()), now()),
            LateInitialOutcome::Release(ReleaseReason::Unreadable),
            "late Initial ({label}) must be released as unreadable"
        );
    }

    assert!(matches!(
        check.first_datagram(&valid, Some(&peer()), IDLE, now()),
        FirstDatagramOutcome::SendInvalidTokenClose(_)
    ));
    assert!(matches!(
        check.late_initial(&valid, Some(&peer()), now()),
        LateInitialOutcome::SendInvalidTokenClose(_)
    ));
}
