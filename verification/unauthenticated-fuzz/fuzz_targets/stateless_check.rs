//! Gives a server's stateless checks the datagrams of clients whose
//! addresses are not validated. The fuzzer composes their packets, changes
//! their bytes, returns the server's own tokens from other addresses, in
//! other versions, late, twice or altered, and moves the clock.
//!
//! Each answer is the one the packets call for as [`PacketCursor`], which a
//! connection cuts datagrams with, reads them, and as a list of the tokens
//! issued says of the token. Nothing is ever sent for a datagram shorter than
//! 1200 bytes. Every Retry and INVALID_TOKEN close packet is verified down to
//! its protected payload and frames.
#![no_main]

use std::{cell::Cell, marker::PhantomData, net::SocketAddr, num::NonZeroUsize, time::Duration};

use libfuzzer_sys::fuzz_target;
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_datagram_routing_v1::route::recognizer::ConnectionIdGenerator;
use sakuya_endpoint_v1::{
    address_token::{
        AddressTokenKey, AddressTokenLifetimes, AddressTokens, AeadAddressTokens,
        ExactTokenAddressPolicy, NewTokenAddress, NewTokenIssuer as _,
    },
    quota::ServerQuotas,
    retry::{PresentedToken, StatelessRetryDecision, StatelessRetryInput, StatelessRetryPolicy},
    stateless_check::{
        AdmittedDatagram, FirstDatagramOutcome, IncomingLoad, LateInitialOutcome, ReleaseReason,
        ReturnedToken, StatelessCheck,
    },
};
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_packet_protection_v1::{
    header_protection::HeaderProtection as _, initial::INITIAL_AEAD,
    packet_key::SingleSpacePacketKey as _, version::VersionProtection,
};
use sakuya_packet_protection_v2::{V1OrV2, V1OrV2Recognizer};
use sakuya_var_int::VarInt;
use sakuya_wire::{header::codec::read_long_header, parts::List};
use sakuya_wire_v1::{
    Part as V1Part,
    connection_id::{ConnectionId, ConnectionIdLength, NonEmptyCid, StatelessResetToken},
    frame::{FrameRun, connection_close::CloseErrorCode, set::Frames},
    header::{
        LongHeaderVersion as _, LongPacketHeader, LongPacketType, TypeFields,
        codec::{read_long_header_identity_for, read_long_packet_for},
    },
    packet_number::{PacketNumber, PacketNumberLength},
    protected_packet::{IntoPacketsError, Packet, PacketCursor, ProtectedPacket},
    transport_error::TransportErrorCode,
};
use time::UtcDateTime;
use unauthenticated_fuzz::{InitialKeys, InitialPacket, Input, opaque_initial, opaque_long_packet};

const RETRY_LIFETIME: Duration = Duration::from_secs(10);
const NEW_TOKEN_LIFETIME: Duration = Duration::from_secs(60);
const ZERO_RTT_LIMIT: usize = 2;
/// The connection ID of every Retry and close the server sends.
const SERVER_CID: [u8; 8] = [0x5e; 8];
/// The first byte of a Retry token.
const RETRY_MARKER: u8 = 1;

/// Generates [`SERVER_CID`] each time.
struct FixedGenerator;

impl ConnectionIdGenerator for FixedGenerator {
    type Config = ();

    fn new((): &()) -> Self {
        Self
    }

    fn generate(&mut self) -> (NonEmptyCid, StatelessResetToken) {
        (
            NonEmptyCid::new(cid(&SERVER_CID)).unwrap(),
            StatelessResetToken::from([0; 16]),
        )
    }

    fn stateless_reset_token((): &(), _: &NonEmptyCid) -> Option<StatelessResetToken> {
        None
    }
}

/// Snapshot of every field passed to [`StatelessRetryPolicy::decide`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Asked {
    token: PresentedToken,
    peer: SocketAddr,
    waiting_incoming: usize,
    incoming_capacity: NonZeroUsize,
}

/// Decides as the fuzzer says, and records all inputs it was asked about.
struct Policy<'a> {
    retries: &'a Cell<bool>,
    asked: &'a Cell<Option<Asked>>,
}

impl StatelessRetryPolicy<SocketAddr> for Policy<'_> {
    fn decide(&self, input: &StatelessRetryInput<'_, SocketAddr>) -> StatelessRetryDecision {
        self.asked.set(Some(Asked {
            token: input.token,
            peer: *input.peer,
            waiting_incoming: input.waiting_incoming,
            incoming_capacity: input.incoming_capacity,
        }));
        if self.retries.get() {
            StatelessRetryDecision::SendRetry
        } else {
            StatelessRetryDecision::Continue
        }
    }
}

fn cid(bytes: &[u8]) -> ConnectionId {
    ConnectionId::new(bytes).unwrap()
}

/// A token the server issued.
struct Token {
    bytes: Vec<u8>,
    version: V1OrV2,
    peer: SocketAddr,
    expires_at: UtcDateTime,
    /// The connection ID a Retry token carries.
    original_dcid: Option<ConnectionId>,
}

/// A generated datagram together with whether any Initial packet inside it was
/// sealed with real Initial packet protection and left undamaged.
struct BuiltDatagram {
    bytes: Vec<u8>,
    /// True when every Initial packet composed into this datagram was sealed
    /// with real client Initial keys derived from its DCID and no post-hoc byte
    /// corruption or truncation touched the datagram.
    initials_protected_intact: bool,
}

/// The attempt a datagram belongs to, as a connection would cut it.
enum Attempt {
    Initial {
        version: V1OrV2,
        dcid: ConnectionId,
        scid: ConnectionId,
        token: Vec<u8>,
    },
    ZeroRtt {
        dcid: ConnectionId,
    },
    SmallInitial,
}

fn attempt(datagram: &[u8]) -> Option<Attempt> {
    let first = read_long_header_identity_for(datagram, &V1OrV2Recognizer)?;
    if !matches!(
        first.packet_type(),
        LongPacketType::Initial | LongPacketType::ZeroRtt
    ) {
        return None;
    }
    let mut bytes = datagram.to_vec();
    let mut cursor =
        PacketCursor::with_versions(ConnectionIdLength::new(8).unwrap(), V1OrV2Recognizer);
    let mut named = None;
    let mut zero_rtt = false;
    while let Some(packet) = cursor.next_packet(&mut bytes) {
        let packet = match packet {
            Ok(Packet::Protected(packet)) => packet,
            Ok(Packet::Retry(..) | Packet::VersionNegotiation(..)) => continue,
            Err(IntoPacketsError::DcidDiffersFromFirst | IntoPacketsError::FixedBitClear) => {
                continue;
            }
            Err(IntoPacketsError::UnreadableBoundary { .. }) => break,
        };
        let (long, bytes) = match &packet {
            ProtectedPacket::Initial(long, bytes)
            | ProtectedPacket::ZeroRtt(long, bytes)
            | ProtectedPacket::Handshake(long, bytes) => (long, bytes),
            ProtectedPacket::OneRtt(..) => continue,
        };
        let names = (long.version_tag(), *long.dcid(), *long.scid());
        if *named.get_or_insert(names) != names {
            continue;
        }
        match long.fields() {
            TypeFields::Initial { token, .. } if datagram.len() >= MIN_DATAGRAM_SIZE => {
                return Some(Attempt::Initial {
                    version: names.0,
                    dcid: names.1,
                    scid: names.2,
                    token: bytes[token.clone()].to_vec(),
                });
            }
            TypeFields::ZeroRtt { .. } => zero_rtt = true,
            _ => {}
        }
    }
    let (_, dcid, _) = named?;
    Some(if zero_rtt {
        Attempt::ZeroRtt { dcid }
    } else {
        Attempt::SmallInitial
    })
}

/// The tokens issued, and a model of the bounded record of accepted NEW_TOKEN
/// tokens (including capacity eviction of the earliest-expiring entry).
struct Issued {
    tokens: Vec<Token>,
    latest: UtcDateTime,
    used_capacity: usize,
    /// `(token_index, expires_at)` currently remembered in the replay table.
    /// Every NEW_TOKEN is issued with a distinct `expires_at`, so earliest-expiry
    /// eviction is deterministic without inspecting token internals.
    used_records: Vec<(usize, UtcDateTime)>,
}

/// What a returned token is worth.
enum Worth {
    /// The Initial carries an invalid Retry token and calls for an
    /// INVALID_TOKEN close (or silent drop if the Initial fails decryption).
    Close,
    /// What the attempt is told, and the NEW_TOKEN index it uses up if admitted.
    Told(ReturnedToken, Option<usize>),
}

impl Issued {
    fn forget_expired(&mut self) {
        let latest = self.latest;
        self.used_records.retain(|&(_, exp)| exp > latest);
    }

    fn worth(
        &mut self,
        bytes: &[u8],
        version: V1OrV2,
        dcid: ConnectionId,
        peer: Option<&SocketAddr>,
        now: UtcDateTime,
    ) -> Worth {
        if bytes.is_empty() {
            return Worth::Told(ReturnedToken::Absent, None);
        }
        let Some(peer) = peer else {
            return Worth::Told(ReturnedToken::InvalidNewToken, None);
        };
        let found = self
            .tokens
            .iter()
            .position(|token| token.bytes == bytes)
            .filter(|&at| self.tokens[at].version == version && now < self.tokens[at].expires_at);
        if let Some(at) = found {
            let token = &self.tokens[at];
            if let Some(original_dcid) = token.original_dcid {
                if token.peer == *peer {
                    let retry_scid = dcid;
                    return Worth::Told(
                        ReturnedToken::Retry {
                            original_dcid,
                            retry_scid,
                        },
                        None,
                    );
                }
            } else if token.peer.ip() == peer.ip() {
                let expires_at = token.expires_at;
                self.latest = self.latest.max(now);
                self.forget_expired();
                let already_used = self.used_records.iter().any(|&(idx, _)| idx == at);
                if !already_used && self.latest < expires_at {
                    let told = ReturnedToken::NewToken(NewTokenAddress::Validated);
                    return Worth::Told(told, Some(at));
                }
            }
        }
        if bytes[0] == RETRY_MARKER {
            Worth::Close
        } else {
            Worth::Told(ReturnedToken::InvalidNewToken, None)
        }
    }

    /// Mirrors `UsedNewTokens::accept_once`: sweeps expired entries, evicts the
    /// earliest-expiring entry when at capacity, and records `at`.
    fn record_used(&mut self, at: usize, now: UtcDateTime) {
        self.latest = self.latest.max(now);
        self.forget_expired();
        let expires_at = self.tokens[at].expires_at;
        assert!(self.latest < expires_at);
        assert!(!self.used_records.iter().any(|&(idx, _)| idx == at));
        if self.used_records.len() >= self.used_capacity {
            let earliest_pos = self
                .used_records
                .iter()
                .enumerate()
                .min_by_key(|&(_, &(_, exp))| exp)
                .map(|(pos, _)| pos)
                .expect("capacity is non-zero");
            self.used_records.swap_remove(earliest_pos);
        }
        self.used_records.push((at, expires_at));
    }
}

/// Makes the datagram of a client that goes by `version`, `dcid` and `scid`,
/// apart from what the input changes.
fn datagram(input: &mut Input<'_>, tokens: &[Token]) -> BuiltDatagram {
    let shape = input.byte();
    let version = if shape & 1 == 0 {
        V1OrV2::V1
    } else {
        V1OrV2::V2
    };
    let dcids: [&[u8]; 4] = [&[0x83; 8], &SERVER_CID, &[0x83; 7], &[0x83; 20]];
    let scids: [&[u8]; 4] = [&[0xc1; 4], &[], &[0xc2; 4], &[0xc1; 20]];
    let names = input.byte();
    let dcid = cid(dcids[usize::from(names & 3)]);
    let scid = cid(scids[usize::from(names >> 2 & 3)]);
    let mut bytes = Vec::new();
    let mut initials_protected_intact = true;
    for _ in 0..=shape >> 1 & 3 {
        let kind = input.byte();
        // One packet in eight is of another attempt.
        let (mut version, mut dcid, mut scid) = (version, dcid, scid);
        match kind >> 4 {
            0 => dcid = cid(dcids[usize::from(input.byte() % 4)]),
            1 => scid = cid(scids[usize::from(input.byte() % 4)]),
            2 if version.is_v1() => version = V1OrV2::V2,
            2 => version = V1OrV2::V1,
            _ => {}
        }
        let at = bytes.len();
        let body = vec![0x0b; 20 + usize::from(input.byte())];
        match kind & 0x0f {
            0..=7 => {
                let token_pick = input.byte();
                let mut token = match token_pick {
                    0..=63 => Vec::new(),
                    64..=95 => {
                        let len = usize::from(input.byte());
                        input.bytes(len).to_vec()
                    }
                    _ if tokens.is_empty() => Vec::new(),
                    _ => tokens[input.below(tokens.len())].bytes.clone(),
                };
                if input.byte() & 0xe0 == 0xe0 && !token.is_empty() {
                    let at = input.below(token.len());
                    token[at] ^= input.byte();
                    if input.byte() & 0xc0 == 0xc0 {
                        token.truncate(input.below(token.len()));
                    }
                }
                // Half the Initials carry real Initial packet protection (PING + PADDING)
                // so that an endpoint which verifies Initial decryption before sending
                // INVALID_TOKEN still produces a close packet for us to verify; the other
                // half carry opaque unencrypted bytes to exercise damaged/unopenable inputs.
                if kind & 0x04 == 0 {
                    let keys = InitialKeys::new(version, &dcid);
                    let frames = [0x01u8, 0x00, 0x00, 0x00];
                    let initial = InitialPacket {
                        dcid,
                        scid,
                        token: &token,
                        number: 0,
                        number_length: PacketNumberLength::One,
                        reserved: 0,
                        frames: &frames,
                    };
                    bytes.extend_from_slice(&initial.protect(&keys));
                } else {
                    initials_protected_intact = false;
                    bytes.extend_from_slice(&opaque_initial(version, dcid, scid, &token, &body));
                }
            }
            8..=11 => bytes.extend_from_slice(&opaque_long_packet(
                |number, length| {
                    LongPacketHeader::zero_rtt_for(version, dcid, scid, number, length)
                },
                &body,
            )),
            12 => bytes.extend_from_slice(&opaque_long_packet(
                |number, length| {
                    LongPacketHeader::handshake_for(version, dcid, scid, number, length)
                },
                &body,
            )),
            13 => {
                // a Retry, which takes the rest of the datagram
                let retry = version.encode_long_packet_type(LongPacketType::Retry);
                bytes.push(0xc0 | retry << 4);
                bytes.extend_from_slice(&version.version().to_be_bytes());
                bytes.push(dcid.as_bytes().len() as u8);
                bytes.extend_from_slice(dcid.as_bytes());
                bytes.push(scid.as_bytes().len() as u8);
                bytes.extend_from_slice(scid.as_bytes());
                bytes.extend_from_slice(&body);
            }
            14 => {
                bytes.push(0x40);
                bytes.extend_from_slice(dcid.as_bytes());
                bytes.extend_from_slice(&body);
            }
            _ => {
                let len = usize::from(input.byte());
                bytes.extend_from_slice(input.bytes(len));
            }
        }
        if kind & 0x80 != 0 && input.byte() & 0xe0 == 0xe0 && at < bytes.len() {
            // the Fixed Bit
            bytes[at] &= !0x40;
            initials_protected_intact = false;
        }
    }
    match shape >> 3 & 7 {
        0 => {}
        1 => bytes.resize(MIN_DATAGRAM_SIZE - 1, 0),
        2 => {
            bytes.truncate(input.below(bytes.len() + 1));
            initials_protected_intact = false;
        }
        _ => bytes.resize(bytes.len().max(MIN_DATAGRAM_SIZE), 0),
    }
    if shape & 0xc0 == 0xc0 && !bytes.is_empty() {
        initials_protected_intact = false;
        for _ in 0..=input.byte() % 4 {
            let at = input.below(bytes.len());
            bytes[at] ^= input.byte();
        }
    }
    BuiltDatagram {
        bytes,
        initials_protected_intact,
    }
}

/// Checks common outer properties of a stateless response sent to `scid`.
fn check_response(packet: &[u8], version: V1OrV2, scid: ConnectionId, request: usize) {
    assert!(request >= MIN_DATAGRAM_SIZE);
    assert!(packet.len() <= request, "the response amplifies");
    let mut input = packet;
    let header = read_long_header(&mut input).unwrap();
    assert_eq!(header.version(), version.version());
    assert_eq!(header.dcid().as_bytes(), scid.as_bytes());
    assert_eq!(header.scid().as_bytes(), SERVER_CID);
}

/// Decrypts an INVALID_TOKEN Initial close packet with server Initial keys
/// derived from the client's `client_dcid` (RFC 9001 §5.2), and verifies its
/// packet type, empty token, packet number 0, cleared reserved bits, and
/// CONNECTION_CLOSE(INVALID_TOKEN) frame (RFC 9000 §8.1.2, §19.19).
fn check_invalid_token_close(
    close: &[u8],
    version: V1OrV2,
    client_dcid: ConnectionId,
    client_scid: ConnectionId,
    request: usize,
) {
    check_response(close, version, client_scid, request);
    let mut rest = close;
    let header = read_long_header(&mut rest).unwrap();
    let packet = read_long_packet_for(&mut rest, header, &V1OrV2Recognizer).unwrap();
    assert!(rest.is_empty(), "close datagram must contain one packet");
    assert_eq!(packet.packet_type(), LongPacketType::Initial);
    assert!(packet.fixed_bit(), "close Initial must set Fixed Bit");
    assert_eq!(packet.version_tag(), version);
    let TypeFields::Initial {
        token,
        bounds,
        protected: _,
    } = packet.fields()
    else {
        panic!("expected Initial fields in close packet");
    };
    assert!(token.is_empty(), "server Initial must carry empty token");
    assert_eq!(bounds.end(), close.len());

    let secrets = version
        .initial_secrets(&AwsLcBackend, &client_dcid)
        .unwrap();
    let packet_key = <V1OrV2 as VersionProtection<AwsLcBackend>>::PacketKey::derive(
        version,
        &AwsLcBackend,
        INITIAL_AEAD,
        &secrets.server,
    )
    .unwrap();
    let header_key = <V1OrV2 as VersionProtection<AwsLcBackend>>::HeaderKey::derive(
        version,
        &AwsLcBackend,
        INITIAL_AEAD,
        &secrets.server,
    )
    .unwrap();

    let mut plain = close.to_vec();
    let truncated = header_key
        .remove(&mut plain, bounds.packet_number_offset())
        .expect("INVALID_TOKEN close header protection must open under client_dcid");
    assert_eq!(plain[0] & 0x0c, 0, "reserved bits must be 0");
    let number = truncated.decode(None);
    assert_eq!(number, PacketNumber::ZERO);
    let header_len = bounds.packet_number_offset() + truncated.encoded_len().get();
    let payload = packet_key
        .open(number, &mut plain, header_len)
        .expect("INVALID_TOKEN close payload must decrypt under client_dcid");

    let mut frames = Frames::new(&*payload, PhantomData::<List![V1Part]>);
    let Some(FrameRun::ConnectionClose(cc)) = frames.next().map(|frame| frame.unwrap().extract())
    else {
        panic!("INVALID_TOKEN close payload must start with CONNECTION_CLOSE");
    };
    let CloseErrorCode::Transport { code, frame_type } = cc.error_code() else {
        panic!("expected transport CONNECTION_CLOSE, got {cc:?}");
    };
    assert_eq!(
        code.get(),
        TransportErrorCode::INVALID_TOKEN,
        "close error code must be INVALID_TOKEN"
    );
    assert_eq!(frame_type.get(), VarInt::ZERO);
    assert!(cc.reason_phrase().is_empty());
    for frame in frames {
        let run = frame.unwrap().extract();
        assert!(
            matches!(run, FrameRun::Padding(_)),
            "only PADDING may follow CONNECTION_CLOSE, got {run:?}"
        );
    }
}

fn run(input: &mut Input<'_>) {
    let config_byte = input.byte();
    // Keep capacity small (1..=4) so capacity eviction in UsedNewTokens is
    // routinely exercised within a 64-step run.
    let used_capacity = 1 + usize::from(config_byte & 3);
    let incoming_capacity = NonZeroUsize::new(1 + usize::from((config_byte >> 2) & 0x0f)).unwrap();

    let tokens = AeadAddressTokens::new(
        AwsLcBackend,
        AddressTokenKey::from_bytes(&[3; AddressTokenKey::LEN]),
        AddressTokenLifetimes {
            retry: RETRY_LIFETIME,
            new_token: NEW_TOKEN_LIFETIME,
        },
        ExactTokenAddressPolicy,
    )
    .unwrap();
    let (retries, asked) = (Cell::new(false), Cell::new(None));
    let policy = Policy {
        retries: &retries,
        asked: &asked,
    };
    let mut check = StatelessCheck::<_, _, _, FixedGenerator, _>::with_recognizer(
        tokens,
        policy,
        AwsLcBackend,
        (),
        &ServerQuotas {
            incoming_queue_capacity: incoming_capacity,
            zero_rtt_incoming_limit: ZERO_RTT_LIMIT,
            used_new_tokens_capacity: NonZeroUsize::new(used_capacity).unwrap(),
            ..ServerQuotas::default()
        },
        V1OrV2Recognizer,
    );
    let peers: [SocketAddr; 4] = [
        ([192, 0, 2, 1], 4433).into(),
        ([192, 0, 2, 1], 4434).into(),
        ([192, 0, 2, 2], 4433).into(),
        ([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1], 4433).into(),
    ];
    let mut now = UtcDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let mut issued = Issued {
        tokens: Vec::new(),
        latest: UtcDateTime::MIN,
        used_capacity,
        used_records: Vec::new(),
    };
    for _ in 0..64 {
        if input.is_empty() {
            break;
        }
        let step = input.byte();
        let peer = peers[usize::from(step >> 6)];
        match step & 7 {
            0 => {
                let by = Duration::from_millis(u64::try_from(input.short()).unwrap());
                now = if step & 0x38 == 0x38 {
                    now - by
                } else {
                    now + by
                };
            }
            1 => {
                let version = if step & 8 == 0 {
                    V1OrV2::V1
                } else {
                    V1OrV2::V2
                };
                // Give each NEW_TOKEN a distinct expiry millisecond so that
                // earliest-expiry capacity eviction is unique and deterministic
                // without inspecting private token ID bytes.
                while issued
                    .tokens
                    .iter()
                    .any(|t| t.original_dcid.is_none() && t.expires_at == now + NEW_TOKEN_LIFETIME)
                {
                    now += Duration::from_millis(1);
                }
                let issuer = AddressTokens::<SocketAddr>::new_token_issuer(check.tokens());
                let token = issuer.issue(&peer, version.version(), now).unwrap();
                issued.tokens.push(Token {
                    bytes: token.to_vec(),
                    version,
                    peer,
                    expires_at: now + NEW_TOKEN_LIFETIME,
                    original_dcid: None,
                });
            }
            2 | 3 => {
                let built = datagram(input, &issued.tokens);
                let peer = (step & 0x38 != 0).then_some(&peer);
                let outcome = check.late_initial(&built.bytes, peer, now);
                match attempt(&built.bytes) {
                    Some(Attempt::Initial {
                        version,
                        dcid,
                        scid,
                        token,
                    }) => match issued.worth(&token, version, dcid, peer, now) {
                        Worth::Close => match outcome {
                            LateInitialOutcome::SendInvalidTokenClose(close) => {
                                check_invalid_token_close(
                                    &close,
                                    version,
                                    dcid,
                                    scid,
                                    built.bytes.len(),
                                );
                            }
                            // Compatibility transition: current code responds with
                            // INVALID_TOKEN without decrypting the Initial, whereas
                            // the pending fix/rfc-audit change decrypts first and
                            // silently releases unopenable packets. Accept Release
                            // only when the Initial was unencrypted or damaged;
                            // tighten once that fix merges.
                            LateInitialOutcome::Release(_) if !built.initials_protected_intact => {}
                            other => panic!(
                                "expected INVALID_TOKEN close for intact Initial, got {other:?}"
                            ),
                        },
                        Worth::Told(told, used) => {
                            assert_eq!(outcome, LateInitialOutcome::Admit(told));
                            if let Some(at) = used {
                                issued.record_used(at, now);
                            }
                        }
                    },
                    Some(Attempt::SmallInitial) => {
                        assert_eq!(
                            outcome,
                            LateInitialOutcome::Release(ReleaseReason::TooSmall)
                        );
                    }
                    Some(Attempt::ZeroRtt { .. }) | None => assert_eq!(
                        outcome,
                        LateInitialOutcome::Release(ReleaseReason::Unreadable)
                    ),
                }
            }
            _ => {
                let built = datagram(input, &issued.tokens);
                let peer = (step & 0x38 != 0).then_some(&peer);
                let choice = input.byte();
                retries.set(choice & 1 != 0);
                asked.set(None);
                let load = IncomingLoad {
                    waiting: usize::from(choice >> 4),
                    waiting_born_from_zero_rtt: usize::from(choice >> 1 & 3),
                };
                let outcome = check.first_datagram(&built.bytes, peer, load, now);
                check_first(
                    outcome,
                    &built,
                    peer,
                    load,
                    incoming_capacity,
                    now,
                    &mut issued,
                    retries.get(),
                    asked.get(),
                );
            }
        }
    }
}

/// Checks what became of the first datagram of a possible attempt.
#[allow(clippy::too_many_arguments)]
fn check_first(
    outcome: FirstDatagramOutcome,
    built: &BuiltDatagram,
    peer: Option<&SocketAddr>,
    load: IncomingLoad,
    incoming_capacity: NonZeroUsize,
    now: UtcDateTime,
    issued: &mut Issued,
    retries: bool,
    asked: Option<Asked>,
) {
    let datagram = &built.bytes;
    let release = FirstDatagramOutcome::Release;
    let admit = |born_from_zero_rtt, token| {
        FirstDatagramOutcome::Admit(AdmittedDatagram {
            born_from_zero_rtt,
            token,
        })
    };
    let (version, dcid, scid, token) = match attempt(datagram) {
        None => {
            assert_eq!(asked, None);
            return assert_eq!(outcome, release(ReleaseReason::Unreadable));
        }
        Some(Attempt::SmallInitial) => {
            assert_eq!(asked, None);
            return assert_eq!(outcome, release(ReleaseReason::TooSmall));
        }
        Some(Attempt::ZeroRtt { dcid }) => {
            assert_eq!(asked, None);
            let expected = if dcid.as_bytes().len() < 8 {
                release(ReleaseReason::ZeroRttDcidTooShort)
            } else if load.waiting_born_from_zero_rtt >= ZERO_RTT_LIMIT {
                release(ReleaseReason::ZeroRttIncomingLimitReached)
            } else {
                admit(true, ReturnedToken::Absent)
            };
            return assert_eq!(outcome, expected);
        }
        Some(Attempt::Initial {
            version,
            dcid,
            scid,
            token,
        }) => (version, dcid, scid, token),
    };
    let (told, used) = match issued.worth(&token, version, dcid, peer, now) {
        Worth::Close => {
            assert_eq!(asked, None);
            match outcome {
                FirstDatagramOutcome::SendInvalidTokenClose(close) => {
                    return check_invalid_token_close(&close, version, dcid, scid, datagram.len());
                }
                // Compatibility transition: see comment in `run()` for
                // `late_initial`; accept Release only when the Initial was
                // unencrypted or damaged, and tighten once fix/rfc-audit merges.
                FirstDatagramOutcome::Release(_) if !built.initials_protected_intact => return,
                other => {
                    panic!("expected INVALID_TOKEN close for intact Initial, got {other:?}")
                }
            }
        }
        Worth::Told(told, used) => (told, used),
    };
    let presented = match &told {
        ReturnedToken::Retry { .. } => {
            assert_eq!(asked, None);
            return assert_eq!(outcome, admit(false, told));
        }
        ReturnedToken::Absent => PresentedToken::Absent,
        ReturnedToken::NewToken(address) => PresentedToken::NewToken(*address),
        ReturnedToken::InvalidNewToken => PresentedToken::InvalidNewToken,
    };
    if dcid.as_bytes().len() < 8 {
        assert_eq!(asked, None);
        return assert_eq!(outcome, release(ReleaseReason::InitialDcidTooShort));
    }
    assert_eq!(
        asked,
        peer.map(|&peer| Asked {
            token: presented,
            peer,
            waiting_incoming: load.waiting,
            incoming_capacity,
        })
    );
    // A Retry cannot give the client the connection ID it already uses.
    if let Some(&peer) = peer
        && retries
        && dcid.as_bytes() != SERVER_CID
    {
        let FirstDatagramOutcome::SendRetry(retry) = outcome else {
            panic!("no Retry: {outcome:?}");
        };
        check_response(&retry, version, scid, datagram.len());
        version
            .verify_retry_integrity_tag(&AwsLcBackend, &dcid, &retry)
            .unwrap();
        let mut input = &retry[..];
        let header = read_long_header(&mut input).unwrap();
        let packet = read_long_packet_for(&mut input, header, &V1OrV2Recognizer).unwrap();
        assert!(input.is_empty());
        let TypeFields::Retry { token, .. } = packet.into_fields() else {
            panic!("not a Retry packet");
        };
        issued.tokens.push(Token {
            bytes: token.to_vec(),
            version,
            peer,
            expires_at: now + RETRY_LIFETIME,
            original_dcid: Some(dcid),
        });
        return;
    }
    assert_eq!(outcome, admit(false, told));
    if let Some(at) = used {
        issued.record_used(at, now);
    }
}

fuzz_target!(|input: &[u8]| run(&mut Input(input)));
