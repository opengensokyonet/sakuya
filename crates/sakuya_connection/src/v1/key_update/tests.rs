//! Initiating key updates before 1-RTT packets are started, and the checks
//! of ACK frames and of the peer's updates.

use core::time::Duration;

use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::{AeadAlgorithm, HashAlgorithm};
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_wire_v1::header::KeyPhase;

use super::*;
use crate::{
    share::SoleLogicalPath,
    v1::{
        keys::{OneRttProtection, OneRttSendKeys},
        receive::{ReceiveGeneration, open_one_rtt},
    },
};

const AEAD: AeadAlgorithm = AeadAlgorithm::Aes128Gcm;

/// Three quarters of the confidentiality limit of AES-GCM.
const DUE: u64 = 3 << 21;

/// The confidentiality limit of AES-GCM.
const LIMIT: u64 = 1 << 23;

/// The packets sealed with one generation when only those kept for closing
/// are left.
const CLOSING_LEFT: u64 = LIMIT - (1 << 10);

/// The probe timeout the tests measure the wait in.
const PTO: Duration = Duration::from_millis(100);

fn secret(byte: u8) -> TrafficSecret {
    TrafficSecret::new(HashAlgorithm::Sha256, &[byte; 32]).unwrap()
}

fn pn(number: u64) -> PacketNumber {
    PacketNumber::new(number).unwrap()
}

fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

/// The key state held by the connection and its logical path.
struct Sending {
    keys: OneRttKeys<AwsLcBackend, Duration>,
    usage: AeadUsage,
    confirmation: HandshakeConfirmation,
    numbers: KeyPhaseNumbers,
}

impl Sending {
    /// 1-RTT keys of `aead` installed as a client does, `sealed` packets
    /// sealed with generation 0, the handshake as `confirmation` says.
    fn new(aead: AeadAlgorithm, sealed: u64, confirmation: HandshakeConfirmation) -> Self {
        let mut keys = OneRttKeys::NotYet;
        drop(keys.install(AwsLcBackend, aead, secret(1), secret(2)));
        Self {
            keys,
            usage: AeadUsage::having_sealed(sealed),
            confirmation,
            numbers: KeyPhaseNumbers::new(),
        }
    }

    /// Prepare packet `number` at `now`, recording whether the probe
    /// timeout was asked for.
    fn prepare(
        &mut self,
        number: u64,
        now: Duration,
    ) -> (Result<Option<u64>, AeadLimitReachedError>, bool) {
        let mut asked = false;
        let result = prepare_send_generation(
            &mut self.keys,
            &mut self.usage,
            self.confirmation,
            &mut self.numbers,
            pn(number),
            now,
            Duration::checked_add,
            || {
                asked = true;
                PTO
            },
        );
        (result, asked)
    }

    /// An ACK frame up to `largest` arrived at `at` in a packet opened with
    /// `opened_with`.
    fn ack(
        &mut self,
        opened_with: u64,
        largest: u64,
        at: Duration,
    ) -> Result<(), AckWithOldKeysError> {
        if ack_confirms_send(&self.keys, &self.numbers, opened_with, pn(largest))?
            && let OneRttKeys::Live(keys) = &mut self.keys
        {
            keys.send_confirmed(at);
        }
        Ok(())
    }

    fn send(&self) -> &OneRttSendKeys<AwsLcBackend> {
        self.keys.send().unwrap()
    }

    fn send_generation(&self) -> u64 {
        self.send().generation().generation()
    }

    fn confirmed_at(&self) -> Option<Duration> {
        match &self.keys {
            OneRttKeys::Live(keys) => keys.send_confirmed_at(),
            _ => None,
        }
    }
}

/// The peer's keys to the keys of [`Sending`].
fn peer() -> OneRttKeys<AwsLcBackend, Duration> {
    let mut keys = OneRttKeys::NotYet;
    drop(keys.install(AwsLcBackend, AEAD, secret(2), secret(1)));
    keys
}

/// A short header packet of `number`, with a 1-byte Destination Connection
/// ID and a 2-byte Packet Number field, carrying a PING and PADDING, sealed
/// with the current sending generation of `keys` and its Key Phase.
fn sealed(keys: &OneRttSendKeys<AwsLcBackend>, number: u64) -> Vec<u8> {
    let key_phase = match keys.key_phase() {
        KeyPhase::Zero => 0,
        KeyPhase::One => 0x04,
    };
    let mut packet = vec![0x41 | key_phase, 0x07];
    packet.extend_from_slice(&u16::try_from(number).unwrap().to_be_bytes());
    packet.extend_from_slice(&[0x01; 20]);
    packet.extend_from_slice(&[0; 16]);
    keys.packet()
        .seal(&SoleLogicalPath, pn(number), &mut packet, 4)
        .unwrap();
    keys.header().apply(&mut packet, 2).unwrap();
    packet
}

#[test]
fn below_three_quarters_of_the_limit_nothing_is_initiated() {
    let mut sending = Sending::new(AEAD, DUE - 1, HandshakeConfirmation::Confirmed);
    let (result, asked) = sending.prepare(5, ms(10));
    assert!(matches!(result, Ok(None)));
    assert!(!asked);
    assert_eq!(sending.send_generation(), 0);
    assert_eq!(sending.numbers.lowest_sent(0), Some(pn(5)));
    let (result, asked) = sending.prepare(6, ms(11));
    assert!(matches!(result, Ok(None)));
    assert!(!asked);
    assert_eq!(sending.numbers.lowest_sent(0), Some(pn(5)));
}

#[test]
fn at_three_quarters_the_first_update_is_initiated_and_the_peer_opens_it() {
    let mut peer = peer();
    let mut sending = Sending::new(AEAD, DUE - 1, HandshakeConfirmation::Confirmed);
    sending.prepare(3, ms(10)).0.unwrap();
    let before = sealed(sending.send(), 3);
    sending.usage.sealed();
    let (result, asked) = sending.prepare(4, ms(11));
    // the generation it made
    assert!(matches!(result, Ok(Some(1))));
    // the first generation waits for no acknowledgment
    assert!(!asked);
    assert_eq!(sending.send_generation(), 1);
    assert_eq!(sending.send().key_phase(), KeyPhase::One);
    assert_eq!(sending.usage.sealed_with_current(), 0);
    assert_eq!(sending.confirmed_at(), None);
    assert_eq!(
        (
            sending.numbers.lowest_sent(0),
            sending.numbers.lowest_sent(1)
        ),
        (Some(pn(3)), Some(pn(4)))
    );
    // receiving goes on with generation 0 until the peer answers
    assert_eq!(sending.keys.receive().unwrap().current().generation(), 0);

    // the peer opens the packet before with its current generation, and
    // the update with the next one, by Key Phase and packet number alone
    let receive = peer.receive().unwrap();
    let mut packet = before;
    let (_, generation) =
        open_one_rtt(receive, &SoleLogicalPath, None, &mut packet, 2, None).unwrap();
    assert_eq!(generation, ReceiveGeneration::Current);
    let mut packet = sealed(sending.send(), 4);
    let (opened, generation) = open_one_rtt(
        receive,
        &SoleLogicalPath,
        Some(pn(3)),
        &mut packet,
        2,
        Some(pn(3)),
    )
    .unwrap();
    assert_eq!(
        (opened.number, generation),
        (pn(4), ReceiveGeneration::Next)
    );
    let promotion = peer.promote_next().unwrap().0;
    assert_eq!((promotion.generation, promotion.send_updated), (1, true));
}

#[test]
fn chacha20_poly1305_never_initiates() {
    let mut sending = Sending::new(
        AeadAlgorithm::ChaCha20Poly1305,
        LIMIT * 4,
        HandshakeConfirmation::Confirmed,
    );
    let (result, asked) = sending.prepare(0, ms(10));
    assert!(result.is_ok());
    assert!(!asked);
    assert_eq!(sending.send_generation(), 0);
}

#[test]
fn no_update_before_the_handshake_is_confirmed() {
    let mut sending = Sending::new(AEAD, DUE, HandshakeConfirmation::NotConfirmed);
    let (result, _) = sending.prepare(0, ms(10));
    assert!(result.is_ok());
    assert_eq!(sending.send_generation(), 0);
    // from here to the limit the keys may seal only closing packets
    sending.usage = AeadUsage::having_sealed(CLOSING_LEFT);
    let (result, _) = sending.prepare(1, ms(11));
    assert!(matches!(
        result,
        Err(AeadLimitReachedError::ConfidentialityLimitReached)
    ));
    assert_eq!(sending.send_generation(), 0);
    // a server whose keys only send has no confirmed handshake either
    let mut keys = OneRttKeys::<_, Duration>::NotYet;
    drop(keys.install_send(AwsLcBackend, AEAD, secret(1)));
    sending.keys = keys;
    sending.confirmation = HandshakeConfirmation::Confirmed;
    assert!(matches!(
        sending.prepare(1, ms(12)).0,
        Err(AeadLimitReachedError::ConfidentialityLimitReached)
    ));
}

#[test]
fn a_second_update_waits_for_an_acknowledgment_then_three_probe_timeouts() {
    let mut sending = Sending::new(AEAD, DUE, HandshakeConfirmation::Confirmed);
    sending.prepare(10, ms(10)).0.unwrap();
    assert_eq!(sending.send_generation(), 1);
    sending.usage = AeadUsage::having_sealed(DUE);
    // nothing of generation 1 is acknowledged yet
    let (result, asked) = sending.prepare(11, ms(20));
    assert!(result.is_ok());
    assert!(!asked);
    assert_eq!(sending.send_generation(), 1);
    // an acknowledgment of a packet of generation 0 confirms nothing
    sending.ack(0, 9, ms(30)).unwrap();
    assert_eq!(sending.confirmed_at(), None);
    // one of generation 1, in a packet of generation 1, does
    drop(sending.keys.promote_next().unwrap());
    sending.ack(1, 10, ms(40)).unwrap();
    assert_eq!(sending.confirmed_at(), Some(ms(40)));
    // a later one keeps the instant
    sending.ack(1, 11, ms(45)).unwrap();
    assert_eq!(sending.confirmed_at(), Some(ms(40)));
    // three probe timeouts from the acknowledgment
    sending.keys.discard_previous();
    let (result, asked) = sending.prepare(12, ms(339));
    assert!(result.is_ok());
    assert!(asked);
    assert_eq!(sending.send_generation(), 1);
    let (result, _) = sending.prepare(13, ms(340));
    assert!(result.is_ok());
    assert_eq!(sending.send_generation(), 2);
    assert_eq!(sending.numbers.lowest_sent(2), Some(pn(13)));
    assert_eq!(sending.confirmed_at(), None);
}

// Another logical path can have received nothing of the current generation. It
// could not tell the peer's answer from a packet of the previous generation,
// which has the same Key Phase.
#[test]
fn no_update_is_initiated_while_the_previous_receiving_keys_are_kept() {
    let mut sending = Sending::new(AEAD, DUE, HandshakeConfirmation::Confirmed);
    sending.prepare(10, ms(10)).0.unwrap();
    sending.usage = AeadUsage::having_sealed(DUE);
    drop(sending.keys.promote_next().unwrap());
    // set while the probe timeout was longer
    sending.keys.set_previous_deadline(ms(4000));
    sending.ack(1, 10, ms(40)).unwrap();
    assert!(matches!(sending.prepare(11, ms(3999)).0, Ok(None)));
    assert_eq!(sending.keys.previous_generation(), Some(0));
    sending.keys.discard_previous();
    assert!(matches!(sending.prepare(12, ms(4000)).0, Ok(Some(2))));
}

#[test]
fn with_only_the_closing_packet_left_the_update_drops_the_previous_receiving_keys() {
    let mut peer = peer();
    let mut sending = Sending::new(AEAD, DUE, HandshakeConfirmation::Confirmed);
    sending.prepare(10, ms(10)).0.unwrap();
    drop(peer.promote_next().unwrap());
    drop(sending.keys.promote_next().unwrap());
    sending.keys.set_previous_deadline(ms(4000));
    sending.ack(1, 10, ms(40)).unwrap();
    sending.usage = AeadUsage::having_sealed(CLOSING_LEFT);
    assert!(matches!(sending.prepare(11, ms(50)).0, Ok(Some(2))));
    assert_eq!(sending.keys.previous_generation(), None);
    assert_eq!(sending.keys.previous_deadline(), None);
    // the peer answers over a logical path that has received nothing of
    // generation 1
    drop(peer.promote_next().unwrap());
    let mut packet = sealed(peer.send().unwrap(), 3);
    let receive = sending.keys.receive().unwrap();
    let (_, generation) =
        open_one_rtt(receive, &SoleLogicalPath, None, &mut packet, 2, None).unwrap();
    assert_eq!(generation, ReceiveGeneration::Next);
}

#[test]
fn with_only_the_closing_packet_left_an_unacknowledged_update_closes_and_an_acknowledged_one_does_not_wait()
 {
    let mut sending = Sending::new(AEAD, DUE, HandshakeConfirmation::Confirmed);
    sending.prepare(10, ms(10)).0.unwrap();
    sending.usage = AeadUsage::having_sealed(CLOSING_LEFT - 1);
    assert!(sending.prepare(11, ms(20)).0.is_ok());
    sending.usage.sealed();
    let (result, _) = sending.prepare(12, ms(21));
    assert!(matches!(
        result,
        Err(AeadLimitReachedError::ConfidentialityLimitReached)
    ));
    assert_eq!(sending.send_generation(), 1);
    // acknowledged: the closing packet's reserve does not wait the three probe timeouts
    drop(sending.keys.promote_next().unwrap());
    sending.ack(1, 10, ms(30)).unwrap();
    assert_eq!(sending.confirmed_at(), Some(ms(30)));
    let (result, asked) = sending.prepare(12, ms(31));
    assert!(result.is_ok());
    assert!(!asked);
    assert_eq!(sending.send_generation(), 2);
    assert_eq!(sending.usage.sealed_with_current(), 0);
}

#[test]
fn an_ack_under_older_keys_of_a_newer_packet_is_a_key_update_error() {
    let mut sending = Sending::new(AEAD, DUE, HandshakeConfirmation::Confirmed);
    sending.prepare(3, ms(10)).0.unwrap();
    sending.prepare(4, ms(10)).0.unwrap();
    // packet 3 was sealed with generation 1; the peer answers with
    // generation 0 still
    assert!(sending.ack(0, 2, ms(20)).is_ok());
    let error = sending.ack(0, 3, ms(21)).unwrap_err();
    assert!(matches!(
        error,
        AckWithOldKeysError { largest, lowest_newer }
            if largest == pn(3) && lowest_newer == pn(3)
    ));
    assert_eq!(sending.confirmed_at(), None);
    // under the newer keys it is an acknowledgment
    drop(sending.keys.promote_next().unwrap());
    assert!(sending.ack(1, 4, ms(22)).is_ok());
    assert_eq!(sending.confirmed_at(), Some(ms(22)));
}

#[test]
fn a_second_update_of_the_peer_before_its_first_was_acknowledged_is_a_key_update_error() {
    let mut keys = peer();
    let mut numbers = KeyPhaseNumbers::new();
    let promotion = keys.promote_next().unwrap().0;
    assert!(check_peer_update(&numbers, promotion, pn(5)).is_ok());
    numbers.promoted(promotion.generation, pn(5));
    let promotion = keys.promote_next().unwrap().0;
    assert!(matches!(
        check_peer_update(&numbers, promotion, pn(6)),
        Err(ConsecutiveKeyUpdatesError { trigger, number })
            if trigger == pn(5) && number == pn(6)
    ));
    // once an ACK frame for the trigger was sent, the peer may update again
    numbers.ack_frame_sent(pn(5));
    assert!(check_peer_update(&numbers, promotion, pn(6)).is_ok());
}

#[test]
fn the_answer_to_this_sides_update_is_not_checked() {
    let mut keys = peer();
    let mut numbers = KeyPhaseNumbers::new();
    // the peer updated to generation 1, and nothing acknowledged packet 5
    let promotion = keys.promote_next().unwrap().0;
    numbers.promoted(promotion.generation, pn(5));
    // this side updates to generation 2, and the peer answers
    drop(keys.initiate_update());
    let promotion = keys.promote_next().unwrap().0;
    assert!(!promotion.send_updated);
    assert!(check_peer_update(&numbers, promotion, pn(8)).is_ok());
}
