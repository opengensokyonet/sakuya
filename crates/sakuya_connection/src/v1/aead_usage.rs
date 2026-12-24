//! How much the connection has used its AEAD (RFC 9001 §6.6).

use core::num::NonZeroU64;

use nitori_crypto::AeadAlgorithm;
use nitori_driver::id::Numbered;
use sakuya_wire_v1::{packet_number::PacketNumber, transport_error::TransportErrorCode};
use snafu::Snafu;

/// When this side initiates a 1-RTT key update (RFC 9001 §6.1), as far as
/// the number of packets sealed with one generation goes: at three
/// quarters of the AEAD's confidentiality limit, or once `after_packets`
/// were sealed with it, whichever comes first. The rules of §6.1 still
/// hold either way: no update before the handshake is confirmed, nor before
/// the peer acknowledged a packet of the current generation, and three
/// probe timeouts after that acknowledgment.
///
/// The default, `None`, initiates near the limit alone; a number lets a
/// test see updates without sealing millions of packets, and covers
/// ChaCha20-Poly1305, whose limit is never reached.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct KeyUpdateThreshold {
    /// How many packets sealed with one generation make an update due,
    /// besides the confidentiality limit.
    pub after_packets: Option<NonZeroU64>,
}

/// The two counts the limits on AEAD usage are checked against: the packets
/// sealed with the current sending generation of the 1-RTT keys, and the
/// packets of the connection, at every level and with every key, that
/// failed authentication. The keys for the other levels are never updated, so
/// the packet numbers of their spaces count what they sealed.
///
/// Both change with almost every packet, so they are a component of their
/// own: no event is published for them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Numbered)]
pub struct AeadUsage {
    sealed_with_current: u64,
    failed_authentication: u64,
    integrity_limit_exceeded: bool,
    threshold: KeyUpdateThreshold,
}

impl AeadUsage {
    /// Nothing sealed, nothing failed; a key update is due near the
    /// confidentiality limit alone.
    pub fn new() -> Self {
        Self::default()
    }

    /// Nothing sealed, nothing failed; a key update is due as `threshold`
    /// says.
    pub fn with_threshold(threshold: KeyUpdateThreshold) -> Self {
        Self {
            threshold,
            ..Self::default()
        }
    }

    /// How many packets were sealed with the current sending generation.
    pub fn sealed_with_current(&self) -> u64 {
        self.sealed_with_current
    }

    /// How many packets of the connection failed authentication.
    pub fn failed_authentication(&self) -> u64 {
        self.failed_authentication
    }

    /// A packet was sealed with the current sending generation.
    pub fn sealed(&mut self) {
        self.sealed_with_current = self.sealed_with_current.saturating_add(1);
    }

    /// The sending generation changed: nothing is sealed with the new one
    /// yet.
    pub(crate) fn send_keys_updated(&mut self) {
        self.sealed_with_current = 0;
    }

    /// A packet whose keys are for `aead` failed authentication.
    ///
    /// # Errors
    ///
    /// The count of failed packets exceeds the integrity limit of `aead`:
    /// the connection is to close at once and process no more packets.
    pub fn authentication_failed(
        &mut self,
        aead: AeadAlgorithm,
    ) -> Result<(), AeadLimitReachedError> {
        self.failed_authentication = self.failed_authentication.saturating_add(1);
        if self.failed_authentication > integrity_limit(aead) {
            self.integrity_limit_exceeded = true;
            Err(AeadLimitReachedError::IntegrityLimitExceeded { aead })
        } else {
            Ok(())
        }
    }

    /// Whether more packets failed authentication than the AEAD of the last
    /// of them allows: no more packets are opened, not even to look for a
    /// CONNECTION_CLOSE of the peer while this side closes (RFC 9001 §6.6).
    pub fn integrity_limit_exceeded(&self) -> bool {
        self.integrity_limit_exceeded
    }

    /// The counts after `failed` packets of the connection failed
    /// authentication, as the tests start from.
    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    pub fn having_failed(failed: u64) -> Self {
        Self {
            failed_authentication: failed,
            ..Self::default()
        }
    }

    /// The counts after `sealed` packets were sealed with the current
    /// sending generation, as the tests start from.
    #[cfg(test)]
    pub(crate) fn having_sealed(sealed: u64) -> Self {
        Self {
            sealed_with_current: sealed,
            ..Self::default()
        }
    }

    /// Whether the packets sealed with the current sending generation have
    /// reached three quarters of the confidentiality limit of `aead`, or the
    /// number the threshold sets, where this side initiates a key update.
    /// Without a number, never for ChaCha20-Poly1305, whose limit is beyond
    /// the number of packets.
    pub fn update_due(&self, aead: AeadAlgorithm) -> bool {
        let near_limit = confidentiality_limit(aead)
            .is_some_and(|limit| self.sealed_with_current >= limit / 4 * 3);
        let after = self
            .threshold
            .after_packets
            .is_some_and(|after| self.sealed_with_current >= after.get());
        near_limit || after
    }

    /// Whether, of the packets the confidentiality limit of `aead` lets the
    /// current sending generation seal, only those are left that are kept for
    /// closing the connection when no key update may be initiated: each link
    /// path seals a close packet of its own, once, and sends it again as it
    /// is (RFC 9001 §6.6). Never for ChaCha20-Poly1305.
    pub fn only_closing_packets_left(&self, aead: AeadAlgorithm) -> bool {
        confidentiality_limit(aead)
            .is_some_and(|limit| self.sealed_with_current >= limit - KEPT_FOR_CLOSING)
    }
}

/// How many of the packets the confidentiality limit allows are kept for the
/// close packets, one for each link path that closes. A connection has far
/// fewer link paths.
const KEPT_FOR_CLOSING: u64 = 1 << 10;

/// The confidentiality limit of AES-GCM (RFC 9001 §6.6), the lowest of the
/// AEADs a connection uses.
const AES_GCM_CONFIDENTIALITY_LIMIT: u64 = 1 << 23;

/// Check the use of sending keys that are never updated, those for Initial,
/// 0-RTT or Handshake packets, where `next` is the next packet number of their
/// space.
///
/// Each packet takes a number, so `next` is no less than the packets sealed
/// with the keys, and needs no count of its own. It is more after a Retry or
/// a version negotiation changed the Initial keys, and for ChaCha20-Poly1305
/// the limit does not apply: the connection then closes earlier than it must.
///
/// # Errors
///
/// Only the packets kept for closing are left.
pub(crate) fn check_keys_without_update(next: PacketNumber) -> Result<(), AeadLimitReachedError> {
    if next.get() >= AES_GCM_CONFIDENTIALITY_LIMIT - KEPT_FOR_CLOSING {
        ConfidentialityLimitReachedSnafu.fail()
    } else {
        Ok(())
    }
}

/// How many packets may be sealed with one key of `aead`; `None` for
/// ChaCha20-Poly1305, whose limit is greater than the number of possible
/// packets (RFC 9001 §6.6).
fn confidentiality_limit(aead: AeadAlgorithm) -> Option<u64> {
    match aead {
        AeadAlgorithm::Aes128Gcm | AeadAlgorithm::Aes256Gcm => Some(AES_GCM_CONFIDENTIALITY_LIMIT),
        AeadAlgorithm::ChaCha20Poly1305 => None,
    }
}

/// How many packets of a connection may fail authentication with `aead`
/// (RFC 9001 §6.6).
fn integrity_limit(aead: AeadAlgorithm) -> u64 {
    match aead {
        AeadAlgorithm::Aes128Gcm | AeadAlgorithm::Aes256Gcm => 1 << 52,
        AeadAlgorithm::ChaCha20Poly1305 => 1 << 36,
    }
}

/// The connection reached a limit of RFC 9001 §6.6 on the use of its AEAD.
#[derive(Debug, Snafu)]
#[snafu(visibility(pub(crate)))]
pub enum AeadLimitReachedError {
    /// More packets failed authentication than the integrity limit of the
    /// AEAD allows.
    #[snafu(display("more packets failed authentication than {aead:?} allows"))]
    IntegrityLimitExceeded {
        /// The AEAD of the keys of the packet that crossed the limit.
        aead: AeadAlgorithm,
    },
    /// Of the packets the confidentiality limit of their AEAD lets sending
    /// keys seal, only those that close the connection are left, and no key
    /// update may be initiated: the keys are for Initial, 0-RTT or Handshake
    /// packets, or they are the current generation of the 1-RTT keys and the
    /// handshake is not confirmed, or the peer has not acknowledged a packet
    /// sealed with it (RFC 9001 §6.1).
    #[snafu(display(
        "the sending keys may seal only closing packets within their AEAD's limit, \
         and no key update may be initiated"
    ))]
    ConfidentialityLimitReached,
}

impl AeadLimitReachedError {
    /// The QUIC transport error code for reaching either limit.
    pub const fn transport_error_code(&self) -> TransportErrorCode {
        TransportErrorCode::AEAD_LIMIT_REACHED
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_threshold_makes_an_update_due_after_its_packets_whatever_the_aead() {
        let threshold = KeyUpdateThreshold {
            after_packets: NonZeroU64::new(3),
        };
        let mut usage = AeadUsage::with_threshold(threshold);
        usage.sealed();
        usage.sealed();
        for aead in [AeadAlgorithm::Aes128Gcm, AeadAlgorithm::ChaCha20Poly1305] {
            assert!(!usage.update_due(aead), "{aead:?}");
        }
        usage.sealed();
        for aead in [AeadAlgorithm::Aes128Gcm, AeadAlgorithm::ChaCha20Poly1305] {
            assert!(usage.update_due(aead), "{aead:?}");
        }
        // a new generation counts from zero, and keeps the threshold
        usage.send_keys_updated();
        assert!(!usage.update_due(AeadAlgorithm::Aes128Gcm));
        // without one, only near the limit, and never for ChaCha20-Poly1305
        let usage = AeadUsage::having_sealed(3);
        assert!(!usage.update_due(AeadAlgorithm::Aes128Gcm));
        let usage = AeadUsage::having_sealed(3 << 21);
        assert!(usage.update_due(AeadAlgorithm::Aes128Gcm));
        assert!(!usage.update_due(AeadAlgorithm::ChaCha20Poly1305));
    }

    #[test]
    fn a_failure_past_the_integrity_limit_is_an_error() {
        let mut usage = AeadUsage::new();
        assert!(
            usage
                .authentication_failed(AeadAlgorithm::Aes128Gcm)
                .is_ok()
        );
        assert_eq!(usage.failed_authentication(), 1);
        let mut usage = AeadUsage {
            failed_authentication: 1 << 36,
            ..AeadUsage::new()
        };
        // the limit of AES-GCM is far above
        let mut copy = usage;
        assert!(copy.authentication_failed(AeadAlgorithm::Aes256Gcm).is_ok());
        assert!(!copy.integrity_limit_exceeded());
        assert!(matches!(
            usage.authentication_failed(AeadAlgorithm::ChaCha20Poly1305),
            Err(AeadLimitReachedError::IntegrityLimitExceeded {
                aead: AeadAlgorithm::ChaCha20Poly1305
            })
        ));
        assert!(usage.integrity_limit_exceeded());
        let mut usage = AeadUsage {
            failed_authentication: (1 << 52) - 1,
            ..AeadUsage::new()
        };
        assert!(
            usage
                .authentication_failed(AeadAlgorithm::Aes128Gcm)
                .is_ok()
        );
        assert!(
            usage
                .authentication_failed(AeadAlgorithm::Aes128Gcm)
                .is_err()
        );
    }

    #[test]
    fn an_update_is_due_at_three_quarters_of_the_confidentiality_limit() {
        let mut usage = AeadUsage {
            sealed_with_current: 3 << 21,
            ..AeadUsage::new()
        };
        assert!(usage.update_due(AeadAlgorithm::Aes128Gcm));
        assert!(!usage.only_closing_packets_left(AeadAlgorithm::Aes128Gcm));
        assert!(!usage.update_due(AeadAlgorithm::ChaCha20Poly1305));
        usage.sealed_with_current = (3 << 21) - 1;
        assert!(!usage.update_due(AeadAlgorithm::Aes256Gcm));
        usage.sealed_with_current = (1 << 23) - (1 << 10) - 1;
        assert!(!usage.only_closing_packets_left(AeadAlgorithm::Aes256Gcm));
        usage.sealed();
        assert!(usage.only_closing_packets_left(AeadAlgorithm::Aes256Gcm));
        assert!(!usage.only_closing_packets_left(AeadAlgorithm::ChaCha20Poly1305));
        usage.send_keys_updated();
        assert_eq!(usage.sealed_with_current(), 0);
    }

    #[test]
    fn keys_that_are_not_updated_keep_as_many_packets_for_closing() {
        let last = (1 << 23) - (1 << 10) - 1;
        let check = |next| check_keys_without_update(PacketNumber::new(next).unwrap());
        assert!(check(0).is_ok());
        assert!(check(last).is_ok());
        assert!(matches!(
            check(last + 1),
            Err(AeadLimitReachedError::ConfidentialityLimitReached)
        ));
    }
}
