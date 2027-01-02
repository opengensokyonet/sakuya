//! When this side initiates a 1-RTT key update, and the rules of the peer's
//! key updates it enforces (RFC 9001 §6).
//!
//! This side initiates a key update as the packets sealed with the current
//! sending generation near the confidentiality limit of their AEAD (§6.6):
//! from three quarters of it on; or, when the connection is configured with
//! a number ([`KeyUpdateThreshold`](super::aead_usage::KeyUpdateThreshold)),
//! once that many were sealed with it, whichever comes first. Without a
//! number, ChaCha20-Poly1305, whose limit lies beyond the number of
//! packets, never updates. An update may be
//! initiated once the handshake is confirmed and, unless the sending
//! generation is the first, once the peer has acknowledged a packet sealed
//! with it (§6.1); from that acknowledgment three current probe timeouts
//! are waited, the largest among the link paths (§6.5), and until the
//! previous receiving generation is discarded. That one can be kept for
//! longer than the three probe timeouts of now, and while it is, a logical
//! path that has received nothing of the current generation could not tell
//! the peer's answer from a packet of the previous one: both have the same
//! Key Phase. Neither wait is kept where the keys may seal only the packets
//! kept for closing the connection within the limit (§6.6), one for each link
//! path: the update then discards the previous receiving generation itself.
//! An update §6.1 still forbids there closes the connection with
//! AEAD_LIMIT_REACHED.
//!
//! The sending call of a link path makes the check before each filling
//! (`prepare_send_generation`), which also notes the number of the next
//! packet of the Application Data space as sent with the generation the
//! 1-RTT packets from it on are sealed with, for the logical path; the
//! filling stops at a 1-RTT packet that would be one of those kept for
//! closing, and the next filling checks again. An ACK
//! frame of the Application Data space whose Largest Acknowledged is at
//! least the lowest number the logical path sent with the current sending
//! generation confirms that generation (`ack_confirms_send`).
//!
//! Two rules of §6.2 that an endpoint may enforce close the connection with
//! KEY_UPDATE_ERROR: the peer updates a second time
//! before this side has sent, with the keys of the first update, an ACK
//! frame for the packet that made them current
//! ([`ConsecutiveKeyUpdatesError`]); and an ACK frame in a packet protected
//! with older keys acknowledges a packet sealed with newer ones
//! ([`AckWithOldKeysError`]). The rule of §6.4 is never met, as the
//! [`key_phase`](super::key_phase) module says.

use core::time::Duration;

use sakuya_packet_protection_v1::backend::CryptoBackend;
use sakuya_wire_v1::{packet_number::PacketNumber, transport_error::TransportErrorCode};
use snafu::Snafu;

use super::{
    aead_usage::{AeadLimitReachedError, AeadUsage},
    confirmation::HandshakeConfirmation,
    key_phase::KeyPhaseNumbers,
    keys::{OneRttKeys, OneRttProtection, Promotion},
};
#[cfg(test)]
use crate::share::SoleLogicalPath;

/// The peer updated its keys again before this side acknowledged the
/// first update with the keys it made current (RFC 9001 §6.2).
///
/// ```compile_fail,E0616
/// use sakuya_connection::v1::key_update::ConsecutiveKeyUpdatesError;
/// fn inspect(error: &ConsecutiveKeyUpdatesError) {
///     let _ = error.trigger;
/// }
/// ```
#[derive(Debug, Snafu)]
#[snafu(visibility(pub(crate)))]
#[snafu(display(
    "packet {number} updates the keys again before packet {trigger}, \
     which updated them, was acknowledged"
))]
pub struct ConsecutiveKeyUpdatesError {
    trigger: PacketNumber,
    number: PacketNumber,
}

impl ConsecutiveKeyUpdatesError {
    /// The packet that triggered the previous key update.
    #[must_use]
    pub const fn trigger(&self) -> PacketNumber {
        self.trigger
    }

    /// The packet that triggered another update before acknowledgment.
    #[must_use]
    pub const fn number(&self) -> PacketNumber {
        self.number
    }

    /// The QUIC transport error code for this violation.
    pub const fn transport_error_code(&self) -> TransportErrorCode {
        TransportErrorCode::KEY_UPDATE_ERROR
    }
}

/// An ACK frame in a packet protected with older keys acknowledges a
/// packet this side sealed with newer ones (RFC 9001 §6.2).
///
/// ```compile_fail,E0616
/// use sakuya_connection::v1::key_update::AckWithOldKeysError;
/// fn inspect(error: &AckWithOldKeysError) {
///     let _ = error.largest;
/// }
/// ```
#[derive(Debug, Snafu)]
#[snafu(visibility(pub(crate)))]
#[snafu(display(
    "an ACK frame under older keys acknowledges packet {largest}, \
     and the newer keys seal every packet from {lowest_newer} on"
))]
pub struct AckWithOldKeysError {
    largest: PacketNumber,
    lowest_newer: PacketNumber,
}

impl AckWithOldKeysError {
    /// The largest packet number acknowledged by the frame.
    #[must_use]
    pub const fn largest(&self) -> PacketNumber {
        self.largest
    }

    /// The lowest packet number sent on this path with keys newer than
    /// those protecting the ACK frame.
    #[must_use]
    pub const fn lowest_newer(&self) -> PacketNumber {
        self.lowest_newer
    }

    /// The QUIC transport error code for this violation.
    pub const fn transport_error_code(&self) -> TransportErrorCode {
        TransportErrorCode::KEY_UPDATE_ERROR
    }
}

/// Prepare the next 1-RTT packet's sending generation. Compute the probe
/// timeout only if the update must wait for the acknowledgment interval.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn prepare_send_generation<B, I, V, K, F>(
    keys: &mut OneRttKeys<B, I, V, K>,
    usage: &mut AeadUsage,
    confirmation: HandshakeConfirmation,
    phases: &mut KeyPhaseNumbers,
    number: PacketNumber,
    now: I,
    checked_add: impl Fn(I, Duration) -> Option<I>,
    probe_timeout: F,
) -> Result<Option<u64>, AeadLimitReachedError>
where
    B: CryptoBackend,
    I: Copy + Ord,
    V: sakuya_packet_protection_v1::version::VersionProtection<B>,
    K: OneRttProtection<B, V, SoleLogicalPath>,
    F: FnOnce() -> Duration,
{
    prepare_send_generation_for::<B, I, V, SoleLogicalPath, K, F>(
        keys,
        usage,
        confirmation,
        phases,
        number,
        now,
        checked_add,
        probe_timeout,
    )
}

/// Prepare the next 1-RTT packet's sending generation for `PathKey`.
#[allow(clippy::too_many_arguments)]
pub(super) fn prepare_send_generation_for<B, I, V, PathKey, K, F>(
    keys: &mut OneRttKeys<B, I, V, K>,
    usage: &mut AeadUsage,
    confirmation: HandshakeConfirmation,
    phases: &mut KeyPhaseNumbers,
    number: PacketNumber,
    now: I,
    checked_add: impl Fn(I, Duration) -> Option<I>,
    probe_timeout: F,
) -> Result<Option<u64>, AeadLimitReachedError>
where
    B: CryptoBackend,
    I: Copy + Ord,
    V: sakuya_packet_protection_v1::version::VersionProtection<B>,
    K: OneRttProtection<B, V, PathKey>,
    F: FnOnce() -> Duration,
{
    let initiate = update_now(keys, usage, confirmation, now, checked_add, probe_timeout)?;
    let changed = initiate && keys.initiate_update_for::<PathKey>().is_some();
    if initiate {
        usage.send_keys_updated();
    }
    let Some(send) = keys.send() else {
        return Ok(None);
    };
    let generation = send.generation().generation();
    if phases.lowest_sent(generation).is_none() {
        phases.sent(generation, number);
    }
    Ok(changed.then_some(generation))
}

/// Whether a key update may be initiated, as the keys stand.
enum UpdatePermission<I> {
    /// Not yet: the handshake is not confirmed, the keys only send, or the
    /// peer has acknowledged no packet of the current sending generation.
    Forbidden,
    /// At once: the sending generation is the first.
    Now,
    /// Three probe timeouts after the peer acknowledged a packet of the
    /// current sending generation at the instant, once the previous
    /// receiving generation is discarded.
    AfterAcknowledgment(I),
}

/// Whether to initiate a key update before the next 1-RTT packet is sealed
/// with `keys`, whose use is counted in `usage`, at `now`.
fn update_now<B, I, V, K, F>(
    keys: &OneRttKeys<B, I, V, K>,
    usage: &AeadUsage,
    confirmation: HandshakeConfirmation,
    now: I,
    checked_add: impl Fn(I, Duration) -> Option<I>,
    probe_timeout: F,
) -> Result<bool, AeadLimitReachedError>
where
    B: CryptoBackend,
    I: Copy + Ord,
    V: sakuya_packet_protection_v1::version::VersionProtection<B>,
    F: FnOnce() -> Duration,
{
    let Some(send) = keys.send() else {
        return Ok(false);
    };
    let aead = send.generation().aead();
    if !usage.update_due(aead) {
        return Ok(false);
    }
    let permission = match keys {
        OneRttKeys::Live(keys) if confirmation == HandshakeConfirmation::Confirmed => {
            if send.generation().generation() == 0 {
                UpdatePermission::Now
            } else {
                keys.send_confirmed_at().map_or(
                    UpdatePermission::Forbidden,
                    UpdatePermission::AfterAcknowledgment,
                )
            }
        }
        _ => UpdatePermission::Forbidden,
    };
    if usage.only_closing_packets_left(aead) {
        return match permission {
            UpdatePermission::Forbidden => Err(AeadLimitReachedError::ConfidentialityLimitReached),
            UpdatePermission::Now | UpdatePermission::AfterAcknowledgment(_) => Ok(true),
        };
    }
    Ok(match permission {
        UpdatePermission::Forbidden => false,
        UpdatePermission::Now => true,
        // a wait past what the instant type represents never ends: the
        // packets kept for closing are not waited for
        UpdatePermission::AfterAcknowledgment(at) => {
            keys.previous_generation().is_none()
                && checked_add(at, probe_timeout().saturating_mul(3)).is_some_and(|end| now >= end)
        }
    })
}

pub(super) fn ack_confirms_send<
    B: CryptoBackend,
    I: Copy,
    V: sakuya_packet_protection_v1::version::VersionProtection<B>,
    K,
>(
    keys: &OneRttKeys<B, I, V, K>,
    numbers: &KeyPhaseNumbers,
    opened_with: u64,
    largest: PacketNumber,
) -> Result<bool, AckWithOldKeysError> {
    if let Some(lowest_newer) = numbers.lowest_sent_after(opened_with)
        && largest >= lowest_newer
    {
        return AckWithOldKeysSnafu {
            largest,
            lowest_newer,
        }
        .fail();
    }
    Ok(match keys {
        OneRttKeys::Live(keys) if keys.send_confirmed_at().is_none() => numbers
            .lowest_sent(keys.send().generation().generation())
            .is_some_and(|lowest| largest >= lowest),
        _ => false,
    })
}

/// The packet numbered `number` was opened with the next receiving
/// generation and made `promotion`: check, against the logical path's
/// `numbers` from before the promotion, that the peer did not update again
/// before its last update was confirmed.
///
/// Only an update of the peer's is checked: when this side initiated, its
/// sending generation was ahead, and the promotion is the peer's answer.
/// When another logical path promoted the generation before, this one
/// knows no trigger and checks nothing.
///
/// # Errors
///
/// [`ConsecutiveKeyUpdatesError`]: this side has sent no ACK frame
/// for the packet that made the previous generation current on the
/// logical path.
pub(crate) fn check_peer_update(
    numbers: &KeyPhaseNumbers,
    promotion: Promotion,
    number: PacketNumber,
) -> Result<(), ConsecutiveKeyUpdatesError> {
    if !promotion.send_updated {
        return Ok(());
    }
    // invariant: a promoted generation follows the one it replaced
    let replaced = promotion.generation - 1;
    match numbers.trigger(replaced) {
        Some((trigger, false)) => ConsecutiveKeyUpdatesSnafu { trigger, number }.fail(),
        Some((_, true)) | None => Ok(()),
    }
}

#[cfg(test)]
mod tests;
