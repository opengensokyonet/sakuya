//! Default budgets for new attempts and stateless checks.
//!
//! Anyone can send an endpoint datagrams from forged addresses, and each one
//! that arrives without a connection can make the endpoint queue work or
//! send a response. The routing domain applies shared byte limits. The
//! host chooses the limits of the individual queues and reply tasks.

use core::num::NonZeroUsize;

/// Suggested limits for server tasks. [`RoutingConfig`](crate::unmatched::RoutingConfig)
/// uses the byte defaults. [`StatelessCheck`](crate::stateless_check::StatelessCheck)
/// takes the incoming and 0-RTT limits and the NEW_TOKEN record capacity.
/// Other limits are for the host to apply when constructing its queues
/// and tasks. The defaults are estimates, not measurements.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ServerQuotas {
    /// Reference capacity for the Retry policy in
    /// [`StatelessCheck`](crate::stateless_check::StatelessCheck). The host
    /// limits its own outstanding registrations and waiting tasks.
    pub incoming_queue_capacity: NonZeroUsize,
    /// How many bytes of datagrams the incoming connections waiting for the
    /// application can hold together: the first datagrams the endpoint took
    /// for them (payload plus [entry size](crate::incoming::taken_datagram_overhead)),
    /// and the later ones queued in their receivers, until they
    /// start ordinary I/O or are handed off. This limit is separate from
    /// the number of registered attempts, so that a flood of large datagrams cannot take
    /// more memory than this, whatever their number. A datagram that would
    /// pass it is dropped.
    pub incoming_queue_byte_capacity: usize,
    /// Maximum waiting attempts born from 0-RTT for the standalone
    /// stateless check, using the caller's count. Zero rejects all such
    /// attempts. Hosts using [`Admission`](crate::unmatched::admission::Admission)
    /// choose and enforce their own limit.
    pub zero_rtt_incoming_limit: usize,
    /// How many bytes the copies of datagrams that may start a connection
    /// can hold together while awaiting a decision: the copy routing makes
    /// for a datagram that may start a connection, from delivery until a
    /// connection claims the datagram, or the endpoint has dealt with it. Past
    /// it routing makes no copy, so a datagram nothing claims is dropped
    /// and the refusal is counted.
    pub unclaimed_byte_capacity: usize,
    /// How many Version Negotiation responses can wait to be sent.
    pub version_negotiation_queue_capacity: NonZeroUsize,
    /// How many Version Negotiation responses can be in the course of
    /// sending at a time.
    pub version_negotiation_send_set_capacity: NonZeroUsize,
    /// How many stateless Retry packets and Initial packets that close an
    /// attempt with INVALID_TOKEN can be in the course of sending at a time.
    pub retry_send_set_capacity: NonZeroUsize,
    /// Number of accepted NEW_TOKEN tokens to remember for replay checks.
    pub used_new_tokens_capacity: NonZeroUsize,
}

impl Default for ServerQuotas {
    /// A reference load of 1024 attempts, 4 MiB of incoming datagrams,
    /// a 0-RTT limit of 64 attempts, 1 MiB of unclaimed copies,
    /// a Version Negotiation queue of
    /// 64 with 16 sends in progress, 64 Retry and INVALID_TOKEN sends in
    /// progress, and a record of 65536 accepted NEW_TOKEN tokens.
    fn default() -> Self {
        Self {
            incoming_queue_capacity: NonZeroUsize::new(1024).unwrap(),
            incoming_queue_byte_capacity: 4 * 1024 * 1024,
            zero_rtt_incoming_limit: 64,
            unclaimed_byte_capacity: 1024 * 1024,
            version_negotiation_queue_capacity: NonZeroUsize::new(64).unwrap(),
            version_negotiation_send_set_capacity: NonZeroUsize::new(16).unwrap(),
            retry_send_set_capacity: NonZeroUsize::new(64).unwrap(),
            used_new_tokens_capacity: NonZeroUsize::new(65536).unwrap(),
        }
    }
}
