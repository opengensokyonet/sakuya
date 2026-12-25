//! What only one side of a connection keeps in its connection node: the
//! [`Own`](super::Side::Own) data of each side.
//!
//! A server keeps where its HANDSHAKE_DONE frame stands
//! ([`HandshakeDoneSource`]): it sends one once the handshake is complete,
//! in 1-RTT packets only, and sends it again while it is lost and not
//! acknowledged (RFC 9000 §12.4, §13.3, §19.20). A client keeps
//! [`ClientOnlyState`]: the token its Initial packets carry, where the
//! tokens its server gives in NEW_TOKEN frames go, and its Retry policy.
//! Both are where the HANDSHAKE_DONE frames of version 1 are found; a
//! client never has one waiting, and writes nothing if it is given one, as
//! a client must not send the frame (RFC 9000 §19.20).

pub(in crate::v1) mod driver;

use core::fmt;
use sakuya_wire_v1::frame::write::InFlightClass;
use std::collections::VecDeque;

use bytes::Bytes;

use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_wire::version::Version;
use sakuya_wire_v1::frame::handshake_done::HandshakeDoneFrame;

use super::{
    address_token::AddressTokenSink,
    component_events::HandshakeDonePendingChanged,
    feedback::HandshakeDoneSummary,
    retry::{ClientRetryPolicy, ReceivedRetry, RetryDecision},
};
use crate::{
    component_event::Happened,
    feedback::InjectSummary,
    frame_source::FrameSource,
    write::{OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};

/// Where a server's HANDSHAKE_DONE frame stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HandshakeDoneSource {
    /// The handshake is not complete: nothing is to be sent.
    #[default]
    NotDue,
    /// The frame waits to be sent: the handshake completed, or a frame of
    /// it was lost and none is acknowledged.
    Waiting,
    /// The frame was written into a packet whose fate is not known yet.
    InFlight,
    /// A packet with the frame was acknowledged.
    Delivered,
}

impl HandshakeDoneSource {
    /// The handshake is complete: the frame waits to be sent. A frame
    /// waiting already, in flight or delivered stays as it is. What
    /// happened, when the frame became due.
    #[must_use = "what happened is to be published in the lend"]
    pub(crate) fn due(&mut self) -> Option<Happened<HandshakeDonePendingChanged>> {
        if *self != Self::NotDue {
            return None;
        }
        *self = Self::Waiting;
        Some(Happened::new())
    }

    /// Whether the frame waits to be sent.
    pub fn is_waiting(&self) -> bool {
        *self == Self::Waiting
    }
}

/// The frame is written only while it waits, and is then in flight; a
/// frame lost while none is acknowledged waits again.
impl FrameSource for HandshakeDoneSource {
    type Summary = HandshakeDoneSummary;
    type Class = InFlightClass;
    type Item<'a> = ();

    fn supply<W, P, Idx>(
        &mut self,
        (): (),
        mut packet: OpenPacket<W, InFlightClass, P>,
    ) -> Supplied<W, InFlightClass, P>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<HandshakeDoneSummary, Idx>,
        P: PacketPosition,
    {
        if self.is_waiting()
            && packet
                .write_frame(
                    HandshakeDoneFrame,
                    <SummaryOf<W>>::inject_summary(HandshakeDoneSummary),
                )
                .is_ok()
        {
            *self = Self::InFlight;
        }
        Supplied::Open(packet)
    }

    fn delivered(&mut self, _: PacketNumberSpaceKind, _: HandshakeDoneSummary) {
        *self = Self::Delivered;
    }

    fn lost(&mut self, _: PacketNumberSpaceKind, _: &HandshakeDoneSummary) {
        if *self == Self::InFlight {
            *self = Self::Waiting;
        }
    }
}

/// What a client's [`ClientOnlyState`] is made from, which the connection
/// node takes once when it is built.
pub struct ClientOnlyStart<Tk, Rp> {
    start: Option<(Bytes, Tk, Rp)>,
}

impl<Tk, Rp> ClientOnlyStart<Tk, Rp> {
    /// A connection attempt that sends `token` in its Initial packets, an
    /// empty one for none, puts the tokens its server gives into `sink`,
    /// and decides with `retry_policy` whether to go on after a Retry.
    ///
    /// `token` is a token from a NEW_TOKEN frame of an earlier connection
    /// to the same server (RFC 9000 §8.1.3); whoever makes the connection
    /// leaves out one that does not fit in an Initial packet
    /// ([`fits_initial_packet`](super::address_token::fits_initial_packet)).
    pub fn new(token: Bytes, sink: Tk, retry_policy: Rp) -> Self {
        Self {
            start: Some((token, sink, retry_policy)),
        }
    }
}

impl<Tk, Rp> fmt::Debug for ClientOnlyStart<Tk, Rp> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientOnlyStart")
            .field("taken", &self.start.is_none())
            .finish_non_exhaustive()
    }
}

/// How many of the tokens received on a connection a client remembers to
/// tell a token that comes again: a NEW_TOKEN frame sent again because it
/// was declared lost comes within a few round trips of the first.
const REMEMBERED_TOKENS: usize = 4;

/// What only a client keeps in its connection node: the token every
/// Initial packet of the connection attempt carries, where the tokens its
/// server gives go, its Retry policy, and the most recent tokens, so it
/// can drop duplicates.
pub struct ClientOnlyState<Tk, Rp> {
    initial_token: Bytes,
    sink: Tk,
    retry_policy: Rp,
    received: VecDeque<Bytes>,
}

impl<Tk, Rp> ClientOnlyState<Tk, Rp> {
    fn take_start(start: &mut ClientOnlyStart<Tk, Rp>) -> Self {
        let (initial_token, sink, retry_policy) = start
            .start
            .take()
            .expect("the connection node is built once");
        Self {
            initial_token,
            sink,
            retry_policy,
            received: VecDeque::new(),
        }
    }

    /// The token the Initial packets carry; empty for none.
    pub fn initial_token(&self) -> &Bytes {
        &self.initial_token
    }

    /// The Retry policy.
    pub fn retry_policy_mut(&mut self) -> &mut Rp {
        &mut self.retry_policy
    }
}

impl<Tk, Rp: ClientRetryPolicy> ClientOnlyState<Tk, Rp> {
    /// A valid Retry `retry` with `token` arrived: the policy decides, and
    /// going on, the later Initial packets carry `token`.
    pub(super) fn retry(&mut self, retry: &ReceivedRetry, token: Bytes) -> RetryDecision {
        let decision = self.retry_policy.decide(retry);
        if decision == RetryDecision::Continue {
            self.initial_token = token;
        }
        decision
    }
}

impl<Tk: AddressTokenSink, Rp> ClientOnlyState<Tk, Rp> {
    /// The server gave `token` under `version`: it goes to the sink unless
    /// it is one of the tokens received last (RFC 9000 §19.7).
    pub(super) fn new_token(&mut self, token: Bytes, version: Version) {
        if self.received.contains(&token) {
            return;
        }
        if self.received.len() == REMEMBERED_TOKENS {
            self.received.pop_front();
        }
        self.received.push_back(token.clone());
        self.sink.keep(token, version);
    }
}

impl<Tk, Rp> fmt::Debug for ClientOnlyState<Tk, Rp> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientOnlyState")
            .field("initial_token_len", &self.initial_token.len())
            .field("received", &self.received.len())
            .finish_non_exhaustive()
    }
}

/// A client sends no HANDSHAKE_DONE frame (RFC 9000 §19.20): it never has
/// one waiting, and writes nothing when given one.
impl<Tk, Rp> FrameSource for ClientOnlyState<Tk, Rp> {
    type Summary = HandshakeDoneSummary;
    type Class = InFlightClass;
    type Item<'a> = ();

    fn supply<W, P, Idx>(
        &mut self,
        (): (),
        packet: OpenPacket<W, InFlightClass, P>,
    ) -> Supplied<W, InFlightClass, P>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<HandshakeDoneSummary, Idx>,
        P: PacketPosition,
    {
        Supplied::Open(packet)
    }

    fn delivered(&mut self, _: PacketNumberSpaceKind, _: HandshakeDoneSummary) {}

    fn lost(&mut self, _: PacketNumberSpaceKind, _: &HandshakeDoneSummary) {}
}

#[cfg(test)]
mod tests;
