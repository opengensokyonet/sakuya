//! The datagrams that the application gave the endpoint, and what became of them.

use sakuya_connection_datagram::{
    SEND_DATAGRAM_OVERHEAD,
    application::SendDatagramError,
    send::{DatagramState, WithdrawReport},
};

use super::super::harness::DATAGRAM_QUEUE_BYTES;

/// How many octets at the start of a payload tell it from the others.
const NUMBER_LEN: usize = 2;

/// The payloads that the endpoint took and that were not seen in a packet.
///
/// The endpoint refuses a new one when its queue is full, and drops none of those
/// that it took. It is not asked in which order they go: those of one urgency take
/// turns, and a long one lets a short one pass when a packet has little room.
pub(super) struct TakenDatagrams {
    /// The `max_datagram_frame_size` of the peer, 0 if it sent none.
    peer_limit: usize,
    /// How many payloads were made.
    made: u16,
    waiting: Vec<Vec<u8>>,
    /// A packet did not open, so some of those that wait can be gone.
    unsure: bool,
}

impl TakenDatagrams {
    pub(super) fn new(peer_limit: Option<u16>) -> Self {
        Self {
            peer_limit: peer_limit.unwrap_or(0).into(),
            made: 0,
            waiting: Vec::new(),
            unsure: false,
        }
    }

    /// A payload that no other equals, unless it is shorter than its number.
    pub(super) fn payload(&mut self, len: usize, fill: u8) -> Vec<u8> {
        self.made = self.made.wrapping_add(1);
        let mut payload = vec![fill; len];
        for (octet, number) in payload.iter_mut().zip(self.made.to_be_bytes()) {
            *octet = number;
        }
        payload
    }

    fn waiting_bytes(&self) -> usize {
        self.waiting
            .iter()
            .map(|payload| payload.len() + SEND_DATAGRAM_OVERHEAD)
            .sum()
    }

    /// The endpoint took `payload`.
    ///
    /// If it lets go of an earlier one that it did not send, for example because
    /// the ticket was dropped, that shows once more wait here than the queue holds.
    pub(super) fn take(&mut self, payload: Vec<u8>) {
        // A frame without a length has its type before the data.
        assert!(
            payload.len() < self.peer_limit,
            "R5 violation: SUT took a DATAGRAM payload (len={}) for a peer whose limit is {}",
            payload.len(),
            self.peer_limit
        );
        self.waiting.push(payload);
        assert!(
            self.unsure || self.waiting_bytes() <= DATAGRAM_QUEUE_BYTES,
            "R5 violation: SUT took a DATAGRAM with {} others that it never sent, in a queue of {DATAGRAM_QUEUE_BYTES} bytes",
            self.waiting.len() - 1
        );
    }

    /// The endpoint did not take a payload of `len` octets.
    pub(super) fn refused<C>(&self, len: usize, error: &SendDatagramError<C>) {
        match error {
            SendDatagramError::QueueFull => assert!(
                self.waiting_bytes() + len + SEND_DATAGRAM_OVERHEAD > DATAGRAM_QUEUE_BYTES,
                "R6 violation: the DATAGRAM send queue is full with {} payloads waiting",
                self.waiting.len()
            ),
            SendDatagramError::NotSupportedByPeer => assert!(
                self.peer_limit == 0,
                "R5 violation: SUT sends no DATAGRAM to a peer whose limit is {}",
                self.peer_limit
            ),
            SendDatagramError::TooLarge { .. } => {
                // The type, the length and the data.
                let frame = 1 + if len < 64 { 1 } else { 2 } + len;
                assert!(
                    frame > self.peer_limit,
                    "R5 violation: SUT refused a DATAGRAM frame of {frame} octets for a peer whose limit is {}",
                    self.peer_limit
                );
            }
            SendDatagramError::LayerEnded { .. } => {}
        }
    }

    /// The ticket of `payload` reports `state`, once all that the endpoint sent was
    /// seen.
    pub(super) fn reported(&self, payload: &[u8], state: DatagramState) {
        if self.unsure || payload.len() < NUMBER_LEN {
            return;
        }
        let waits = self.waiting.iter().any(|waits| waits == payload);
        let reported = match state {
            DatagramState::Waiting | DatagramState::WaitingTooLarge => true,
            DatagramState::Sent | DatagramState::Acknowledged | DatagramState::Lost => false,
            // The end of the layer does that.
            DatagramState::Withdrawn(_) => return,
        };
        assert!(
            waits == reported,
            "R5 violation: SUT reports {state:?} for a DATAGRAM, and that it waits is {waits}"
        );
    }

    /// The application withdrew `payload`.
    pub(super) fn withdrawn(&mut self, payload: &[u8], report: WithdrawReport) {
        match report {
            WithdrawReport::Withdrawn => assert!(
                self.remove(payload),
                "R5 violation: SUT withdrew a DATAGRAM that it sent already"
            ),
            WithdrawReport::Consumed => assert!(
                self.unsure
                    || payload.len() < NUMBER_LEN
                    || self.waiting.iter().all(|waits| waits != payload),
                "R5 violation: SUT reported a DATAGRAM as sent that was in no packet"
            ),
        }
    }

    /// The endpoint sent `payload`, which it does once at most (RFC 9221 §5.1).
    pub(super) fn sent(&mut self, payload: &[u8]) {
        assert!(
            self.remove(payload),
            "R5 violation: SUT sent a DATAGRAM payload (len={}) that the application withdrew, or more often than the application did",
            payload.len()
        );
    }

    /// The endpoint sent a packet that did not open.
    pub(super) fn missed_a_packet(&mut self) {
        self.unsure = true;
    }

    fn remove(&mut self, payload: &[u8]) -> bool {
        let at = self.waiting.iter().position(|waits| waits == payload);
        at.map(|at| self.waiting.remove(at)).is_some()
    }
}

/// The ticket of a payload that the endpoint took.
pub(super) struct Ticketed<T> {
    pub(super) payload: Vec<u8>,
    pub(super) ticket: T,
}
