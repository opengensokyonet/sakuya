//! The datagrams that the application gave the endpoint, and what became of them.

use sakuya_connection_datagram::{application::SendDatagramError, send::WithdrawReport};

use super::super::harness::QUEUED_DATAGRAMS;

/// How many octets at the start of a payload tell it from the others.
const NUMBER_LEN: usize = 2;

/// The payloads that the endpoint took and that were not seen in a packet.
///
/// The endpoint refuses a new one when its queue is full, and drops none of those
/// that it took. It is not asked in which order they go: those of one urgency take
/// turns, and a long one lets a short one pass when a packet has little room.
#[derive(Default)]
pub(super) struct TakenDatagrams {
    /// How many payloads were made.
    made: u16,
    waiting: Vec<Vec<u8>>,
    /// A packet did not open, so some of those that wait can be gone.
    unsure: bool,
}

impl TakenDatagrams {
    /// A payload that no other equals, unless it is shorter than its number.
    pub(super) fn payload(&mut self, len: usize, fill: u8) -> Vec<u8> {
        self.made = self.made.wrapping_add(1);
        let mut payload = vec![fill; len];
        for (octet, number) in payload.iter_mut().zip(self.made.to_be_bytes()) {
            *octet = number;
        }
        payload
    }

    /// The endpoint took `payload`.
    ///
    /// That the ticket of an earlier one was dropped does not take that one out of
    /// the queue: if it did, more would wait here than the queue holds.
    pub(super) fn take(&mut self, payload: Vec<u8>) {
        self.waiting.push(payload);
        assert!(
            self.unsure || self.waiting.len() <= QUEUED_DATAGRAMS,
            "R5 violation: SUT took a DATAGRAM with {} others that it never sent, in a queue of {QUEUED_DATAGRAMS}",
            self.waiting.len() - 1
        );
    }

    /// The endpoint did not take one.
    pub(super) fn refused<C>(&self, error: &SendDatagramError<C>) {
        if matches!(error, SendDatagramError::QueueFull) {
            // The payloads are too short to fill the queue with their octets.
            assert!(
                self.waiting.len() >= QUEUED_DATAGRAMS,
                "R6 violation: the DATAGRAM send queue is full with {} payloads waiting",
                self.waiting.len()
            );
        }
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
