//! What the queues of one layer leave, shared by the queues and the DATAGRAM
//! part's record outside the connection's tree from the first use of the
//! queues on ([`SharedRemains`]).
//!
//! After a panic nothing borrows the queues any more, and the tree of a
//! connection that ended is given up before it is dropped: whoever enters the
//! connection in between reads the datagrams left unread, the count of those
//! dropped and the tickets from here. So the queues hold nothing of it back
//! until they end. Its lock is taken under the queues' at most, and takes
//! none.

use alloc::{collections::BTreeMap, sync::Arc};
use std::sync::Mutex;

use nitori_io::Value;
use sakuya_link::record_queue::{BoxedRecordQueue, RecordQueue as _};
use sakuya_wire_v1::encryption_level::EncryptionLevel;

use crate::{
    DatagramItem, DatagramQueueBounds, ReceiveStep, lock, receive_step, send::DatagramKey,
};

/// What the queues of one layer leave (`Remains`), with `T` for each
/// datagram whose ticket names it by its key.
struct Remains<T> {
    /// The datagrams received that the application has not read, with the
    /// level of their packets.
    received: BoxedRecordQueue<EncryptionLevel>,
    /// Total charge for unread records, including each boxed entry.
    received_bytes: usize,
    /// How many were dropped because the receive queue was full.
    dropped: u64,
    tickets: BTreeMap<DatagramKey, T>,
}

/// One share of what the queues of a layer leave (`SharedRemains`); a clone
/// is the same.
pub(crate) struct SharedRemains<T>(Arc<Mutex<Remains<T>>>);

impl<T> Clone for SharedRemains<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<T> SharedRemains<T> {
    /// An empty receive queue holding at most `bytes` including overhead.
    pub(crate) fn new(bytes: usize) -> Self {
        Self(Arc::new(Mutex::new(Remains {
            received: BoxedRecordQueue::new(bytes),
            received_bytes: 0,
            dropped: 0,
            tickets: BTreeMap::new(),
        })))
    }

    /// One step of taking `data`, which came in a packet of `level`, within
    /// `bounds` ([`receive_step`]); what it drops is counted.
    pub(crate) fn receive(
        &self,
        bounds: &DatagramQueueBounds,
        level: EncryptionLevel,
        data: &[u8],
    ) -> ReceiveStep {
        let remains = &mut *lock(&self.0);
        let step = receive_step(
            &mut remains.received,
            &mut remains.received_bytes,
            bounds,
            level,
            data,
        );
        if !matches!(step, ReceiveStep::Kept) {
            remains.dropped = remains.dropped.saturating_add(1);
        }
        step
    }

    /// The next datagram received that was not read, with the metadata
    /// `metadata` makes of its packet's level.
    pub(crate) fn pop_received<M>(
        &self,
        metadata: impl FnOnce(EncryptionLevel) -> M,
    ) -> Option<DatagramItem<M>> {
        let record = {
            let mut remains = lock(&self.0);
            let record = remains.received.pop_front()?;
            remains.received_bytes -= record.bytes.len() + super::RECEIVE_DATAGRAM_OVERHEAD;
            record
        };
        Some(Value {
            value: record.bytes,
            metadata: metadata(record.meta),
        })
    }

    /// How many datagrams received were not read.
    pub(crate) fn unread(&self) -> usize {
        lock(&self.0).received.len()
    }

    /// How many datagrams received were dropped because the receive queue
    /// was full.
    pub(crate) fn dropped(&self) -> u64 {
        lock(&self.0).dropped
    }

    #[cfg(test)]
    pub(crate) fn ticket_count(&self) -> usize {
        lock(&self.0).tickets.len()
    }

    /// Keep `ticket` for the held datagram of `key`.
    pub(crate) fn keep_ticket(&self, key: DatagramKey, ticket: T) {
        let replaced = lock(&self.0).tickets.insert(key, ticket);
        drop(replaced);
    }

    /// What is kept for the held datagram of `key`.
    pub(crate) fn ticket(&self, key: DatagramKey) -> Option<T>
    where
        T: Clone,
    {
        lock(&self.0).tickets.get(&key).cloned()
    }

    /// The datagram of `key` is no longer held: what was kept for it.
    pub(crate) fn take_ticket(&self, key: DatagramKey) -> Option<T> {
        lock(&self.0).tickets.remove(&key)
    }
}
