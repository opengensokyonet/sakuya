//! First-in first-out storage for byte records, bounded by bytes.
//!
//! A [`RecordQueue`] holds records, each a piece of metadata and the bytes of
//! one received message, in arrival order. It owns the bytes it holds: a
//! caller copies a message in with [`push`](RecordQueue::push), so nothing in
//! the queue shares an allocation with the buffer the message arrived in. The
//! queue decides whether a record fits, because only it knows how much
//! memory it holds for the records, including space that no record can use.
//! It does not limit the number of records, choose what to drop when it is
//! full, or track tickets for the records; the code that holds the queue
//! does.
//!
//! Two implementations keep the bytes differently:
//!
//! - [`BlockRecordQueue`] keeps records one after another in blocks of a
//!   fixed size, never across a block boundary, and frees a block as soon as
//!   its records have been taken out.
//! - [`BoxedRecordQueue`] keeps each record in an allocation of exactly its
//!   size, and hands that allocation out when the record is taken.
//!
//! A queue takes `&mut self`; sharing one between tasks is up to the holder.

use core::fmt;
use std::collections::VecDeque;

use bytes::{Buf, Bytes};

/// One record of a [`RecordQueue`]: its metadata and its bytes.
///
/// The queue hands out `Record<&mut Meta, &mut [u8]>` to look at the oldest
/// record and `Record<Meta, Owned>` to take it out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record<M, B> {
    /// What the holder of the queue keeps with the record besides its bytes.
    pub meta: M,
    /// The bytes of the record.
    pub bytes: B,
}

/// Why [`RecordQueue::push`] did not take a record: the queue would hold
/// more than its byte capacity.
///
/// The record's metadata is given back with [`into_meta`](Self::into_meta);
/// the bytes were only borrowed and are still with the caller. `M` need not
/// implement `Debug` or `Error`.
pub struct RecordQueueFullError<M> {
    meta: M,
}

impl<M> RecordQueueFullError<M> {
    /// The error for a record whose metadata was `meta`.
    #[must_use]
    pub fn new(meta: M) -> Self {
        Self { meta }
    }

    /// The metadata of the record that did not fit.
    #[must_use]
    pub fn into_meta(self) -> M {
        self.meta
    }
}

impl<M> fmt::Debug for RecordQueueFullError<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordQueueFullError")
            .finish_non_exhaustive()
    }
}

impl<M> fmt::Display for RecordQueueFullError<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the record queue is full")
    }
}

impl<M> core::error::Error for RecordQueueFullError<M> {}

/// First-in first-out storage for byte records, bounded by the bytes it
/// holds.
///
/// A record goes in whole with [`push`](Self::push) and comes out whole,
/// oldest first, with [`pop_front`](Self::pop_front) or
/// [`discard_front`](Self::discard_front). The bytes are copied in, so the
/// queue owns everything it holds. The byte capacity is fixed when the queue
/// is built, and the queue judges whether a record fits against the memory it
/// holds ([`held_bytes`](Self::held_bytes)), which can exceed the sum of the
/// record lengths.
pub trait RecordQueue {
    /// What the holder keeps with each record besides its bytes.
    type Meta;

    /// The bytes of a record taken out with [`pop_front`](Self::pop_front),
    /// owned by whoever took them.
    type Owned: Buf;

    /// Copies `bytes` in as the newest record, with `meta`.
    ///
    /// # Errors
    ///
    /// [`RecordQueueFullError`] when the queue, with this record added,
    /// would hold more than its byte capacity. The queue is unchanged and
    /// the error gives `meta` back.
    fn push(
        &mut self,
        meta: Self::Meta,
        bytes: &[u8],
    ) -> Result<(), RecordQueueFullError<Self::Meta>>;

    /// The oldest record, with its metadata and bytes open to change in
    /// place, or `None` when the queue is empty.
    ///
    /// The length of the bytes cannot change.
    fn front_mut(&mut self) -> Option<Record<&mut Self::Meta, &mut [u8]>>;

    /// Takes out the oldest record whole, or `None` when the queue is empty.
    ///
    /// An implementation that keeps each record in an allocation of its own
    /// hands that allocation out without copying; one that keeps records
    /// together copies the bytes out.
    fn pop_front(&mut self) -> Option<Record<Self::Meta, Self::Owned>>;

    /// Drops the oldest record's bytes and gives back its metadata, or
    /// `None` when the queue is empty.
    fn discard_front(&mut self) -> Option<Self::Meta>;

    /// The number of records in the queue.
    fn len(&self) -> usize;

    /// Whether the queue holds no records.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The bytes of memory the queue holds for its records, including space
    /// that no record can use, such as the end of a block a record did not
    /// fit in.
    fn held_bytes(&self) -> usize;
}

/// A record queue that keeps records one after another in blocks of
/// `BLOCK_SIZE` bytes.
///
/// A record never crosses a block boundary: one that does not fit in the
/// space left in the newest block starts a new block, and the space left is
/// counted as held ([`held_bytes`](RecordQueue::held_bytes)) from then on. A
/// record longer than `BLOCK_SIZE` gets a block of exactly its length. Blocks
/// are allocated when needed and freed as soon as their last record has been
/// taken out; none is kept for reuse.
///
/// [`pop_front`](RecordQueue::pop_front) copies the record out of its block.
///
/// `BLOCK_SIZE` is a power of two and not zero, which is checked when the
/// queue is built. The byte capacity is a value given at construction; it is
/// not rounded to blocks.
pub struct BlockRecordQueue<M, const BLOCK_SIZE: usize = 16384> {
    blocks: VecDeque<Block>,
    records: VecDeque<BlockEntry<M>>,
    byte_capacity: usize,
    held_bytes: usize,
}

/// A block, with how much of it is claimed and how far it has been read.
struct Block {
    data: Box<[u8]>,
    /// The end of the claimed part: the end of the last record written, or
    /// the whole block once a later block has been started.
    filled: usize,
    /// The start of the oldest record not yet taken out.
    head: usize,
    /// The records in the block not yet taken out.
    records: usize,
}

struct BlockEntry<M> {
    meta: M,
    len: usize,
}

impl<M, const BLOCK_SIZE: usize> BlockRecordQueue<M, BLOCK_SIZE> {
    /// An empty queue that holds at most `byte_capacity` bytes, counting the
    /// space blocks leave unused.
    ///
    /// Building a queue whose `BLOCK_SIZE` is not a power of two, or is zero,
    /// is a compile-time error.
    #[must_use]
    pub fn new(byte_capacity: usize) -> Self {
        const {
            assert!(
                BLOCK_SIZE.is_power_of_two(),
                "BLOCK_SIZE must be a power of two and not zero"
            );
        }
        Self {
            blocks: VecDeque::new(),
            records: VecDeque::new(),
            byte_capacity,
            held_bytes: 0,
        }
    }

    /// The most bytes the queue holds, as given to [`new`](Self::new).
    #[must_use]
    pub fn byte_capacity(&self) -> usize {
        self.byte_capacity
    }

    /// Moves past the oldest record, freeing its block if it was the last
    /// one in the block, and returns the record's entry.
    fn advance(&mut self) -> Option<BlockEntry<M>> {
        let entry = self.records.pop_front()?;
        let block = self
            .blocks
            .front_mut()
            .expect("a record is in a block; checked by every push");
        block.head += entry.len;
        block.records -= 1;
        if block.records == 0 {
            self.held_bytes -= block.filled;
            self.blocks.pop_front();
        }
        Some(entry)
    }
}

impl<M, const BLOCK_SIZE: usize> RecordQueue for BlockRecordQueue<M, BLOCK_SIZE> {
    type Meta = M;
    type Owned = Bytes;

    fn push(&mut self, meta: M, bytes: &[u8]) -> Result<(), RecordQueueFullError<M>> {
        let len = bytes.len();
        let fits_in_last = self
            .blocks
            .back()
            .is_some_and(|block| block.data.len() - block.filled >= len);
        if fits_in_last {
            if self.held_bytes + len > self.byte_capacity {
                return Err(RecordQueueFullError::new(meta));
            }
            let block = self
                .blocks
                .back_mut()
                .expect("`fits_in_last` is true only with a last block");
            block.data[block.filled..block.filled + len].copy_from_slice(bytes);
            block.filled += len;
            block.records += 1;
            self.held_bytes += len;
        } else {
            // The space left in the last block is lost to later records.
            let lost = self
                .blocks
                .back()
                .map_or(0, |block| block.data.len() - block.filled);
            if self.held_bytes + lost + len > self.byte_capacity {
                return Err(RecordQueueFullError::new(meta));
            }
            let mut data = vec![0; len.max(BLOCK_SIZE)].into_boxed_slice();
            data[..len].copy_from_slice(bytes);
            if let Some(last) = self.blocks.back_mut() {
                last.filled = last.data.len();
            }
            self.blocks.push_back(Block {
                data,
                filled: len,
                head: 0,
                records: 1,
            });
            self.held_bytes += lost + len;
        }
        self.records.push_back(BlockEntry { meta, len });
        Ok(())
    }

    fn front_mut(&mut self) -> Option<Record<&mut M, &mut [u8]>> {
        let entry = self.records.front_mut()?;
        let block = self.blocks.front_mut()?;
        Some(Record {
            meta: &mut entry.meta,
            bytes: &mut block.data[block.head..block.head + entry.len],
        })
    }

    fn pop_front(&mut self) -> Option<Record<M, Bytes>> {
        let len = self.records.front()?.len;
        let block = self.blocks.front()?;
        let bytes = Bytes::copy_from_slice(&block.data[block.head..block.head + len]);
        let entry = self.advance()?;
        Some(Record {
            meta: entry.meta,
            bytes,
        })
    }

    fn discard_front(&mut self) -> Option<M> {
        self.advance().map(|entry| entry.meta)
    }

    fn len(&self) -> usize {
        self.records.len()
    }

    fn held_bytes(&self) -> usize {
        self.held_bytes
    }
}

impl<M, const BLOCK_SIZE: usize> fmt::Debug for BlockRecordQueue<M, BLOCK_SIZE> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlockRecordQueue")
            .field("block_size", &BLOCK_SIZE)
            .field("len", &self.records.len())
            .field("blocks", &self.blocks.len())
            .field("held_bytes", &self.held_bytes)
            .field("byte_capacity", &self.byte_capacity)
            .finish()
    }
}

/// A record queue that keeps each record in an allocation of exactly its
/// length.
///
/// [`pop_front`](RecordQueue::pop_front) hands that allocation out as the
/// record's bytes without copying. The memory held
/// ([`held_bytes`](RecordQueue::held_bytes)) is the sum of the record
/// lengths.
pub struct BoxedRecordQueue<M> {
    records: VecDeque<Record<M, Box<[u8]>>>,
    byte_capacity: usize,
    held_bytes: usize,
}

impl<M> BoxedRecordQueue<M> {
    /// An empty queue that holds at most `byte_capacity` bytes of records.
    #[must_use]
    pub fn new(byte_capacity: usize) -> Self {
        Self {
            records: VecDeque::new(),
            byte_capacity,
            held_bytes: 0,
        }
    }

    /// The most bytes the queue holds, as given to [`new`](Self::new).
    #[must_use]
    pub fn byte_capacity(&self) -> usize {
        self.byte_capacity
    }
}

impl<M> RecordQueue for BoxedRecordQueue<M> {
    type Meta = M;
    type Owned = Bytes;

    fn push(&mut self, meta: M, bytes: &[u8]) -> Result<(), RecordQueueFullError<M>> {
        if self.held_bytes + bytes.len() > self.byte_capacity {
            return Err(RecordQueueFullError::new(meta));
        }
        self.held_bytes += bytes.len();
        self.records.push_back(Record {
            meta,
            bytes: Box::from(bytes),
        });
        Ok(())
    }

    fn front_mut(&mut self) -> Option<Record<&mut M, &mut [u8]>> {
        let record = self.records.front_mut()?;
        Some(Record {
            meta: &mut record.meta,
            bytes: &mut record.bytes,
        })
    }

    fn pop_front(&mut self) -> Option<Record<M, Bytes>> {
        let record = self.records.pop_front()?;
        self.held_bytes -= record.bytes.len();
        Some(Record {
            meta: record.meta,
            bytes: Bytes::from(record.bytes),
        })
    }

    fn discard_front(&mut self) -> Option<M> {
        let record = self.records.pop_front()?;
        self.held_bytes -= record.bytes.len();
        Some(record.meta)
    }

    fn len(&self) -> usize {
        self.records.len()
    }

    fn held_bytes(&self) -> usize {
        self.held_bytes
    }
}

impl<M> fmt::Debug for BoxedRecordQueue<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoxedRecordQueue")
            .field("len", &self.records.len())
            .field("held_bytes", &self.held_bytes)
            .field("byte_capacity", &self.byte_capacity)
            .finish()
    }
}

#[cfg(test)]
mod tests;
