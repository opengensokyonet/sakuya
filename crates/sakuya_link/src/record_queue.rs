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
//!   fixed size, never across a block boundary, counts each block in full
//!   from when it is allocated together with the fixed memory each of its
//!   records takes, and frees a block as soon as its records have been taken
//!   out.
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

    /// The bytes of memory the queue counts for its records, including space
    /// that no record uses: the rest of a block that records are still
    /// written into, or the end of one a record did not fit in. Whether the
    /// fixed memory of each record counts is the implementation's to say.
    fn held_bytes(&self) -> usize;
}

/// A record queue that keeps records one after another in blocks of
/// `BLOCK_SIZE` bytes.
///
/// A record never crosses a block boundary: one that does not fit in the
/// space left in the newest block starts a new block. A record longer than
/// `BLOCK_SIZE` gets a block of exactly its length. Blocks are allocated when
/// needed, without zeroing: a block is written in order as records are copied
/// in. A block is freed as soon as its last record has been taken out; none is
/// kept for reuse.
///
/// The memory held ([`held_bytes`](RecordQueue::held_bytes)) has two parts.
/// A block counts in full from the moment it is allocated, the space no
/// record uses yet included. Each record adds its fixed overhead: the entry
/// the queue keeps for it, its metadata included, and what the caller says
/// the record keeps allocated outside the queue
/// ([`push_with_attached`](Self::push_with_attached)). The overhead of a
/// record counts until its block is freed, also once the record was taken
/// out, so that what the queue holds shrinks once for each block. The byte
/// capacity thus bounds how many records of a few bytes, or of none, the
/// queue holds, as well as its blocks. Room for further entries that the
/// queue has allocated ahead, as a growing list does, is not counted.
///
/// A queue whose byte capacity is below `BLOCK_SIZE` and the overhead of one
/// record together holds no record.
///
/// [`pop_front`](RecordQueue::pop_front) copies the record out of its block.
///
/// `BLOCK_SIZE` is a power of two, not zero and at most `isize::MAX`, the most
/// bytes one allocation can have, which is checked when the queue is built. The byte capacity is a value given at construction; it is
/// not rounded to blocks.
pub struct BlockRecordQueue<M, const BLOCK_SIZE: usize = 16384> {
    blocks: VecDeque<Block>,
    records: VecDeque<BlockEntry<M>>,
    byte_capacity: usize,
    held_bytes: usize,
}

/// A block, with what of it is written and how far it has been read.
struct Block {
    /// The records written so far, one after another; its length is the end
    /// of the last record written. The block was allocated with room for
    /// `size` bytes and is never grown.
    data: Vec<u8>,
    /// The bytes allocated for the block, as counted in `held_bytes`.
    size: usize,
    /// The overhead of every record written into the block, taken out or
    /// not, as counted in `held_bytes`.
    overhead: usize,
    /// The start of the oldest record not yet taken out.
    head: usize,
    /// The records in the block not yet taken out.
    records: usize,
}

impl Block {
    /// The space left after the last record written.
    fn room(&self) -> usize {
        self.size - self.data.len()
    }
}

struct BlockEntry<M> {
    meta: M,
    len: usize,
}

impl<M, const BLOCK_SIZE: usize> BlockRecordQueue<M, BLOCK_SIZE> {
    /// An empty queue that holds at most `byte_capacity` bytes: its blocks
    /// and the overhead of their records.
    ///
    /// Building a queue whose `BLOCK_SIZE` is not a power of two, is zero, or
    /// is above `isize::MAX` is a compile-time error:
    ///
    /// ```compile_fail,E0080
    /// use sakuya_link::record_queue::BlockRecordQueue;
    ///
    /// const TOO_LARGE: usize = isize::MAX as usize + 1;
    /// let queue = BlockRecordQueue::<(), TOO_LARGE>::new(usize::MAX);
    /// ```
    #[must_use]
    pub fn new(byte_capacity: usize) -> Self {
        const {
            assert!(
                BLOCK_SIZE.is_power_of_two(),
                "BLOCK_SIZE must be a power of two and not zero"
            );
            assert!(
                BLOCK_SIZE <= isize::MAX as usize,
                "BLOCK_SIZE must be at most isize::MAX"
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

    /// By how many bytes [`held_bytes`](RecordQueue::held_bytes) grows when
    /// a record of `len` bytes that keeps `attached_bytes` allocated outside
    /// the queue is pushed: the overhead of the record, and the size of a new
    /// block when the newest one has no room for it. It does not look at the
    /// byte capacity. Growth above `usize::MAX` is reported as `usize::MAX`.
    #[must_use]
    pub fn growth_for(&self, len: usize, attached_bytes: usize) -> usize {
        Self::block_growth(self.blocks.back(), len)
            .saturating_add(size_of::<BlockEntry<M>>())
            .saturating_add(attached_bytes)
    }

    fn block_growth(last: Option<&Block>, len: usize) -> usize {
        match last {
            Some(block) if block.room() >= len => 0,
            _ => len.max(BLOCK_SIZE),
        }
    }

    /// Copies `bytes` in as the newest record, with `meta`, as
    /// [`push`](RecordQueue::push) does, for a record whose metadata keeps
    /// `attached_bytes` allocated outside the queue. They count in
    /// [`held_bytes`](RecordQueue::held_bytes) with the queue's own entry.
    ///
    /// # Errors
    ///
    /// [`RecordQueueFullError`] when the queue, with this record added,
    /// would hold more than its byte capacity. The queue is unchanged.
    pub fn push_with_attached(
        &mut self,
        meta: M,
        bytes: &[u8],
        attached_bytes: usize,
    ) -> Result<(), RecordQueueFullError<M>> {
        let len = bytes.len();
        let Some(overhead) = size_of::<BlockEntry<M>>().checked_add(attached_bytes) else {
            return Err(RecordQueueFullError::new(meta));
        };
        let last = self.blocks.back_mut();
        let size = Self::block_growth(last.as_deref(), len);
        let Some(held) = self
            .held_bytes
            .checked_add(size)
            .and_then(|n| n.checked_add(overhead))
        else {
            return Err(RecordQueueFullError::new(meta));
        };
        if held > self.byte_capacity {
            return Err(RecordQueueFullError::new(meta));
        }
        if let Some(block) = last.filter(|_| size == 0) {
            // The block was counted in full when it was allocated.
            block.data.extend_from_slice(bytes);
            block.overhead += overhead;
            block.records += 1;
        } else {
            // Not zeroed: the records are written in order, and nothing
            // past the last one is read.
            let mut data = Vec::with_capacity(size);
            data.extend_from_slice(bytes);
            self.blocks.push_back(Block {
                data,
                size,
                overhead,
                head: 0,
                records: 1,
            });
        }
        self.held_bytes = held;
        self.records.push_back(BlockEntry { meta, len });
        Ok(())
    }

    /// Puts the records of `front` before the records of this queue, in
    /// their order, with the blocks that hold them; the byte capacity stays
    /// this queue's. Nothing is copied: the blocks move, and what the two
    /// queues held is held by this one.
    ///
    /// The caller keeps what the two hold together within the byte capacity,
    /// as the queue it put records back into would: it does not check, and
    /// a queue holding more than its capacity takes no record until it holds
    /// less again.
    pub fn prepend(&mut self, mut front: Self) {
        front.blocks.append(&mut self.blocks);
        front.records.append(&mut self.records);
        self.blocks = front.blocks;
        self.records = front.records;
        self.held_bytes += front.held_bytes;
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
            self.held_bytes -= block.size + block.overhead;
            self.blocks.pop_front();
        }
        Some(entry)
    }
}

impl<M, const BLOCK_SIZE: usize> RecordQueue for BlockRecordQueue<M, BLOCK_SIZE> {
    type Meta = M;
    type Owned = Bytes;

    fn push(&mut self, meta: M, bytes: &[u8]) -> Result<(), RecordQueueFullError<M>> {
        self.push_with_attached(meta, bytes, 0)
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
/// ([`held_bytes`](RecordQueue::held_bytes)) counts the payload and
/// [fixed entry size](Self::RECORD_OVERHEAD) of every record, even an empty one.
pub struct BoxedRecordQueue<M> {
    records: VecDeque<Record<M, Box<[u8]>>>,
    byte_capacity: usize,
    held_bytes: usize,
}

impl<M> BoxedRecordQueue<M> {
    /// Size of a deque entry, including metadata, padding and the boxed
    /// slice descriptor. Excludes allocator bookkeeping and spare capacity.
    pub const RECORD_OVERHEAD: usize = size_of::<Record<M, Box<[u8]>>>();

    fn after_push(&self, payload: usize) -> Option<usize> {
        payload
            .checked_add(Self::RECORD_OVERHEAD)?
            .checked_add(self.held_bytes)
            .filter(|&total| total <= self.byte_capacity)
    }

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
        let Some(total) = self.after_push(bytes.len()) else {
            return Err(RecordQueueFullError::new(meta));
        };
        self.records.push_back(Record {
            meta,
            bytes: Box::from(bytes),
        });
        self.held_bytes = total;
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
        self.held_bytes -= record.bytes.len() + Self::RECORD_OVERHEAD;
        Some(Record {
            meta: record.meta,
            bytes: Bytes::from(record.bytes),
        })
    }

    fn discard_front(&mut self) -> Option<M> {
        let record = self.records.pop_front()?;
        self.held_bytes -= record.bytes.len() + Self::RECORD_OVERHEAD;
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
