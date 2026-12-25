//! The storage a send buffer lends ([`LentBlocks`]).
use crate::send_buffer::lending::LentStorage;
use bytes::{Buf, BytesMut};
use core::num::NonZeroUsize;

/// Storage an [`OffsetMapStreamSendBuffer`](super::OffsetMapStreamSendBuffer)
/// lent: the room left in one of its blocks and, if that is little, all of the
/// next one, which is allocated only when bytes are put there.
///
/// Bytes go into one block at a time, [`block_mut`](Self::block_mut), and
/// [`move_on`](Self::move_on) goes to the next. [`put_slice`](Self::put_slice)
/// does both.
#[derive(Debug)]
pub struct LentBlocks(Filling);

/// Which of the blocks bytes go into.
#[derive(Debug)]
enum Filling {
    /// The one with the room that was lent.
    First {
        /// `None` if there was no room to lend.
        block: Option<BytesMut>,
        /// The size of the block behind it, not allocated yet.
        next: Option<NonZeroUsize>,
    },
    /// The one behind it.
    Next {
        /// The first block, with what was put there.
        before: Option<BytesMut>,
        block: BytesMut,
        /// The size `block` was allocated with.
        allocated: NonZeroUsize,
    },
}

impl LentBlocks {
    /// The room of `block`, which is empty, and a block of `next` bytes.
    pub(super) fn new(block: Option<BytesMut>, next: Option<NonZeroUsize>) -> Self {
        Self(Filling::First { block, next })
    }

    fn before(&self) -> &[u8] {
        match &self.0 {
            Filling::Next {
                before: Some(before),
                ..
            } => before,
            Filling::First { .. } | Filling::Next { before: None, .. } => &[],
        }
    }

    fn block(&self) -> Option<&BytesMut> {
        match &self.0 {
            Filling::First { block, .. } => block.as_ref(),
            Filling::Next { block, .. } => Some(block),
        }
    }

    /// The bytes put into the block that bytes go into now. Up to
    /// [`block_room`](Self::block_room) more may be put behind them.
    pub fn block_mut(&mut self) -> &mut BytesMut {
        match &mut self.0 {
            Filling::First { block, .. } => block.get_or_insert_default(),
            Filling::Next { block, .. } => block,
        }
    }

    /// The room left in the block that bytes go into now.
    pub fn block_room(&self) -> usize {
        self.block()
            .map_or(0, |block| block.capacity() - block.len())
    }

    /// Goes on to the next block, and leaves the room of this one; `false`,
    /// and nothing changes, if there is none.
    pub fn move_on(&mut self) -> bool {
        let Filling::First {
            block,
            next: Some(size),
        } = &mut self.0
        else {
            return false;
        };
        self.0 = Filling::Next {
            before: block.take(),
            block: BytesMut::with_capacity(size.get()),
            allocated: *size,
        };
        true
    }

    /// The block to put `wanted` bytes into in one piece: the next one, if
    /// this one does not have the room.
    pub fn block_for(&mut self, wanted: usize) -> &mut BytesMut {
        if self.block_room() < wanted {
            self.move_on();
        }
        self.block_mut()
    }

    /// Puts `bytes` behind what was put before, across the blocks.
    ///
    /// # Panics
    ///
    /// If there is no [`room`](LentStorage::room) for them.
    pub fn put_slice(&mut self, mut bytes: &[u8]) {
        assert!(bytes.len() <= self.room(), "the storage has room");
        while !bytes.is_empty() {
            if self.block_room() == 0 {
                self.move_on();
            }
            let (now, later) = bytes.split_at(bytes.len().min(self.block_room()));
            self.block_mut().extend_from_slice(now);
            bytes = later;
        }
    }

    /// Keeps the first `len` of the bytes that were put; nothing changes if
    /// there are no more.
    pub fn truncate(&mut self, len: usize) {
        let before = self.before().len();
        self.block_mut().truncate(len.saturating_sub(before));
        if let Filling::Next {
            before: Some(before),
            ..
        } = &mut self.0
        {
            before.truncate(len);
        }
    }

    pub(super) fn into_parts(self) -> Parts {
        match self.0 {
            Filling::First { block, .. } => Parts {
                before: None,
                last: block,
                allocated: None,
            },
            Filling::Next {
                before,
                block,
                allocated,
            } => Parts {
                before,
                last: Some(block),
                allocated: Some(allocated),
            },
        }
    }
}

/// The blocks of a [`LentBlocks`] that was given back, with what was put
/// there.
pub(super) struct Parts {
    /// The block that was left for the next.
    pub(super) before: Option<BytesMut>,
    /// The block bytes went into last, with the room left in it.
    pub(super) last: Option<BytesMut>,
    /// The size of `last` if it was allocated since it was lent.
    pub(super) allocated: Option<NonZeroUsize>,
}

impl LentStorage for LentBlocks {
    fn room(&self) -> usize {
        let next = match &self.0 {
            Filling::First { next, .. } => next.map_or(0, NonZeroUsize::get),
            Filling::Next { .. } => 0,
        };
        self.block_room() + next
    }
}

impl Buf for LentBlocks {
    fn remaining(&self) -> usize {
        self.before().len() + self.block().map_or(0, BytesMut::len)
    }

    fn chunk(&self) -> &[u8] {
        match self.before() {
            [] => self.block().map_or(&[], |block| block),
            before => before,
        }
    }

    fn advance(&mut self, count: usize) {
        let first = count.min(self.before().len());
        if let Filling::Next {
            before: Some(before),
            ..
        } = &mut self.0
        {
            before.advance(first);
        }
        self.block_mut().advance(count - first);
    }
}
