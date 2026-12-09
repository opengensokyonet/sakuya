//! The blocks the reader reads the socket into, reused once no datagram cut
//! from them is left.

use std::collections::VecDeque;

use nitori_bytes::ReclaimableBlock;

use crate::sys;

/// The bytes of a block: several receives share one.
pub(crate) const BLOCK_SIZE: usize = 4 * sys::RECEIVE_SIZE;

/// How many used-up blocks the pool keeps to reuse; when one more is used
/// up, the oldest is let go, and freed with its last datagram.
const MAX_RETIRED_BLOCKS: usize = 4;

/// The blocks the reader reads into.
///
/// Each receive reads into the front of the current block, and the
/// datagrams read are split off it: a datagram queued for a link is a slice
/// of the block. When the block has less than a receive's room left, the
/// pool moves on to a block none of whose slices is left, reclaimed whole
/// ([`ReclaimableBlock::try_reclaim`]), or else allocates one. A block is
/// zeroed only when it is allocated: a reclaimed one is read into as it is,
/// since all of it was initialized then. A block whose slices are not all
/// gone when it is used up waits among the retired ones, of which the pool
/// keeps at most [`MAX_RETIRED_BLOCKS`].
pub(crate) struct ReceivePool {
    block: Option<ReclaimableBlock>,
    /// Used-up blocks, oldest first: each is reclaimed once none of its
    /// slices is left.
    retired: VecDeque<ReclaimableBlock>,
    /// How many blocks the pool has allocated.
    #[cfg(test)]
    pub(crate) allocated: usize,
    /// How many times the pool has reused a block.
    #[cfg(test)]
    pub(crate) reclaimed: usize,
}

impl ReceivePool {
    /// A pool with no block yet: the first receive allocates one.
    pub(crate) fn new() -> Self {
        Self {
            block: None,
            retired: VecDeque::new(),
            #[cfg(test)]
            allocated: 0,
            #[cfg(test)]
            reclaimed: 0,
        }
    }

    /// The current block, with at least [`sys::RECEIVE_SIZE`] bytes to
    /// read into at its front; the caller splits what it read off it.
    pub(crate) fn room(&mut self) -> &mut ReclaimableBlock {
        let block = match self.block.take() {
            Some(block) if block.len() >= sys::RECEIVE_SIZE => block,
            used => {
                let fresh = match self.reclaim() {
                    Some(block) => block,
                    None => self.allocate(),
                };
                if let Some(used) = used {
                    self.retire(used);
                }
                fresh
            }
        };
        self.block.insert(block)
    }

    /// A retired block none of whose slices is left, whole again.
    fn reclaim(&mut self) -> Option<ReclaimableBlock> {
        let index = self
            .retired
            .iter_mut()
            .position(ReclaimableBlock::try_reclaim)?;
        let block = self.retired.remove(index)?;
        #[cfg(test)]
        {
            self.reclaimed += 1;
        }
        Some(block)
    }

    fn allocate(&mut self) -> ReclaimableBlock {
        #[cfg(test)]
        {
            self.allocated += 1;
        }
        ReclaimableBlock::zeroed(BLOCK_SIZE)
    }

    fn retire(&mut self, used: ReclaimableBlock) {
        if self.retired.len() == MAX_RETIRED_BLOCKS {
            self.retired.pop_front();
        }
        self.retired.push_back(used);
    }
}

#[cfg(test)]
mod tests;
