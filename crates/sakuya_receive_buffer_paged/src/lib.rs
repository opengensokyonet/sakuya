//! A receive buffer for streams and CRYPTO data that keeps the received data
//! in a [`ReassemblyBuffer`] and adds what the stream receive component asks
//! of a buffer besides storage.
//!
//! [`ReassemblyReceiveBuffer`] implements the contract
//! [`StreamReceiveBuffer`] of `sakuya_stream_v1`, over any
//! [`ReassemblyBuffer`] addressed by [`VarInt`] offsets. The storage takes
//! the data written at any offset and hands it out in order; this layer
//! keeps the facts that outlive the data: the accounted end, the final size
//! and whether the buffer was destroyed.
//!
//! [`PagedReceiveBuffer`] is the default choice: the storage is nitori's
//! [`PagedReassemblyBuffer`], which copies received data into pages aligned
//! to stream offsets. Page `k` holds the stream bytes `[k·S, (k+1)·S)`,
//! where the page size `S` is a power of two given as a const parameter,
//! 16 KiB by default.
//!
//! The paged storage copies received data into the pages and keeps nothing
//! of the input it was given. A buffer that kept slices of its input would
//! keep the whole allocation each slice was cut from, typically a received
//! datagram's buffer, for as long as the slice waits to be read: a peer
//! sending one byte at a time could make a small window hold many such
//! allocations. Copied into pages, the memory a stream holds is bounded by
//! its flow-control window rounded out to whole pages, however the peer cuts
//! its frames.
//!
//! A [`PageChunk`](nitori_buffer::reassembly::paged::PageChunk) that reaches
//! the end of a page takes the remaining bytes without copying, and the
//! buffer releases the page. A chunk ending earlier shares the page's
//! allocation if it contains at least 512 bytes. Shorter chunks ending
//! before the page boundary are copied, even from a full page.
#![warn(missing_docs)]

use bytes::BufMut;
use nitori_buffer::reassembly::{ReassemblyBuffer, paged::PagedReassemblyBuffer};
use sakuya_stream_v1::receive_buffer::{
    StreamDataInput, StreamDataInputParts, StreamReceiveBuffer,
};
use sakuya_var_int::VarInt;

/// A [`StreamReceiveBuffer`] that keeps the received data in a
/// [`ReassemblyBuffer`] `R` and adds the accounted end, the final size and
/// destruction to it.
///
/// `R` stores the data written at its stream offset, hands out the bytes
/// that are contiguous from the read position and drops what is released.
/// This buffer keeps what `R` does not, so that the facts survive the data:
///
/// - the accounted end, the largest end of any input;
/// - the final size, the first one given;
/// - the read position at [`destroy`](StreamReceiveBuffer::destroy), which
///   [`delivered_end`](StreamReceiveBuffer::delivered_end) keeps answering,
///   and the end of the contiguous data then, which
///   [`contiguous_end`](StreamReceiveBuffer::contiguous_end) does.
///
/// After [`destroy`](StreamReceiveBuffer::destroy) `R` is dropped, data that
/// arrives is not kept and reads hand out nothing, while the accounted end
/// and the final size keep being maintained from the metadata of inputs.
///
/// One implementation serves streams and CRYPTO data alike: it also
/// implements `CryptoReceiveBuffer` of `sakuya_connection`.
///
/// The choice made by default is [`PagedReceiveBuffer`]. A buffer is made
/// from an empty `R` with [`From`], or with [`Default`] when `R` has one.
///
/// # Examples
///
/// ```
/// use bytes::Buf;
/// use sakuya_receive_buffer_paged::PagedReceiveBuffer;
/// use sakuya_stream_v1::receive_buffer::{StreamDataInput, StreamReceiveBuffer};
/// use sakuya_var_int::VarInt;
///
/// fn frame(offset: u32, data: &[u8]) -> StreamDataInput<'_> {
///     let end = offset + u32::try_from(data.len()).unwrap();
///     let (offset, end) = (VarInt::from_u32(offset), VarInt::from_u32(end));
///     StreamDataInput::new(offset, end, false, data).unwrap()
/// }
///
/// let mut buffer = PagedReceiveBuffer::<4096>::new();
/// buffer.receive_data(frame(5, b" world"));
/// // Nothing is contiguous from offset 0 yet.
/// assert!(buffer.read_chunk(VarInt::MAX).is_none());
/// buffer.receive_data(frame(0, b"hello"));
/// let chunk = buffer.read_chunk(VarInt::MAX).unwrap();
/// assert_eq!(chunk.chunk(), b"hello world");
/// assert_eq!(buffer.delivered_end(), VarInt::from_u32(11));
/// ```
#[derive(Debug)]
pub struct ReassemblyReceiveBuffer<R> {
    storage: Storage<R>,
    accounted_end: VarInt,
    final_size: Option<VarInt>,
}

/// Whether the buffer still holds payload.
///
/// ```text
///            destroy
///   Holding ─────────▶ Destroyed
/// ```
#[derive(Debug)]
enum Storage<R> {
    /// Payload is kept, in the storage.
    Holding(R),
    /// All payload was released and new payload is not kept.
    Destroyed {
        /// The read position when the buffer was destroyed.
        delivered: VarInt,
        /// The end of the contiguous data then.
        contiguous: VarInt,
    },
}

impl<R> ReassemblyReceiveBuffer<R> {
    /// Whether the buffer has been destroyed.
    pub fn is_destroyed(&self) -> bool {
        matches!(self.storage, Storage::Destroyed { .. })
    }
}

/// Makes a buffer around `storage`, which must be empty: nothing written and
/// the read position at offset 0. The accounted end starts at 0 and the final
/// size unknown.
impl<R> From<R> for ReassemblyReceiveBuffer<R> {
    fn from(storage: R) -> Self {
        Self {
            storage: Storage::Holding(storage),
            accounted_end: VarInt::from_u32(0),
            final_size: None,
        }
    }
}

impl<R: ReassemblyBuffer<VarInt> + Default> Default for ReassemblyReceiveBuffer<R> {
    fn default() -> Self {
        Self::from(R::default())
    }
}

/// The default choice of a [`ReassemblyReceiveBuffer`]: its data is kept in
/// pages of `PAGE_SIZE` bytes aligned to stream offsets, by nitori's
/// [`PagedReassemblyBuffer`].
///
/// `PAGE_SIZE` must be a power of two; any other value fails to compile when
/// the buffer is made:
///
/// ```compile_fail,E0080
/// let buffer = sakuya_receive_buffer_paged::PagedReceiveBuffer::<3000>::new();
/// ```
pub type PagedReceiveBuffer<const PAGE_SIZE: usize = 16384> =
    ReassemblyReceiveBuffer<PagedReassemblyBuffer<VarInt, PAGE_SIZE>>;

impl<const PAGE_SIZE: usize> ReassemblyReceiveBuffer<PagedReassemblyBuffer<VarInt, PAGE_SIZE>> {
    /// Creates an empty buffer.
    pub fn new() -> Self {
        Self::default()
    }

    /// The number of pages currently held; zero once the buffer is
    /// destroyed.
    ///
    /// Each held page has `PAGE_SIZE` bytes. Only a page with written
    /// bytes beyond a gap also needs a bitmap, one bit per byte rounded
    /// up to whole 64-bit words. An in-order prefix needs no bitmap.
    /// A chunk sharing the page can keep its allocation alive after the
    /// buffer releases it.
    pub fn held_page_count(&self) -> usize {
        match &self.storage {
            Storage::Holding(pages) => pages.held_page_count(),
            Storage::Destroyed { .. } => 0,
        }
    }
}

impl<R: ReassemblyBuffer<VarInt>> StreamReceiveBuffer for ReassemblyReceiveBuffer<R> {
    type Chunk = R::Chunk;

    fn receive_data(&mut self, input: StreamDataInput<'_>) {
        let StreamDataInputParts {
            offset,
            end,
            fin,
            payload,
        } = input.into_parts();
        self.accounted_end = self.accounted_end.max(end);
        if fin && self.final_size.is_none() {
            self.final_size = Some(end);
        }
        let Storage::Holding(storage) = &mut self.storage else {
            return;
        };
        // The storage ignores what lies below its read position.
        let written = storage.write(offset, payload);
        // invariant: `StreamDataInput` checked that the payload ends at or
        // before `end`, a `VarInt`, so the end of the data is an offset the
        // storage can hold and `write` does not fail.
        debug_assert!(written.is_ok(), "the end of an input's payload is a VarInt");
    }

    fn receive_final_size(&mut self, final_size: VarInt) {
        self.accounted_end = self.accounted_end.max(final_size);
        if self.final_size.is_none() {
            self.final_size = Some(final_size);
        }
    }

    fn accounted_end(&self) -> VarInt {
        self.accounted_end
    }

    fn final_size(&self) -> Option<VarInt> {
        self.final_size
    }

    fn delivered_end(&self) -> VarInt {
        match &self.storage {
            Storage::Holding(storage) => storage.read_end(),
            Storage::Destroyed { delivered, .. } => *delivered,
        }
    }

    fn contiguous_end(&self) -> VarInt {
        match &self.storage {
            Storage::Holding(storage) => storage.contiguous_end(),
            Storage::Destroyed { contiguous, .. } => *contiguous,
        }
    }

    fn read_chunk(&mut self, limit: VarInt) -> Option<R::Chunk> {
        let Storage::Holding(storage) = &mut self.storage else {
            return None;
        };
        storage.read_chunk(limit)
    }

    fn read_into<T: BufMut + ?Sized>(&mut self, limit: VarInt, target: &mut T) -> usize {
        let Storage::Holding(storage) = &mut self.storage else {
            return 0;
        };
        storage.read_into(limit, target)
    }

    fn release_from(&mut self, end: VarInt) {
        if let Storage::Holding(storage) = &mut self.storage {
            storage.release_from(end);
        }
    }

    fn destroy(&mut self) {
        if let Storage::Holding(storage) = &self.storage {
            self.storage = Storage::Destroyed {
                delivered: storage.read_end(),
                contiguous: storage.contiguous_end(),
            };
        }
    }
}

#[cfg(test)]
mod tests;
