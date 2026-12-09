//! A receive buffer that copies received data into pages aligned to stream
//! offsets.
//!
//! [`PagedReceiveBuffer`] implements the contract [`StreamReceiveBuffer`] of
//! `sakuya_stream_v1`. Page `k` holds the stream bytes `[k·S, (k+1)·S)`,
//! where the page size `S` is a power of two given as a const parameter,
//! 16 KiB by default.
//!
//! Received data is copied into the pages; the buffer keeps nothing of the
//! input it was given. A buffer that kept slices of its input would keep the
//! whole allocation each slice was cut from, typically a received datagram's
//! buffer, for as long as the slice waits to be read: a peer sending one byte
//! at a time could make a small window hold many such allocations. Copied
//! into pages, the memory a stream holds is bounded by its flow-control
//! window rounded out to whole pages, however the peer cuts its frames.
//!
//! A page whose bytes have all arrived is handed to the reader whole, without
//! copying, and leaves the buffer; data of a page that is not full is copied
//! out. Both come as a [`PageChunk`].
#![warn(missing_docs)]

mod chunk;
mod page;

pub use chunk::PageChunk;

use bytes::BufMut;
use page::Page;
use sakuya_stream_v1::receive_buffer::{StreamDataInput, StreamReceiveBuffer, offset_add, span};
use sakuya_var_int::VarInt;
use std::collections::{BTreeMap, btree_map::Entry};

/// A [`StreamReceiveBuffer`] that copies received data into pages of
/// `PAGE_SIZE` bytes aligned to stream offsets.
///
/// Page `k` covers `[k·PAGE_SIZE, (k+1)·PAGE_SIZE)`; pages are kept by
/// number and made when data for them first arrives, from zeroed memory.
/// Each page records which of its bytes are written, so data already held
/// is never replaced by later input and the end of the contiguous data is
/// known. Once every byte of a page is written, the record is dropped and the
/// page is only marked full.
///
/// Reading takes the data from the read position up to the end of the
/// contiguous data, the `limit` given and the end of the page:
///
/// - When that reaches the end of a full page, the page is handed out whole
///   as a [`PageChunk`], without copying, starting at the read position, and
///   is no longer the buffer's.
/// - Otherwise the data is copied: [`read_chunk`](StreamReceiveBuffer::read_chunk)
///   into a [`PageChunk`] of its own, [`read_into`](StreamReceiveBuffer::read_into)
///   into the caller's buffer.
///
/// Besides the pages the buffer keeps scalars that outlive the data: the
/// read position, the accounted end and the final size. It keeps no record
/// of which ranges arrived beyond what reading needs; that is the stream
/// receive component's.
///
/// `PAGE_SIZE` must be a power of two; any other value fails to compile when
/// the buffer is made:
///
/// ```compile_fail
/// let buffer = sakuya_receive_buffer_paged::PagedReceiveBuffer::<3000>::new();
/// ```
///
/// # Examples
///
/// ```
/// use bytes::{Buf, Bytes};
/// use sakuya_receive_buffer_paged::PagedReceiveBuffer;
/// use sakuya_stream_v1::receive_buffer::{StreamDataInput, StreamReceiveBuffer};
/// use sakuya_var_int::VarInt;
///
/// fn frame(offset: u32, data: &'static [u8]) -> StreamDataInput {
///     let end = offset + u32::try_from(data.len()).unwrap();
///     let (offset, end) = (VarInt::from_u32(offset), VarInt::from_u32(end));
///     StreamDataInput::new(offset, end, false, Bytes::from_static(data)).unwrap()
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
pub struct PagedReceiveBuffer<const PAGE_SIZE: usize = 16384> {
    storage: Storage<PAGE_SIZE>,
    delivered: VarInt,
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
enum Storage<const S: usize> {
    /// Payload is kept, in pages.
    Holding(Pages<S>),
    /// All payload was released and new payload is not kept.
    Destroyed,
}

/// The pages of a buffer and the end of the contiguous data.
#[derive(Debug)]
struct Pages<const S: usize> {
    by_number: BTreeMap<u64, Page<S>>,
    /// The first offset at or above the read position that is not written:
    /// the data below it, from the read position, can be read. A stream
    /// offset, at most [`VarInt::MAX`].
    contiguous_end: u64,
}

impl<const PAGE_SIZE: usize> PagedReceiveBuffer<PAGE_SIZE> {
    /// Fails to compile unless `PAGE_SIZE` is a power of two, which excludes
    /// zero.
    const PAGE_SIZE_IS_POWER_OF_TWO: () = assert!(
        PAGE_SIZE.is_power_of_two(),
        "the page size must be a power of two"
    );

    /// Creates an empty buffer.
    pub fn new() -> Self {
        let () = Self::PAGE_SIZE_IS_POWER_OF_TWO;
        Self {
            storage: Storage::Holding(Pages {
                by_number: BTreeMap::new(),
                contiguous_end: 0,
            }),
            delivered: VarInt::from_u32(0),
            accounted_end: VarInt::from_u32(0),
            final_size: None,
        }
    }

    /// The number of pages currently held.
    ///
    /// The buffer's payload memory is this many times `PAGE_SIZE`, plus a
    /// bitmap of one bit per byte, in whole 64-bit words, for each page not
    /// yet full.
    pub fn held_page_count(&self) -> usize {
        match &self.storage {
            Storage::Holding(pages) => pages.by_number.len(),
            Storage::Destroyed => 0,
        }
    }

    /// Whether the buffer has been destroyed.
    pub fn is_destroyed(&self) -> bool {
        matches!(self.storage, Storage::Destroyed)
    }

    /// The number of written bytes held at and above the read position.
    #[cfg(test)]
    fn held_len(&self) -> usize {
        let Storage::Holding(pages) = &self.storage else {
            return 0;
        };
        let delivered = self.delivered.get();
        pages
            .by_number
            .iter()
            .map(|(&number, page)| {
                let from = if number == page_number::<PAGE_SIZE>(delivered) {
                    in_page::<PAGE_SIZE>(delivered)
                } else {
                    0
                };
                page.written_len_from(from)
            })
            .sum()
    }
}

impl<const PAGE_SIZE: usize> Default for PagedReceiveBuffer<PAGE_SIZE> {
    fn default() -> Self {
        Self::new()
    }
}

/// The number of the page that holds `offset`.
fn page_number<const S: usize>(offset: u64) -> u64 {
    offset >> S.trailing_zeros()
}

/// Where `offset` lies in its page.
fn in_page<const S: usize>(offset: u64) -> usize {
    // The value is below `S`, a `usize`.
    (offset & (S as u64 - 1)) as usize
}

/// The first offset of page `number`.
fn page_start<const S: usize>(number: u64) -> u64 {
    number << S.trailing_zeros()
}

/// The read position `count` bytes after `delivered`, for `count` bytes that
/// lie below the contiguous end.
fn advanced(delivered: VarInt, count: usize) -> VarInt {
    // invariant: the bytes lie below the contiguous end, at most
    // `VarInt::MAX`; the fallback is never taken.
    offset_add(delivered, count).unwrap_or(VarInt::MAX)
}

impl<const S: usize> Pages<S> {
    /// Writes `data`, which goes to `[start, start + len)` at or above the
    /// read position `delivered`, into the bytes not written yet, and moves
    /// the contiguous end over what became contiguous.
    fn write(&mut self, delivered: u64, start: u64, data: &[u8]) {
        let delivered_page = page_number::<S>(delivered);
        let mut at = start;
        let mut rest = data;
        while !rest.is_empty() {
            let number = page_number::<S>(at);
            let from = in_page::<S>(at);
            let (head, tail) = rest.split_at(rest.len().min(S - from));
            // A new page at the read position counts the bytes before it as
            // written: they were delivered, and the page becomes full when
            // the rest arrives.
            let page = self.by_number.entry(number).or_insert_with(|| {
                Page::new(if number == delivered_page {
                    in_page::<S>(delivered)
                } else {
                    0
                })
            });
            page.write(from, head);
            // `head` lies in the page, which ends at most `S` after an
            // offset that is a `VarInt`.
            at += head.len() as u64;
            rest = tail;
        }
        if (start..at).contains(&self.contiguous_end) {
            self.advance_contiguous_end();
        }
    }

    /// Moves the contiguous end over the written bytes that follow it.
    fn advance_contiguous_end(&mut self) {
        loop {
            let number = page_number::<S>(self.contiguous_end);
            let Some(page) = self.by_number.get(&number) else {
                return;
            };
            let until = page.written_until(in_page::<S>(self.contiguous_end));
            self.contiguous_end = page_start::<S>(number) + until as u64;
            if until < S {
                return;
            }
        }
    }

    /// Forgets the bytes at and above `end`, at or above the read position
    /// `delivered`, and drops the pages left with nothing to read.
    fn release_from(&mut self, delivered: u64, end: u64) {
        let number = page_number::<S>(end);
        let from = in_page::<S>(end);
        let first_released = if from == 0 { number } else { number + 1 };
        drop(self.by_number.split_off(&first_released));
        if from != 0
            && let Entry::Occupied(mut entry) = self.by_number.entry(number)
        {
            entry.get_mut().unwrite_from(from);
            let readable_from = if number == page_number::<S>(delivered) {
                in_page::<S>(delivered)
            } else {
                0
            };
            if !entry.get().any_written_from(readable_from) {
                entry.remove();
            }
        }
        self.contiguous_end = self.contiguous_end.min(end);
    }
}

impl<const PAGE_SIZE: usize> StreamReceiveBuffer for PagedReceiveBuffer<PAGE_SIZE> {
    type Chunk = PageChunk;

    fn receive_data(&mut self, input: StreamDataInput) {
        let payload_end = input.payload_end();
        let (offset, end, fin, payload) = input.into_parts();
        self.accounted_end = self.accounted_end.max(end);
        if fin && self.final_size.is_none() {
            self.final_size = Some(end);
        }
        let Storage::Holding(pages) = &mut self.storage else {
            return;
        };
        let start = offset.max(self.delivered);
        if start >= payload_end {
            return;
        }
        pages.write(
            self.delivered.get(),
            start.get(),
            &payload[span(offset, start)..],
        );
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
        self.delivered
    }

    fn read_chunk(&mut self, limit: VarInt) -> Option<PageChunk> {
        let Storage::Holding(pages) = &mut self.storage else {
            return None;
        };
        let delivered = self.delivered.get();
        let available = pages.contiguous_end.min(limit.get());
        if available <= delivered {
            return None;
        }
        let number = page_number::<PAGE_SIZE>(delivered);
        let from = in_page::<PAGE_SIZE>(delivered);
        // invariant: the byte at the read position is written, so its page
        // is held.
        let Entry::Occupied(entry) = pages.by_number.entry(number) else {
            return None;
        };
        let to = if available - page_start::<PAGE_SIZE>(number) >= PAGE_SIZE as u64 {
            PAGE_SIZE
        } else {
            in_page::<PAGE_SIZE>(available)
        };
        self.delivered = advanced(self.delivered, to - from);
        if to < PAGE_SIZE {
            return Some(PageChunk::copied(&entry.get().bytes()[from..to]));
        }
        // Every byte of the page is written: those before the read position
        // were delivered, the rest are contiguous.
        debug_assert!(entry.get().is_full());
        Some(PageChunk::new(entry.remove().into_bytes(), from))
    }

    fn read_into<T: BufMut + ?Sized>(&mut self, limit: VarInt, target: &mut T) -> usize {
        let Storage::Holding(pages) = &mut self.storage else {
            return 0;
        };
        let available = pages.contiguous_end.min(limit.get());
        let mut copied = 0;
        while target.has_remaining_mut() && self.delivered.get() < available {
            let delivered = self.delivered.get();
            let number = page_number::<PAGE_SIZE>(delivered);
            let from = in_page::<PAGE_SIZE>(delivered);
            // invariant: the byte at the read position is written, so its
            // page is held.
            let Entry::Occupied(entry) = pages.by_number.entry(number) else {
                break;
            };
            let page_room = PAGE_SIZE - from;
            let count = usize::try_from(available - delivered)
                .map_or(page_room, |run| run.min(page_room))
                .min(target.remaining_mut());
            let to = from + count;
            target.put_slice(&entry.get().bytes()[from..to]);
            if to == PAGE_SIZE {
                entry.remove();
            }
            self.delivered = advanced(self.delivered, count);
            copied += count;
        }
        copied
    }

    fn release_from(&mut self, end: VarInt) {
        let Storage::Holding(pages) = &mut self.storage else {
            return;
        };
        pages.release_from(self.delivered.get(), end.max(self.delivered).get());
    }

    fn destroy(&mut self) {
        self.storage = Storage::Destroyed;
    }
}

#[cfg(test)]
mod tests;
