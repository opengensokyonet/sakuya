//! Receive buffers: reassembly and in-order delivery of one stream's data.
//!
//! A [`StreamReceiveBuffer`] reassembles the data of one stream from STREAM frames
//! that may arrive out of order, duplicated or overlapping, and delivers it in
//! order, each byte at most once. It is also the only authority for two
//! cumulative facts of the stream:
//!
//! - the accounted end (`accounted_end`): the highest end offset, or final
//!   size, that any input of the stream has stated. Flow control charges the
//!   stream up to this end ([RFC 9000 §4.5]); reading or discarding data never
//!   lowers it, and inputs that store nothing still raise it.
//! - the final size (`final_size`) once a FIN or a reset has stated it.
//!
//! The ranges held, the gaps between them, the end of the contiguous readable
//! data and the read cursor stay inside the buffer. The stream receive
//! component asks the questions it needs answered — what can be delivered now,
//! how far delivery has progressed, how far the data has arrived without a
//! gap — and keeps no range table of its own.
//!
//! The buffer is told about the local delivery limits only through its
//! inputs: STREAM payloads arrive already trimmed to the data acceptance limit
//! (while still carrying the frame's original offset, end and FIN), reads are
//! bounded by the delivery limit, and [`StreamReceiveBuffer::release_from`] and
//! [`StreamReceiveBuffer::destroy`] release data that no delivery will need.
//!
//! The package `sakuya_receive_buffer_paged` implements it with pages aligned
//! to stream offsets, into which received data is copied; the package
//! `sakuya_stream_receive_buffer_fragmented` implements it with a `BTreeMap`
//! of fragments.
//!
//! [RFC 9000 §4.5]: https://www.rfc-editor.org/rfc/rfc9000.html#section-4.5
use bytes::BufMut;
use sakuya_var_int::VarInt;
use snafu::{Snafu, ensure};

/// The data of one STREAM frame as handed to a receive buffer.
///
/// `offset`, `end` and `fin` are the frame's own values, before any local
/// trimming: they take part in accounting and final size even when none of
/// the payload is kept. `payload` is the part of the frame data the stream
/// receive component accepted: a prefix of the frame data, starting at
/// `offset`, cut where the local acceptance limit ends. It can be empty.
///
/// The constructor checks `offset + payload.len() <= end`, so every offset
/// inside the payload is a [`VarInt`].
///
/// The payload is borrowed for `'f`, the time the caller holds the frame:
/// [`StreamReceiveBuffer::receive_data`] accepts an input of any lifetime and
/// the buffer type does not mention it, so a buffer cannot keep the
/// borrowed bytes and copies whatever it stores into storage of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamDataInput<'f> {
    offset: VarInt,
    end: VarInt,
    fin: bool,
    payload: &'f [u8],
    payload_end: VarInt,
}

/// The original frame boundaries and the prefix accepted for reassembly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamDataInputParts<'f> {
    /// Offset of the first byte of the frame.
    pub offset: VarInt,
    /// Exclusive end of the original frame, before trimming.
    pub end: VarInt,
    /// Whether the frame declares `end` as the final size.
    pub fin: bool,
    /// Accepted prefix of the frame payload.
    pub payload: &'f [u8],
}

impl<'f> StreamDataInput<'f> {
    /// Describes a frame covering `[offset, end)` whose accepted prefix is
    /// `payload`.
    ///
    /// # Errors
    ///
    /// [`StreamDataInputError`] if `end` is below `offset` or `payload` is
    /// longer than `[offset, end)`.
    pub fn new(
        offset: VarInt,
        end: VarInt,
        fin: bool,
        payload: &'f [u8],
    ) -> Result<Self, StreamDataInputError> {
        ensure!(
            offset <= end,
            stream_data_input_error::EndBeforeOffsetSnafu { offset, end }
        );
        let payload_end =
            offset_add(offset, payload.len()).filter(|payload_end| *payload_end <= end);
        let Some(payload_end) = payload_end else {
            return stream_data_input_error::PayloadBeyondEndSnafu {
                offset,
                end,
                payload_len: payload.len(),
            }
            .fail();
        };
        Ok(Self {
            offset,
            end,
            fin,
            payload,
            payload_end,
        })
    }

    /// The frame's offset.
    pub fn offset(&self) -> VarInt {
        self.offset
    }

    /// The end of the frame's data, `offset` plus the frame's data length.
    pub fn end(&self) -> VarInt {
        self.end
    }

    /// Whether the frame carries FIN, stating `end` as the final size.
    pub fn fin(&self) -> bool {
        self.fin
    }

    /// The accepted prefix of the frame's data.
    pub fn payload(&self) -> &'f [u8] {
        self.payload
    }

    /// The end of the accepted prefix, `offset + payload.len()`; at most
    /// `end`.
    pub fn payload_end(&self) -> VarInt {
        self.payload_end
    }

    /// Splits the input into offset, end, FIN and accepted payload.
    pub fn into_parts(self) -> StreamDataInputParts<'f> {
        StreamDataInputParts {
            offset: self.offset,
            end: self.end,
            fin: self.fin,
            payload: self.payload,
        }
    }
}

/// Failures of [`StreamDataInput::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module(stream_data_input_error), visibility(pub(crate)))]
pub enum StreamDataInputError {
    /// The frame's end lies below its offset.
    #[snafu(display("stream data end {end} lies below its offset {offset}"))]
    EndBeforeOffset {
        /// The frame's offset.
        offset: VarInt,
        /// The frame's end.
        end: VarInt,
    },
    /// The accepted payload is longer than the frame's data.
    #[snafu(display("{payload_len} payload bytes at offset {offset} pass the frame end {end}"))]
    PayloadBeyondEnd {
        /// The frame's offset.
        offset: VarInt,
        /// The frame's end.
        end: VarInt,
        /// The length of the accepted payload.
        payload_len: usize,
    },
}

/// Reassembly, in-order delivery and the cumulative receive facts of one
/// stream.
///
/// The buffer answers purpose-specific questions instead of exposing its
/// ranges. This method set is provisional.
///
/// # Contract
///
/// - **Accounting.** [`accounted_end`](Self::accounted_end) is the maximum of
///   every `end` passed to [`receive_data`](Self::receive_data) and every
///   value passed to [`receive_final_size`](Self::receive_final_size). It
///   never decreases, also not after reads, [`release_from`] or [`destroy`].
/// - **Final size.** The first FIN or final size input sets
///   [`final_size`](Self::final_size); later different values do not change
///   it. Checking that inputs agree is the stream receive component's job: it
///   compares the inputs with the values it queried before handing them over.
///   An input that contradicts earlier ones must not make the buffer panic.
/// - **Delivery.** Reads hand out contiguous data starting at
///   [`delivered_end`](Self::delivered_end), never data at or beyond the
///   `limit` they are given, and each byte at most once. A returned chunk is
///   never empty. `delivered_end` advances by exactly the bytes handed out.
/// - **Duplicates.** Data at offsets already delivered, or already held, is
///   ignored; a shorter duplicate never replaces longer held data.
/// - **Release.** After [`release_from`] or [`destroy`] the released data is
///   gone for good, and payload arriving after `destroy` is not kept; the
///   accounted end and the final size keep being maintained from input
///   metadata. Which ranges arrived is lost with the data.
/// - **Contiguous end.** Every byte below
///   [`contiguous_end`](Self::contiguous_end) has been delivered or is held,
///   and the byte at it is not held. Only [`release_from`] moves it back; it
///   keeps its last value after [`destroy`].
///
/// [`release_from`]: Self::release_from
/// [`destroy`]: Self::destroy
pub trait StreamReceiveBuffer {
    /// The block type handed out by [`read_chunk`](Self::read_chunk).
    type Chunk;

    /// Takes the data of one STREAM frame.
    fn receive_data(&mut self, input: StreamDataInput<'_>);

    /// Takes a final size stated without payload, by a reset.
    fn receive_final_size(&mut self, final_size: VarInt);

    /// The accounted end: the highest end offset or final size any input has
    /// stated.
    fn accounted_end(&self) -> VarInt;

    /// The final size, once an input has stated one.
    fn final_size(&self) -> Option<VarInt>;

    /// How far data has been handed out: every byte below this offset has
    /// been delivered, none at or above it.
    fn delivered_end(&self) -> VarInt;

    /// How far data has arrived without a gap: every byte below this offset
    /// has been delivered or is held. After
    /// [`release_from(end)`](Self::release_from) it is at most `end`, or
    /// [`delivered_end`](Self::delivered_end) if that is larger, until data
    /// arrives there again. Once the buffer is destroyed it stays what it was.
    ///
    /// Payload that was not handed over, because it lay at or above the data
    /// acceptance limit, did not arrive as far as this answer goes.
    fn contiguous_end(&self) -> VarInt;

    /// Hands out the next contiguous block below `limit`, if one is held at
    /// [`delivered_end`](Self::delivered_end).
    fn read_chunk(&mut self, limit: VarInt) -> Option<Self::Chunk>;

    /// Copies contiguous data below `limit` into `target`, as much as fits,
    /// and returns the number of bytes copied.
    fn read_into<T: BufMut + ?Sized>(&mut self, limit: VarInt, target: &mut T) -> usize;

    /// Releases the held data at and above `end`; data below `end` stays
    /// deliverable.
    fn release_from(&mut self, end: VarInt);

    /// Destroys the data: releases all held data and stops keeping payload.
    ///
    /// The accounted end, the final size and the ends of the delivered and of
    /// the contiguous data stay as they are.
    fn destroy(&mut self);
}

/// `offset + len`, if it is a [`VarInt`].
pub fn offset_add(offset: VarInt, len: usize) -> Option<VarInt> {
    VarInt::try_from(len)
        .ok()
        .and_then(|len| offset.checked_add(len))
}

/// The length of `[from, to)` as a `usize`, saturating at `usize::MAX`; zero
/// when `to` is not above `from`.
pub fn span(from: VarInt, to: VarInt) -> usize {
    usize::try_from(to.get().saturating_sub(from.get())).unwrap_or(usize::MAX)
}

#[cfg(test)]
mod tests;
