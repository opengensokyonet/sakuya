//! A send buffer that lends storage of its own for a write to fill
//! ([`LendingSendBuffer`]).
use super::covered_bytes::CoveredBytes;
use super::{AppendError, SendMarker, StreamSendBuffer};
use bytes::Buf;
use core::num::NonZeroUsize;

/// A send buffer that lends storage of its own (`LendingSendBuffer`): what is
/// put there is kept without being copied again.
///
/// A loan leaves the buffer: [`lend`](Self::lend) hands the storage out, and
/// [`append_lent`](Self::append_lent) or [`take_back`](Self::take_back) takes
/// it in again. In between the buffer is not borrowed and goes on as if
/// nothing had been lent, so whoever fills the storage may use the stream and
/// its connection. Several loans may be out at once; their data is kept in the
/// order it is appended.
pub trait LendingSendBuffer<B, R, M: SendMarker>: StreamSendBuffer<B, R, M> {
    /// The storage lent: bytes are put at its end, and what was put is read
    /// from its start.
    type Storage: LentStorage;

    /// Hands out empty storage with room for at least one byte, and for
    /// `wanted` as far as the buffer lends as much at once.
    fn lend(&mut self, wanted: NonZeroUsize) -> Self::Storage;

    /// Appends what was put into storage lent before, as
    /// [`append`](StreamSendBuffer::append) does, and takes the room left in
    /// it back.
    ///
    /// # Errors
    ///
    /// As [`append`](StreamSendBuffer::append); the error hands `data` back
    /// and nothing changes.
    fn append_lent(
        &mut self,
        data: CoveredBytes<Self::Storage, R, M>,
    ) -> Result<(), AppendError<Self::Storage, R, M>>;

    /// Takes storage back whose content is not kept.
    fn take_back(&mut self, storage: Self::Storage);
}

/// Storage a send buffer lent. How bytes are put there is up to its type;
/// what was put is read from its start, as a [`Buf`].
pub trait LentStorage: Buf {
    /// How many bytes can still be put there. Putting bytes takes as much of
    /// it, or more where the bytes leave room behind them that is not used.
    fn room(&self) -> usize;
}
