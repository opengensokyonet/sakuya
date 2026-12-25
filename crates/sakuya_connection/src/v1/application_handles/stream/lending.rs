//! Writing into storage a stream's sending part lends ([`StreamWriteLent`]).

use core::{
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::BufMut;
use nitori_io::{Filled, LentBuffer, LentOutcome};
use sakuya_stream_v1::send::write::WriteError;

use super::{StreamWrite, StreamWriter};

/// A sending part that lends storage of its own for a write to fill
/// (`StreamWriteLent`), so that what produces the data puts it where it is
/// kept until it is acknowledged.
///
/// It pairs with a source that reads into a buffer, as
/// [`StreamWrite::poll_write_with`] does with one that has its bytes in
/// blocks already.
pub trait StreamWriteLent: StreamWrite {
    /// The storage lent.
    type Buffer<'l>: BufMut;

    /// Lends storage for at least one and at most `wanted` bytes, as far as
    /// the stream's and the connection's limits allow now, has `fill` put
    /// bytes there, and writes them with a copy of `parameters` and
    /// `destination`; `Pending` while nothing can be taken, with the waker of
    /// `cx` woken when that may change.
    ///
    /// `fill` is called at most once, and not at all when this is `Pending`
    /// or fails. When it gives up, with `A`, or puts nothing, nothing is
    /// written and what the write was allowed is given back; so it is when
    /// `fill` panics.
    ///
    /// Neither the stream nor its connection is locked or borrowed while
    /// `fill` runs, unless this handle is itself a borrow of them: `fill` may
    /// read another stream of the connection. What happens to the stream in
    /// the meantime comes before this write: other writes are placed before
    /// it, and when the stream was reset, or its layer ended, this is
    /// [`LentOutcome::NotKept`], and the next write fails with the reason.
    /// When it was closed, through another handle, this write is still kept,
    /// the stream ends after it, and the next write fails.
    ///
    /// Small writes through this are kept together as long as they wait to be
    /// sent, and count against the send buffer limit as one.
    ///
    /// # Errors
    ///
    /// As [`poll_write_with`](StreamWrite::poll_write_with).
    #[allow(clippy::type_complexity)]
    fn poll_write_lent_with<T, A, Fill>(
        &mut self,
        cx: &mut Context<'_>,
        wanted: NonZeroUsize,
        parameters: &Self::Parameters,
        destination: &Self::Destination,
        fill: Fill,
    ) -> Poll<Result<LentOutcome<(), T, A>, WriteError<Self::WriteLimitReason, Self::CloseCause>>>
    where
        Fill: for<'l> FnOnce(&mut LentBuffer<Self::Buffer<'l>>) -> Result<T, A>;

    /// Has `fill` put at most `wanted` bytes into the room `view` has, and
    /// writes them with the options of the view; it takes room as
    /// [`poll_write_view`](StreamWrite::poll_write_view) does when there is
    /// none left. `fill` is called at most once, with neither the stream nor
    /// its connection locked or borrowed, as
    /// [`poll_write_lent_with`](Self::poll_write_lent_with) says. It gets what
    /// is left of the room, which may be less than would be there after it.
    ///
    /// What was written through the view before stays when `fill` gives up or
    /// panics. What `fill` puts there is [`LentOutcome::Kept`] at once, also
    /// when the stream was reset or its layer ended in the meantime: it is in
    /// the stream, or dropped, as
    /// [`poll_write_view`](StreamWrite::poll_write_view) says.
    ///
    /// # Errors
    ///
    /// As [`poll_write_with`](StreamWrite::poll_write_with).
    #[allow(clippy::type_complexity)]
    fn poll_write_lent_view<'v, T, A, Fill>(
        view: &mut Self::WriteView<'v>,
        cx: &mut Context<'_>,
        wanted: NonZeroUsize,
        fill: Fill,
    ) -> Poll<Result<LentOutcome<(), T, A>, WriteError<Self::WriteLimitReason, Self::CloseCause>>>
    where
        Self: 'v,
        Fill: for<'l> FnOnce(&mut LentBuffer<Self::Buffer<'l>>) -> Result<T, A>;
}

/// A borrowed share lends as the share does.
impl<E: StreamWriteLent + ?Sized> StreamWriteLent for &mut E {
    type Buffer<'l> = E::Buffer<'l>;

    fn poll_write_lent_with<T, A, Fill>(
        &mut self,
        cx: &mut Context<'_>,
        wanted: NonZeroUsize,
        parameters: &E::Parameters,
        destination: &E::Destination,
        fill: Fill,
    ) -> Poll<Result<LentOutcome<(), T, A>, WriteError<E::WriteLimitReason, E::CloseCause>>>
    where
        Fill: for<'l> FnOnce(&mut LentBuffer<E::Buffer<'l>>) -> Result<T, A>,
    {
        (**self).poll_write_lent_with(cx, wanted, parameters, destination, fill)
    }

    fn poll_write_lent_view<'v, T, A, Fill>(
        view: &mut E::WriteView<'v>,
        cx: &mut Context<'_>,
        wanted: NonZeroUsize,
        fill: Fill,
    ) -> Poll<Result<LentOutcome<(), T, A>, WriteError<E::WriteLimitReason, E::CloseCause>>>
    where
        Self: 'v,
        Fill: for<'l> FnOnce(&mut LentBuffer<E::Buffer<'l>>) -> Result<T, A>,
    {
        E::poll_write_lent_view(view, cx, wanted, fill)
    }
}

/// The writer lends through its share; [`poll_write_lent_with`] is given the
/// parameters and destination of each call, not the writer's own.
///
/// [`poll_write_lent_with`]: StreamWriteLent::poll_write_lent_with
impl<E: StreamWriteLent> StreamWriteLent for StreamWriter<E> {
    type Buffer<'l> = E::Buffer<'l>;

    fn poll_write_lent_with<T, A, Fill>(
        &mut self,
        cx: &mut Context<'_>,
        wanted: NonZeroUsize,
        parameters: &E::Parameters,
        destination: &E::Destination,
        fill: Fill,
    ) -> Poll<Result<LentOutcome<(), T, A>, WriteError<E::WriteLimitReason, E::CloseCause>>>
    where
        Fill: for<'l> FnOnce(&mut LentBuffer<E::Buffer<'l>>) -> Result<T, A>,
    {
        self.share
            .poll_write_lent_with(cx, wanted, parameters, destination, fill)
    }

    fn poll_write_lent_view<'v, T, A, Fill>(
        view: &mut E::WriteView<'v>,
        cx: &mut Context<'_>,
        wanted: NonZeroUsize,
        fill: Fill,
    ) -> Poll<Result<LentOutcome<(), T, A>, WriteError<E::WriteLimitReason, E::CloseCause>>>
    where
        Self: 'v,
        Fill: for<'l> FnOnce(&mut LentBuffer<E::Buffer<'l>>) -> Result<T, A>,
    {
        E::poll_write_lent_view(view, cx, wanted, fill)
    }
}

/// The writer lends with its send options. A stream that takes no more fails
/// with the reason, so there is always storage to lend or something to wait
/// for: this never answers `None`.
///
/// What is kept is in the stream once the visit ends, unless the stream was
/// reset or its layer ended during the visit: it is dropped then, and a later
/// write fails with the reason.
impl<E> nitori_io::WriteLent<()> for StreamWriter<E>
where
    E: StreamWriteLent<Parameters: Unpin, Destination: Unpin> + Unpin,
{
    type Buffer<'l> = E::Buffer<'l>;

    fn poll_write_lent<'visit, T, A, Fill>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        wanted: NonZeroUsize,
        fill: Fill,
    ) -> Poll<Result<Option<LentOutcome<(), T, A>>, Self::Error>>
    where
        Self: 'visit,
        Fill: for<'l> FnOnce(&mut LentBuffer<E::Buffer<'l>>) -> Result<Filled<T, ()>, A>,
    {
        E::poll_write_lent_view(host.get_mut(), cx, wanted, |buffer| {
            fill(buffer).map(|filled| filled.value)
        })
        .map_ok(Some)
    }
}
