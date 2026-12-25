//! What a stream's parts can be asked besides reading and writing bytes, one
//! trait for each kind of request ([`StreamWrite`], [`ResetStream`],
//! [`StopStream`], [`AbortReading`], [`IsReadingEnded`], [`ResetReceived`]), and
//! the stream writer ([`StreamWriter`]), which holds what its writes send
//! their data with. A handle of either part knows the stream's ID
//! ([`StreamIdAccess`]). A sending part may lend storage to write into
//! ([`lending`]).
//!
//! The bytes go through nitori_io only: a writer is a `Write` host, the
//! reader of a stream set a `Read` and `ReadChunk` host, and operations such
//! as `write_all` or `read_exact` come from nitori_io's `calls`. What a stream
//! does on close, reset, stop, flush and acknowledgment is the contract of
//! the stream's sending and receiving parts in `sakuya_stream_v1`; the traits
//! here state no other. A handle has the traits its stream set supports.
//!
//! A writer always has send parameters and a destination, which its writes
//! copy onto their data: as opened or accepted, the default parameters, to any
//! active link path. A reader is the stream set's own type, with nothing
//! around it.

pub mod holder;
pub mod lending;

use core::{
    fmt,
    future::Future,
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Buf;
use nitori_call::{Receiver, ReceiverFamily};
use nitori_io::WriteSegment;
use nitori_sync::{IntoShared, IsExclusive, SatisfiesShare};
use sakuya_stream_v1::{
    connection::LayerEndedError,
    receive::stop::StopError,
    send::{
        StreamResetError,
        finish::{CloseError, ResetError},
        write::{FlushError, WriteError, WriteReport},
    },
    send_options::{
        SendOptions,
        destination::AnyActiveLinkPath,
        urgency::{SetSendUrgency, Urgency},
    },
};
use sakuya_wire_v1::{application_error::ApplicationErrorCode, stream_id::StreamId};
use snafu::Snafu;

use super::capabilities::ConnectionCloseCause;

/// What a stream's sending part can be asked besides taking bytes
/// (`StreamWrite`): the write primitive with the parameters and destination
/// of the data, close, flush and waiting for every byte and the end
/// to be acknowledged.
///
/// The semantics are those of the sending part (`sakuya_stream_v1::send`):
/// a write takes a prefix of the input, or waits; it hands the data and its
/// reliable delivery to the transport, which does not mean it was sent.
pub trait StreamWrite: ConnectionCloseCause {
    /// The parameters application data is sent with.
    type Parameters;
    /// Where application data is sent.
    type Destination;
    /// The reason the termination policy gives for a write limit.
    type WriteLimitReason;
    /// The future of [`flush`](Self::flush).
    type Flush<'a>: Future<Output = Result<(), FlushError<Self::CloseCause>>> + 'a
    where
        Self: 'a;
    /// The future of [`all_acknowledged`](Self::all_acknowledged).
    type AllAcknowledged<'a>: Future<Output = Result<(), AllAcknowledgedError<Self::CloseCause>>>
        + 'a
    where
        Self: 'a;

    /// Takes as much of `input` as the stream's and the connection's limits
    /// allow now, copying `parameters` and `destination` onto it, and
    /// advances `input` past it; `Pending` while nothing can be taken, with
    /// the waker of `cx` woken when that may change. An empty `input` is
    /// taken at once, with zero bytes.
    ///
    /// # Errors
    ///
    /// The sending part's [`WriteError`]; nothing is taken then.
    #[allow(clippy::type_complexity)]
    fn poll_write_with<B: Buf + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        input: &mut B,
        parameters: &Self::Parameters,
        destination: &Self::Destination,
    ) -> Poll<Result<WriteReport, WriteError<Self::WriteLimitReason, Self::CloseCause>>>;

    /// The writes of one poll, which can share what each write takes
    /// otherwise.
    ///
    /// Making a view takes nothing, waits for nothing and does not fail.
    /// Dropping it hands over what was reported as written and is not in the
    /// stream yet, in the order it was written, and does not fail either;
    /// a close beside it waits for that. In between neither the stream nor
    /// its connection is locked or borrowed, unless this handle is itself a
    /// borrow of them. Whether the writes share anything is up to the
    /// implementation: one that writes each into the stream at once, as
    /// [`poll_write_with`](Self::poll_write_with) does, meets all of this.
    ///
    /// The handles of this crate do share. The first write of at most 1024
    /// bytes takes room in the stream's storage and the credit for it, and
    /// those after it only put their bytes there. One that does not fit hands
    /// over what was written and takes room again. Bytes that do not fit that
    /// either are handed over as they are, not copied, and so are more than
    /// 1024 bytes that do not fit what the view has, without taking room. If
    /// such a view is leaked (`core::mem::forget`), what it had not handed
    /// over is lost, a close goes on waiting until the stream is reset or its
    /// layer ends, and the credit it took is never given back to the
    /// connection.
    type WriteView<'v>: Unpin
    where
        Self: 'v;

    /// A view whose writes carry a copy of `options`
    /// ([`WriteView`](Self::WriteView)).
    fn write_view<'v>(
        &'v mut self,
        options: &'v SendOptions<Self::Parameters, Self::Destination>,
    ) -> Self::WriteView<'v>;

    /// Writes from `input` through `view`, as
    /// [`poll_write_with`](Self::poll_write_with) does, after what was
    /// written through it before.
    ///
    /// What is reported as written is in the stream once the view is dropped.
    /// It comes after what other handles wrote or gave back until then, and
    /// the bytes of several writes stay together only as long as the view
    /// does not take room again. A close through another handle waits for it.
    /// When the stream is reset or its layer ends while the view is there,
    /// what was not handed over yet is dropped; the view learns the reason
    /// when it next has to take room, not before.
    ///
    /// # Errors
    ///
    /// As [`poll_write_with`](Self::poll_write_with).
    #[allow(clippy::type_complexity)]
    fn poll_write_view<'v, B: Buf + ?Sized>(
        view: &mut Self::WriteView<'v>,
        cx: &mut Context<'_>,
        input: &mut B,
    ) -> Poll<Result<WriteReport, WriteError<Self::WriteLimitReason, Self::CloseCause>>>
    where
        Self: 'v;

    /// Ends the stream normally after what was written.
    ///
    /// Writes into lent storage that are under way through other handles
    /// ([`StreamWriteLent`](lending::StreamWriteLent),
    /// [`WriteView`](Self::WriteView)) still count: the stream ends after the
    /// last of them, and nothing else is written.
    ///
    /// # Errors
    ///
    /// The sending part's [`CloseError`].
    fn close(&mut self) -> Result<(), CloseError<Self::CloseCause>>;

    /// Done once every write that succeeded before it was handed to the
    /// transport; it waits neither for the data to be sent nor for it to be
    /// acknowledged. An implementation that hands writes over in batches
    /// keeps at most a bounded amount before it does.
    ///
    /// # Errors
    ///
    /// The sending part's [`FlushError`].
    fn flush(&mut self) -> Self::Flush<'_>;

    /// Done once every byte and the end of the stream were acknowledged by
    /// the peer: after [`close`](Self::close).
    ///
    /// # Errors
    ///
    /// [`AllAcknowledgedError`] once the stream was reset or the layer
    /// ended before. A reset stream gives it for good, also when the reset
    /// still delivers a part of the data and that part was acknowledged.
    /// Asked after the layer ended, it may give that end for a stream that
    /// was acknowledged in time, too: a stream set whose state goes with the
    /// layer does not know any more, and none tells it after a panic in the
    /// connection.
    ///
    /// Dropping the future withdraws the wait.
    fn all_acknowledged(&mut self) -> Self::AllAcknowledged<'_>;
}

/// [`StreamWrite::all_acknowledged`] cannot be done; `C` is this
/// endpoint's reason for closing.
#[derive(Debug, Clone, PartialEq, Eq, Snafu)]
pub enum AllAcknowledgedError<C> {
    /// The stream was reset.
    #[snafu(transparent)]
    Reset {
        /// The reset in effect.
        source: StreamResetError,
    },
    /// The layer ended.
    #[snafu(transparent)]
    LayerEnded {
        /// How it ended.
        source: LayerEndedError<C>,
    },
}

/// What can reset a stream's sending part (`ResetStream`).
///
/// The semantics are those of the sending part (`sakuya_stream_v1::send`).
pub trait ResetStream: ConnectionCloseCause {
    /// Resets the stream with `code`.
    ///
    /// # Errors
    ///
    /// The sending part's [`ResetError`].
    fn reset(&mut self, code: ApplicationErrorCode) -> Result<(), ResetError<Self::CloseCause>>;
}

/// What can have the peer stop sending on a stream (`StopStream`).
///
/// The semantics are those of the receiving part (`sakuya_stream_v1::receive`).
pub trait StopStream: ConnectionCloseCause {
    /// Asks the peer to stop sending, with `code` (STOP_SENDING). What
    /// arrived, and what still arrives, is read as before.
    ///
    /// # Errors
    ///
    /// The receiving part's [`StopError`].
    fn stop(&mut self, code: ApplicationErrorCode) -> Result<(), StopError<Self::CloseCause>>;
}

/// What can abandon the reading of a stream (`AbortReading`), for an upper
/// protocol that gives up a stream whose reader the application still holds.
pub trait AbortReading {
    /// Abandons reading: the peer is asked to stop sending, with `code`
    /// unless it was asked before, the data not read yet is dropped, and every
    /// read from now on fails with
    /// [`ReadError::Abandoned`](sakuya_stream_v1::receive::read::ReadError::Abandoned),
    /// which carries `code`; the reads that wait through any share of the
    /// stream are woken. `code` is the caller's, not always the one the peer
    /// is sent: a request made before keeps its own.
    ///
    /// The end of the stream or an error that a read returned already stays.
    /// Once the layer ended, nothing happens.
    fn abort_reading(&mut self, code: ApplicationErrorCode);
}

/// What knows whether the reading of a stream ended (`IsReadingEnded`), for an
/// upper protocol that keeps a share of a stream whose bytes the application
/// reads through another.
pub trait IsReadingEnded {
    /// Whether reading ended: a read through any share of the stream returned
    /// its end or a terminal error, such as the peer's reset, reading was
    /// abandoned ([`AbortReading`]), or the layer ended. No read gives data
    /// any more.
    ///
    /// An end or a reset that arrived and that no read returned yet does not
    /// count: the application has not seen it. Once `true`, it stays so.
    fn is_reading_ended(&self) -> bool;
}

/// Waits for the peer to reset a stream, without reading it
/// (`ResetReceived`): an end that has this trait can wait for it, not one whose
/// stream has been reset. It is for an upper protocol that has to stop reading
/// until something else arrives.
pub trait ResetReceived {
    /// The error of a read of the stream.
    type Error;

    /// Waits for the peer to reset the stream, or for its reading to fail, and
    /// gives the error. It takes no data and commits no result: the data that
    /// arrived is still read, and a reset is returned by a read again.
    ///
    /// - The reset counts once the bytes the peer still owes after it
    ///   (RESET_STREAM_AT's reliable size) were read, whether or not more
    ///   bytes could be read; a RESET_STREAM frame leaves none owed.
    /// - The normal end of the stream does not count: the wait goes on, also
    ///   once a read returned the end, until the layer ends or reading is
    ///   abandoned.
    /// - The layer's end, reading that was abandoned ([`AbortReading`]) and
    ///   any other failure of a read end the wait with the error a read
    ///   returns.
    ///
    /// Each handle keeps only the waker from its last poll: polling again with
    /// a new waker replaces and drops the earlier one, and dropping the handle
    /// withdraws it. If the caller stops waiting while keeping the handle,
    /// that last waker may still be woken once when the wait ends.
    fn poll_reset_received(&mut self, cx: &mut Context<'_>) -> Poll<Self::Error>;
}

/// What knows the ID of its stream (`StreamIdAccess`): the handles of a
/// stream's parts, which keep it.
pub trait StreamIdAccess {
    /// The stream's ID, also once the stream was reset or its layer ended.
    ///
    /// It names the stream within its layer only: once 0-RTT was rejected, the
    /// next layer uses the same IDs again.
    fn stream_id(&self) -> StreamId;
}

/// A writer is of the stream of its share.
impl<E: StreamWrite + StreamIdAccess> StreamIdAccess for StreamWriter<E> {
    fn stream_id(&self) -> StreamId {
        self.share.stream_id()
    }
}

/// A borrowed share is of the same stream.
impl<E: StreamIdAccess + ?Sized> StreamIdAccess for &mut E {
    fn stream_id(&self) -> StreamId {
        (**self).stream_id()
    }
}

/// A borrowed share writes as the share does.
impl<E: StreamWrite + ?Sized> StreamWrite for &mut E {
    type Parameters = E::Parameters;
    type Destination = E::Destination;
    type WriteLimitReason = E::WriteLimitReason;
    type Flush<'a>
        = E::Flush<'a>
    where
        Self: 'a;
    type AllAcknowledged<'a>
        = E::AllAcknowledged<'a>
    where
        Self: 'a;

    fn poll_write_with<B: Buf + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        input: &mut B,
        parameters: &E::Parameters,
        destination: &E::Destination,
    ) -> Poll<Result<WriteReport, WriteError<E::WriteLimitReason, E::CloseCause>>> {
        (**self).poll_write_with(cx, input, parameters, destination)
    }

    type WriteView<'v>
        = E::WriteView<'v>
    where
        Self: 'v;

    fn write_view<'v>(
        &'v mut self,
        options: &'v SendOptions<E::Parameters, E::Destination>,
    ) -> E::WriteView<'v> {
        (**self).write_view(options)
    }

    fn poll_write_view<'v, B: Buf + ?Sized>(
        view: &mut E::WriteView<'v>,
        cx: &mut Context<'_>,
        input: &mut B,
    ) -> Poll<Result<WriteReport, WriteError<E::WriteLimitReason, E::CloseCause>>>
    where
        Self: 'v,
    {
        E::poll_write_view(view, cx, input)
    }

    fn close(&mut self) -> Result<(), CloseError<E::CloseCause>> {
        (**self).close()
    }

    fn flush(&mut self) -> Self::Flush<'_> {
        (**self).flush()
    }

    fn all_acknowledged(&mut self) -> Self::AllAcknowledged<'_> {
        (**self).all_acknowledged()
    }
}

/// A borrowed share resets as the share does.
impl<E: ResetStream + ?Sized> ResetStream for &mut E {
    fn reset(&mut self, code: ApplicationErrorCode) -> Result<(), ResetError<E::CloseCause>> {
        (**self).reset(code)
    }
}

/// A borrowed share stops as the share does.
impl<E: StopStream + ?Sized> StopStream for &mut E {
    fn stop(&mut self, code: ApplicationErrorCode) -> Result<(), StopError<E::CloseCause>> {
        (**self).stop(code)
    }
}

/// A borrowed share abandons reading as the share does.
impl<E: AbortReading + ?Sized> AbortReading for &mut E {
    fn abort_reading(&mut self, code: ApplicationErrorCode) {
        (**self).abort_reading(code);
    }
}

/// A borrowed share tells it as the share does.
impl<E: IsReadingEnded + ?Sized> IsReadingEnded for &mut E {
    fn is_reading_ended(&self) -> bool {
        (**self).is_reading_ended()
    }
}

/// A borrowed share waits as the share does.
impl<E: ResetReceived + ?Sized> ResetReceived for &mut E {
    type Error = E::Error;

    fn poll_reset_received(&mut self, cx: &mut Context<'_>) -> Poll<E::Error> {
        (**self).poll_reset_received(cx)
    }
}

// ---- the writer ----

/// A stream writer (`StreamWriter`): the application's handle of a
/// stream's sending part.
///
/// `E` is the share of the sending part the stream set gives, or a borrow of
/// one ([`borrow_with_send_options`]); the writer adds the send parameters and
/// destination its writes copy onto their data. A stream set gives it held
/// alone; [`IntoShared`] makes one that can be cloned: each clone has send options of its own, several writers of the same
/// stream write in whatever order they are called, and each that waits is
/// woken. Once the last holder of the share drops it, the stream is given up;
/// what follows is the sending part's termination policy's.
///
/// [`borrow_with_send_options`]: Self::borrow_with_send_options
pub struct StreamWriter<E: StreamWrite> {
    /// The share of the stream's sending part that the writer acts on.
    pub share: E,
    options: SendOptions<E::Parameters, E::Destination>,
}

impl<E: StreamWrite> StreamWriter<E> {
    /// The writer of the share `share`, with the default parameters, to any
    /// active link path.
    pub fn new(share: E) -> Self
    where
        E::Parameters: Default,
        E::Destination: From<AnyActiveLinkPath>,
    {
        Self {
            share,
            options: SendOptions::new(E::Parameters::default(), AnyActiveLinkPath.into()),
        }
    }

    /// The writer of what `map` makes of its share, with the same options.
    pub(crate) fn map_share<F>(self, map: impl FnOnce(E) -> F) -> StreamWriter<F>
    where
        F: StreamWrite<Parameters = E::Parameters, Destination = E::Destination>,
    {
        StreamWriter {
            share: map(self.share),
            options: self.options,
        }
    }

    /// This writer with `parameters` and `destination` for its writes from
    /// now on.
    pub fn with_send_options(self, parameters: E::Parameters, destination: E::Destination) -> Self {
        Self {
            share: self.share,
            options: SendOptions::new(parameters, destination),
        }
    }

    /// The send parameters and destination of the writes from now on; what
    /// was written keeps those it was written with.
    pub fn send_options_mut(&mut self) -> &mut SendOptions<E::Parameters, E::Destination> {
        &mut self.options
    }

    /// A writer of the same share with `parameters` and `destination`, for
    /// some writes; this one keeps its own afterwards.
    pub fn borrow_with_send_options(
        &mut self,
        parameters: E::Parameters,
        destination: E::Destination,
    ) -> StreamWriter<&mut E> {
        StreamWriter {
            share: &mut self.share,
            options: SendOptions::new(parameters, destination),
        }
    }

    /// The ID of the stream it writes, as [`StreamIdAccess::stream_id`].
    pub fn stream_id(&self) -> StreamId
    where
        E: StreamIdAccess,
    {
        self.share.stream_id()
    }

    /// The writes from now on have `urgency`; what was written keeps its own.
    pub fn set_urgency(&mut self, urgency: Urgency)
    where
        E::Parameters: SetSendUrgency,
    {
        self.options.parameters_mut().set_urgency(urgency);
    }
}

/// A clone writes through a clone of the share, with options of its own.
impl<E> Clone for StreamWriter<E>
where
    E: StreamWrite<Parameters: Clone, Destination: Clone> + Clone,
{
    fn clone(&self) -> Self {
        Self {
            share: self.share.clone(),
            options: self.options.clone(),
        }
    }
}

/// The shared writer writes through the shared form of the share, with the
/// same options.
impl<R, E> IntoShared<R> for StreamWriter<E>
where
    E: StreamWrite
        + IntoShared<R, Shared: StreamWrite<Parameters = E::Parameters, Destination = E::Destination>>,
    StreamWriter<E::Shared>: SatisfiesShare<R>,
{
    type Shared = StreamWriter<E::Shared>;

    fn into_shared(self) -> StreamWriter<E::Shared> {
        self.map_share(E::into_shared)
    }
}

/// Whether its share is the only one of the stream's sending part.
impl<E: StreamWrite + IsExclusive> IsExclusive for StreamWriter<E> {
    fn is_exclusive(&self) -> bool {
        self.share.is_exclusive()
    }
}

/// A writer's stream is of the same connection as its share.
impl<E: StreamWrite> ConnectionCloseCause for StreamWriter<E> {
    type CloseCause = E::CloseCause;
}

/// The writer writes through its share; [`poll_write_with`] and
/// [`write_view`] are given the parameters and destination of each call, not
/// the writer's own.
///
/// [`poll_write_with`]: StreamWrite::poll_write_with
/// [`write_view`]: StreamWrite::write_view
impl<E: StreamWrite> StreamWrite for StreamWriter<E> {
    type Parameters = E::Parameters;
    type Destination = E::Destination;
    type WriteLimitReason = E::WriteLimitReason;
    type Flush<'a>
        = E::Flush<'a>
    where
        Self: 'a;
    type AllAcknowledged<'a>
        = E::AllAcknowledged<'a>
    where
        Self: 'a;

    fn poll_write_with<B: Buf + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        input: &mut B,
        parameters: &E::Parameters,
        destination: &E::Destination,
    ) -> Poll<Result<WriteReport, WriteError<E::WriteLimitReason, E::CloseCause>>> {
        self.share
            .poll_write_with(cx, input, parameters, destination)
    }

    type WriteView<'v>
        = E::WriteView<'v>
    where
        Self: 'v;

    fn write_view<'v>(
        &'v mut self,
        options: &'v SendOptions<E::Parameters, E::Destination>,
    ) -> E::WriteView<'v> {
        self.share.write_view(options)
    }

    fn poll_write_view<'v, B: Buf + ?Sized>(
        view: &mut E::WriteView<'v>,
        cx: &mut Context<'_>,
        input: &mut B,
    ) -> Poll<Result<WriteReport, WriteError<E::WriteLimitReason, E::CloseCause>>>
    where
        Self: 'v,
    {
        E::poll_write_view(view, cx, input)
    }

    fn close(&mut self) -> Result<(), CloseError<E::CloseCause>> {
        self.share.close()
    }

    fn flush(&mut self) -> Self::Flush<'_> {
        self.share.flush()
    }

    fn all_acknowledged(&mut self) -> Self::AllAcknowledged<'_> {
        self.share.all_acknowledged()
    }
}

/// The writer resets through its share.
impl<E: StreamWrite + ResetStream> ResetStream for StreamWriter<E> {
    fn reset(&mut self, code: ApplicationErrorCode) -> Result<(), ResetError<E::CloseCause>> {
        self.share.reset(code)
    }
}

impl<E> fmt::Debug for StreamWriter<E>
where
    E: StreamWrite<Parameters: fmt::Debug, Destination: fmt::Debug>,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamWriter")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

/// The writes of one poll share what each takes otherwise
/// ([`StreamWrite::WriteView`]).
impl<E: StreamWrite> ReceiverFamily for StreamWriter<E> {
    type ReceiverView<'visit>
        = E::WriteView<'visit>
    where
        Self: 'visit;
}

impl<E> Receiver for StreamWriter<E>
where
    E: StreamWrite<Parameters: Unpin, Destination: Unpin> + Unpin,
{
    type Family = Self;

    fn view<'visit>(self: Pin<&'visit mut Self>) -> E::WriteView<'visit>
    where
        Self: 'visit,
    {
        let this = self.get_mut();
        this.share.write_view(&this.options)
    }
}

/// The writer writes with its send options, counted as nitori_io counts it:
/// the bytes the input was advanced by, with no report. The writes of one
/// visit go through one [`StreamWrite::WriteView`]: they are in the stream
/// once the visit ends, which is before the poll of an operation returns,
/// unless the stream was reset or its layer ended during the visit. Then they
/// are dropped, and a later write fails with the reason.
impl<E> nitori_io::Write<()> for StreamWriter<E>
where
    E: StreamWrite<Parameters: Unpin, Destination: Unpin> + Unpin,
{
    type Error = WriteError<E::WriteLimitReason, E::CloseCause>;
    type Report = ();

    fn poll_write<'visit, Input: Buf + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        input: &mut Input,
        _: &(),
    ) -> Poll<Result<Option<WriteSegment<()>>, Self::Error>>
    where
        Self: 'visit,
    {
        let before = input.remaining();
        E::poll_write_view(host.get_mut(), cx, input).map_ok(|report| {
            let taken = before - input.remaining();
            debug_assert_eq!(
                u64::try_from(taken).ok(),
                Some(report.new_bytes.get()),
                "the report counts the bytes taken"
            );
            NonZeroUsize::new(taken).map(|count| WriteSegment { count, report: () })
        })
    }
}
