//! What a stream's parts can be asked besides reading and writing bytes, one
//! trait for each kind of request ([`CloseStream`], [`ResetStream`],
//! [`StopStream`], [`AbortReading`], [`IsReadingEnded`], [`ResetReceived`],
//! [`RemoteFinalSize`], [`AccountedEnd`], [`LocalFinalSize`]), and
//! the stream writer ([`StreamWriter`]), which holds what its writes send
//! their data with. A handle of either part knows the stream's ID
//! ([`StreamIdAccess`]). The share a writer holds takes the bytes
//! through nitori_io and can lend storage for filling in place.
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

mod final_size;
pub mod holder;
mod lending;

pub use final_size::{AccountedEnd, LocalFinalSize, RemoteFinalSize, RemoteTermination};

use core::{
    fmt,
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

use nitori_call::{Receiver, ReceiverFamily};
use nitori_sync::{IntoShared, IsExclusive, SatisfiesShare};
use sakuya_stream_v1::{
    connection::LayerEndedError,
    receive::stop::StopError,
    send::{
        StreamResetError,
        finish::{CloseError, ResetError},
        write::FlushError,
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
/// (`CloseStream`): close, flush and waiting for every byte and the end to be
/// acknowledged.
///
/// The semantics are those of the sending part (`sakuya_stream_v1::send`).
pub trait CloseStream: ConnectionCloseCause {
    /// The future of [`flush`](Self::flush).
    type Flush<'a>: Future<Output = Result<(), FlushError<Self::CloseCause>>> + 'a
    where
        Self: 'a;
    /// The future of [`all_acknowledged`](Self::all_acknowledged).
    type AllAcknowledged<'a>: Future<Output = Result<(), AllAcknowledgedError<Self::CloseCause>>>
        + 'a
    where
        Self: 'a;

    /// Ends the stream normally after what was written.
    ///
    /// Writes that are under way through a view of another handle
    /// ([`StreamWriterView`]) still count: the stream ends after the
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

/// The types of the options a stream's sending part takes with its bytes.
pub trait StreamSendOptions {
    /// The parameters applied to the bytes.
    type Parameters;
    /// Where the bytes are sent.
    type Destination;
}

/// [`CloseStream::all_acknowledged`] cannot be done; `C` is this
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
    ///   abandoned. Even after EOF, abandoning reading resolves this wait
    ///   with `Abandoned`.
    /// - Other read failures, including the layer's end, resolve the wait
    ///   with the corresponding read error.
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
impl<E: StreamSendOptions + StreamIdAccess> StreamIdAccess for StreamWriter<E> {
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

/// A borrowed share is closed as the share is.
impl<E: CloseStream + ?Sized> CloseStream for &mut E {
    type Flush<'a>
        = E::Flush<'a>
    where
        Self: 'a;
    type AllAcknowledged<'a>
        = E::AllAcknowledged<'a>
    where
        Self: 'a;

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

/// A borrowed share writes as the share does.
impl<E: StreamSendOptions + ?Sized> StreamSendOptions for &mut E {
    type Parameters = E::Parameters;
    type Destination = E::Destination;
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
pub struct StreamWriter<E: StreamSendOptions> {
    /// The share of the stream's sending part that the writer acts on.
    pub share: E,
    options: SendOptions<E::Parameters, E::Destination>,
}

impl<E: StreamSendOptions> StreamWriter<E> {
    /// The writer of the share `share`, with the default parameters, to any
    /// active link path.
    pub fn new(share: E) -> Self
    where
        E::Parameters: Default,
        E::Destination: From<AnyActiveLinkPath>,
    {
        Self::with_parameters(share, E::Parameters::default())
    }

    pub(crate) fn with_parameters(share: E, parameters: E::Parameters) -> Self
    where
        E::Destination: From<AnyActiveLinkPath>,
    {
        Self {
            share,
            options: SendOptions::new(parameters, AnyActiveLinkPath.into()),
        }
    }

    /// The writer of what `map` makes of its share, with the same options.
    pub(crate) fn map_share<F>(self, map: impl FnOnce(E) -> F) -> StreamWriter<F>
    where
        F: StreamSendOptions<Parameters = E::Parameters, Destination = E::Destination>,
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
    E: StreamSendOptions<Parameters: Clone, Destination: Clone> + Clone,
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
    E: StreamSendOptions
        + IntoShared<
            R,
            Shared: StreamSendOptions<Parameters = E::Parameters, Destination = E::Destination>,
        >,
    StreamWriter<E::Shared>: SatisfiesShare<R>,
{
    type Shared = StreamWriter<E::Shared>;

    fn into_shared(self) -> StreamWriter<E::Shared> {
        self.map_share(E::into_shared)
    }
}

/// Whether its share is the only one of the stream's sending part.
impl<E: StreamSendOptions + IsExclusive> IsExclusive for StreamWriter<E> {
    fn is_exclusive(&self) -> bool {
        self.share.is_exclusive()
    }
}

/// A writer's stream is of the same connection as its share.
impl<E: StreamSendOptions + ConnectionCloseCause> ConnectionCloseCause for StreamWriter<E> {
    type CloseCause = E::CloseCause;
}

/// The writer is closed through its share.
impl<E: StreamSendOptions + CloseStream> CloseStream for StreamWriter<E> {
    type Flush<'a>
        = E::Flush<'a>
    where
        Self: 'a;
    type AllAcknowledged<'a>
        = E::AllAcknowledged<'a>
    where
        Self: 'a;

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
impl<E: StreamSendOptions + ResetStream> ResetStream for StreamWriter<E> {
    fn reset(&mut self, code: ApplicationErrorCode) -> Result<(), ResetError<E::CloseCause>> {
        self.share.reset(code)
    }
}

impl<E> fmt::Debug for StreamWriter<E>
where
    E: StreamSendOptions<Parameters: fmt::Debug, Destination: fmt::Debug>,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamWriter")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

type Options<E> =
    SendOptions<<E as StreamSendOptions>::Parameters, <E as StreamSendOptions>::Destination>;

/// A single visit to the sending part with the writer's default options.
pub struct StreamWriterView<'v, E: StreamSendOptions + ReceiverFamily + 'v> {
    defaults: bool,
    inner: E::ReceiverView<'v>,
    options: &'v Options<E>,
}

impl<E: StreamSendOptions + ReceiverFamily> ReceiverFamily for StreamWriter<E> {
    type ReceiverView<'v>
        = StreamWriterView<'v, E>
    where
        Self: 'v;
}

impl<E> Receiver for StreamWriter<E>
where
    E: StreamSendOptions<Parameters: Unpin, Destination: Unpin> + Receiver + Unpin,
    E::Family: StreamSendOptions<Parameters = E::Parameters, Destination = E::Destination>,
{
    type Family = StreamWriter<E::Family>;
    fn view<'v>(self: Pin<&'v mut Self>) -> StreamWriterView<'v, E::Family>
    where
        Self::Family: 'v,
    {
        let this = self.get_mut();
        StreamWriterView {
            defaults: false,
            inner: Pin::new(&mut this.share).view(),
            options: &this.options,
        }
    }
}
