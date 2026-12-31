//! What a stream's parts can be asked besides reading and writing bytes, one
//! trait for each kind of request ([`CloseStream`], [`ResetStream`],
//! [`StopStream`], [`AbortReading`], [`PeerReceive`], [`ReadProgress`], [`LocalSend`]), and
//! the stream writer ([`StreamWriter`]), which holds what its writes send
//! their data with. A handle of either part knows the stream's ID
//! ([`StreamIdAccess`]). The share a writer holds takes the bytes
//! through nitori_io and can lend storage for filling in place.
//!
//! Built-in writers implement [`nitori_io::Write`] and [`nitori_io::Flush`].
//! Flushing hands all accepted bytes to the transport, including bytes
//! written through the current view. It does not wait for transmission
//! or acknowledgment. Readers implement [`nitori_io::Read`] and
//! [`nitori_io::ReadChunk`] and support non-consuming queries through
//! [`nitori_io::AtEnd`] and [`nitori_io::ExactLen`].
//! Both queries share the handle's byte read wait.
//! A FIN beyond a gap fixes the remaining length but leaves the next byte
//! pending. A reset fails a length query even if bytes are still readable.
//! Reading may be necessary to grant enough credit for the peer to send FIN.
//!
//! The contracts for close, reset, stop, flush and acknowledgment come
//! from the sending and receiving parts in `sakuya_stream_v1`. A handle
//! has the traits its stream set supports.
//!
//! A writer always has send parameters and a destination, which its writes
//! copy onto their data: as opened or accepted, the default parameters, to any
//! active link path. A reader is the stream set's own type, with nothing
//! around it.
//!
//! Each writer has independent waits for writing, the send milestone and
//! the peer's first STOP. Each reader has one byte I/O wait and one peer
//! observation. Polling another target in a chain replaces its wait even
//! when it immediately succeeds. Use separate shared handles to wait in
//! parallel. Temporary handles leave the wait with their holder across
//! borrows. A layer error takes precedence over every protocol observation,
//! including after stream reclamation.

mod final_size;
pub mod holder;
mod lending;

pub use final_size::*;
pub(crate) use lending::reuse_default_markers;

use core::{fmt, future::Future, pin::Pin};

use nitori_call::{Receiver, ReceiverFamily};
use nitori_sync::{IntoShared, IsExclusive, SatisfiesShare};
use sakuya_stream_v1::{
    receive::stop::StopError,
    send::{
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

use super::capabilities::ConnectionCloseCause;

/// Closing and flushing stream input. See [`LocalSend`] for transport confirmation.
pub trait CloseStream: ConnectionCloseCause {
    /// The future of [`flush`](Self::flush).
    type Flush<'a>: Future<Output = Result<(), FlushError<Self::CloseCause>>> + 'a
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
}

/// The types of the options a stream's sending part takes with its bytes.
pub trait StreamSendOptions {
    /// The parameters applied to the bytes.
    type Parameters;
    /// Where the bytes are sent.
    type Destination;

    // External writers only need WriteLent. Built-in writers can also share
    // the prepared marker across default writes in the same visit.
    #[doc(hidden)]
    fn poll_fill_defaults<'v, Value, Abort, Fill>(
        host: Pin<&mut StreamWriterView<'v, Self>>,
        cx: &mut core::task::Context<'_>,
        wanted: core::num::NonZeroUsize,
        fill: Fill,
    ) -> core::task::Poll<nitori_io::WriteLentResult<Self, Options<Self>, Value, Abort>>
    where
        Self: Sized + nitori_io::WriteLent<Options<Self>, Report = ()> + 'v,
        Options<Self>: Clone,
        Fill: for<'l> FnOnce(
            &mut nitori_io::LentBuffer<Self::Buffer<'l>>,
        ) -> Result<nitori_io::Filled<Value, ()>, Abort>,
    {
        let view = host.project();
        *view.defaults = false;
        Self::poll_write_lent(view.inner, cx, wanted, |buffer| {
            let options = view.options.clone();
            fill(buffer).map(|f| nitori_io::Filled {
                value: f.value,
                options,
            })
        })
    }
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

    fn close(&mut self) -> Result<(), CloseError<E::CloseCause>> {
        (**self).close()
    }

    fn flush(&mut self) -> Self::Flush<'_> {
        (**self).flush()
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
#[must_use = "dropping the last writer gives up the sending half"]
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
    #[must_use = "use the returned value to apply the configuration"]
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

    fn close(&mut self) -> Result<(), CloseError<E::CloseCause>> {
        self.share.close()
    }

    fn flush(&mut self) -> Self::Flush<'_> {
        self.share.flush()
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

pub(in crate::v1) type Options<E> =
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
