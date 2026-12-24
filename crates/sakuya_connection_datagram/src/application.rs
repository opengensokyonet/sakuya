//! What the application does with datagrams: the capability the handle of
//! an established layer gives for the layer's queues ([`Datagrams`]), the
//! writer that sends ([`DatagramWriter`]), what it sends through
//! ([`DatagramSend`]) and the reader that receives ([`DatagramReader`]);
//! and, on the same handle, how much one datagram can hold now
//! ([`DatagramPayloadSize`], [`WatchDatagramPayloadSize`]) and the wait for
//! its changes ([`DatagramPayloadSizeWatcher`]).
//!
//! Every implementation of the queues gives the same capability, so that
//! the application's code does not change with the implementation; an
//! implementation may add traits of its own. The queues decide what the
//! writer, the reader and the tickets hold: the entry to the layer, which
//! they borrow for each operation, or the queues' shared state, apart from
//! the connection.
//!
//! A writer always has send parameters and a destination, which its
//! datagrams are sent with, as a stream writer does: as taken from the
//! handle, the default parameters, to any active link path.

use core::{fmt, future::Future};

use bytes::{Buf, Bytes};
use sakuya_connection::v1::application_handles::capabilities::ConnectionCloseCause;
use sakuya_stream_v1::{
    connection::LayerEndedError,
    send_options::{
        SendOptions,
        destination::AnyActiveLinkPath,
        urgency::{SetSendUrgency, Urgency},
    },
};
use snafu::Snafu;

/// What a datagram may hold (`DatagramFrameLimits`), in bytes of payload.
///
/// Both can change once while the layer lives: on a client that sends 0-RTT
/// they follow the `max_datagram_frame_size` it remembers, until the peer's
/// transport parameters of this handshake arrive. A server that accepts 0-RTT
/// does not lower it (RFC 9221 §3).
///
/// A link path's size is no limit of a datagram: the link paths, their
/// sizes and which of them a datagram goes to change while it waits. A
/// datagram up to `guaranteed` fits any link path in use; one up to `peer`
/// is taken, and waits until a link path its destination allows can carry
/// it, which the application ends with its own timer and a withdrawal.
/// Both are 0 when the peer takes no DATAGRAM frames, and once the layer
/// ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DatagramFrameLimits {
    /// What fits any link path in use: every one carries UDP payloads of
    /// 1200 bytes (RFC 9000 §14), and this much fits one such datagram in
    /// any packet version 1 puts a DATAGRAM frame in; never above `peer`.
    pub guaranteed: usize,
    /// The limit the peer's `max_datagram_frame_size` sets, counted with a
    /// Length field: a larger datagram is not taken (RFC 9221 §3).
    pub peer: usize,
}

/// [`DatagramSend::send_with`] did not take the datagram; `C` is this
/// endpoint's reason for closing, which the layer's end carries.
#[derive(Debug, Clone, PartialEq, Eq, Snafu)]
pub enum SendDatagramError<C> {
    /// The peer did not send a `max_datagram_frame_size` other than 0: no
    /// DATAGRAM frame may be sent to it (RFC 9221 §3).
    #[snafu(display("the peer does not take DATAGRAM frames"))]
    NotSupportedByPeer,
    /// The datagram is larger than the peer's `max_datagram_frame_size`
    /// allows (RFC 9221 §3).
    #[snafu(display("a datagram larger than the {limit} bytes the peer takes"))]
    TooLarge {
        /// The largest payload the peer takes, in bytes.
        limit: usize,
    },
    /// The send queue is full, and it takes no new datagram then
    /// ([`DatagramOverflow::RejectNew`](super::DatagramOverflow::RejectNew)).
    #[snafu(display("the datagram send queue is full"))]
    QueueFull,
    /// The layer ended.
    #[snafu(transparent)]
    LayerEnded {
        /// How it ended.
        source: LayerEndedError<C>,
    },
}

/// What a datagram writer sends through (`DatagramSend`): the capability
/// of the send queue, as the queues give it.
pub trait DatagramSend: ConnectionCloseCause {
    /// The parameters a datagram is sent with.
    type Parameters;
    /// Where a datagram is sent.
    type Destination;
    /// What a datagram taken gives back: its ticket.
    type Ticket;

    /// Takes `payload` as one datagram, sent with `parameters` to
    /// `destination`, and gives back its ticket.
    ///
    /// # Errors
    ///
    /// [`SendDatagramError`]; nothing is taken then.
    fn send_with(
        &self,
        payload: Bytes,
        parameters: &Self::Parameters,
        destination: &Self::Destination,
    ) -> Result<Self::Ticket, SendDatagramError<Self::CloseCause>>;

    /// Takes `payload` as one datagram whose outcome no one asks for: the
    /// same as [`send_with`](Self::send_with) with the ticket released at
    /// once, in one operation that makes no ticket.
    ///
    /// # Errors
    ///
    /// As [`send_with`](Self::send_with).
    fn send_and_release_with(
        &self,
        payload: Bytes,
        parameters: &Self::Parameters,
        destination: &Self::Destination,
    ) -> Result<(), SendDatagramError<Self::CloseCause>>;

    /// What a datagram may hold: what fits any link path in use, and the
    /// peer's limit.
    fn datagram_limits(&self) -> DatagramFrameLimits;
}

/// A borrowed share sends as the share does.
impl<E: DatagramSend + ?Sized> DatagramSend for &E {
    type Parameters = E::Parameters;
    type Destination = E::Destination;
    type Ticket = E::Ticket;

    fn send_with(
        &self,
        payload: Bytes,
        parameters: &E::Parameters,
        destination: &E::Destination,
    ) -> Result<E::Ticket, SendDatagramError<E::CloseCause>> {
        (**self).send_with(payload, parameters, destination)
    }

    fn send_and_release_with(
        &self,
        payload: Bytes,
        parameters: &E::Parameters,
        destination: &E::Destination,
    ) -> Result<(), SendDatagramError<E::CloseCause>> {
        (**self).send_and_release_with(payload, parameters, destination)
    }

    fn datagram_limits(&self) -> DatagramFrameLimits {
        (**self).datagram_limits()
    }
}

/// A datagram writer (`DatagramWriter`): what the application sends
/// datagrams with.
///
/// `E` is what it sends through ([`DatagramSend`]), or a borrow of it
/// ([`borrow_with_send_options`](Self::borrow_with_send_options)). The
/// writer always has the send parameters and destination its datagrams are
/// sent with: the default parameters, to any active link path, until the
/// application changes them. A clone sends to the same queue, with options
/// of its own that start as this one's.
pub struct DatagramWriter<E: DatagramSend> {
    share: E,
    options: SendOptions<E::Parameters, E::Destination>,
}

impl<E: DatagramSend> DatagramWriter<E> {
    /// The writer of the share `share`, with the default parameters, to any
    /// active link path.
    pub(crate) fn new(share: E) -> Self
    where
        E::Parameters: Default,
        E::Destination: From<AnyActiveLinkPath>,
    {
        Self {
            share,
            options: SendOptions::new(E::Parameters::default(), AnyActiveLinkPath.into()),
        }
    }

    /// This writer with `parameters` and `destination` for its datagrams
    /// from now on.
    pub fn with_send_options(self, parameters: E::Parameters, destination: E::Destination) -> Self {
        Self {
            share: self.share,
            options: SendOptions::new(parameters, destination),
        }
    }

    /// The send parameters and destination of the datagrams from now on;
    /// those sent keep the ones they were sent with.
    pub fn send_options_mut(&mut self) -> &mut SendOptions<E::Parameters, E::Destination> {
        &mut self.options
    }

    /// A writer of the same share with `parameters` and `destination`, for
    /// some datagrams; this one keeps its own afterwards.
    pub fn borrow_with_send_options(
        &self,
        parameters: E::Parameters,
        destination: E::Destination,
    ) -> DatagramWriter<&E> {
        DatagramWriter {
            share: &self.share,
            options: SendOptions::new(parameters, destination),
        }
    }

    /// The datagrams from now on have `urgency`; those sent keep their own.
    pub fn set_urgency(&mut self, urgency: Urgency)
    where
        E::Parameters: SetSendUrgency,
    {
        self.options.parameters_mut().set_urgency(urgency);
    }

    /// What a datagram may hold: what fits any link path in use, and the
    /// peer's limit.
    pub fn datagram_limits(&self) -> DatagramFrameLimits {
        self.share.datagram_limits()
    }

    /// Send `payload` as one datagram, with the writer's options.
    ///
    /// # Errors
    ///
    /// As [`DatagramSend::send_with`].
    pub fn send(&self, payload: Bytes) -> Result<E::Ticket, SendDatagramError<E::CloseCause>> {
        self.share.send_with(
            payload,
            self.options.parameters(),
            self.options.destination(),
        )
    }

    /// Send `payload` as one datagram, with the writer's options, when its
    /// outcome does not matter: the same as [`send`](Self::send) with the
    /// ticket released at once, in one operation. The datagram takes the
    /// same room in the send queue, and its destination decides alike when
    /// its intent is not fulfilled.
    ///
    /// # Errors
    ///
    /// As [`DatagramSend::send_with`].
    pub fn send_and_release(&self, payload: Bytes) -> Result<(), SendDatagramError<E::CloseCause>> {
        self.share.send_and_release_with(
            payload,
            self.options.parameters(),
            self.options.destination(),
        )
    }
}

impl<E> Clone for DatagramWriter<E>
where
    E: DatagramSend<Parameters: Clone, Destination: Clone> + Clone,
{
    fn clone(&self) -> Self {
        Self {
            share: self.share.clone(),
            options: self.options.clone(),
        }
    }
}

impl<E> fmt::Debug for DatagramWriter<E>
where
    E: DatagramSend<Parameters: fmt::Debug, Destination: fmt::Debug>,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatagramWriter")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

// ---- how much a datagram can hold now ----

/// How much one datagram can hold now on a layer (`DatagramPayloadSize`):
/// a capability of the established layer's handle, which has the link paths
/// and the send strategy; what sends has neither. The handle has it when
/// the strategy answers for a destination (`AnswerDatagramRoom`).
pub trait DatagramPayloadSize {
    /// Where a datagram is sent.
    type Destination;

    /// The largest payload in bytes a datagram to `destination` can have in
    /// a 1-RTT packet now, capped by [`DatagramFrameLimits::peer`]. The
    /// size can change before the datagram is sent.
    ///
    /// It is zero if the peer takes no DATAGRAM frames, and `None` if no
    /// link path the destination allows can carry a frame now, or the layer
    /// ended.
    fn datagram_payload_size(&self, destination: &Self::Destination) -> Option<usize>;
}

/// Waiting for a possible change to how much one datagram can hold on a
/// layer (`WatchDatagramPayloadSize`), when the strategy also tells of a
/// change to its answers (`WatchDatagramRoom`).
pub trait WatchDatagramPayloadSize: ConnectionCloseCause + DatagramPayloadSize {
    /// The handle that reads the size and waits for its changes, such as
    /// [`DatagramPayloadSizeWatch`](crate::shared::DatagramPayloadSizeWatch).
    type Watch: DatagramPayloadSizeWatcher<CloseCause = Self::CloseCause>;

    /// Watch how much a datagram to `destination` can hold, from now on:
    /// until the first read, a wait is for a change after this call.
    fn watch_datagram_payload_size(&self, destination: Self::Destination) -> Self::Watch;
}

/// Reading how much a datagram to one destination can hold on a layer, and
/// waiting for its changes (`DatagramPayloadSizeWatcher`).
///
/// It remembers which change it last read, so a change between a read and
/// the wait after it is not missed, nor is one while a wait was dropped. A
/// clone starts from the change this one last read, and then remembers its
/// own.
pub trait DatagramPayloadSizeWatcher: ConnectionCloseCause + Clone {
    /// The future of [`changed`](Self::changed).
    type Changed<'a>: Future<Output = Result<(), LayerEndedError<Self::CloseCause>>> + 'a
    where
        Self: 'a;

    /// The size now, as
    /// [`datagram_payload_size`](DatagramPayloadSize::datagram_payload_size)
    /// gives it; [`changed`](Self::changed) then waits for a change after
    /// it.
    ///
    /// `None` says only that no such datagram can be sent now: `changed`
    /// tells a layer that ended from one that has no link path for it at
    /// the moment.
    fn read(&mut self) -> Option<usize>;

    /// Waits until the size may have changed since the last
    /// [`read`](Self::read), or since the watch was taken when nothing was
    /// read: read it again then, which may give the same. After a change,
    /// every wait is ready at once until the size is read.
    ///
    /// Dropping the wait takes the task's waker back, and misses no change.
    ///
    /// # Errors
    ///
    /// [`LayerEndedError`] once the layer ended, at once and every time,
    /// also when a change was not read yet.
    fn changed(&self) -> Self::Changed<'_>;
}

// ---- the capability ----

/// Sending and receiving datagrams on a layer (`Datagrams`): what the
/// DATAGRAM extension gives the handle of an established layer, for the
/// layer's queues. Taking a writer or a reader borrows the connection once;
/// whether using it does is up to the queues.
pub trait Datagrams: ConnectionCloseCause {
    /// What a writer sends through, as the layer's queues give it.
    type SendCapability: DatagramSend<CloseCause = Self::CloseCause>;
    /// The reader the layer's queues give.
    type Reader: DatagramReader<CloseCause = Self::CloseCause> + Clone;

    /// A writer that sends on the layer, with the default parameters, to any
    /// active link path; one taken once the layer ended reports the end.
    fn datagram_writer(&self) -> DatagramWriter<Self::SendCapability>;

    /// A reader of the datagrams the layer receives; one taken once the
    /// layer ended reads those left unread, then reports the end.
    fn datagram_reader(&self) -> Self::Reader;
}

/// Receiving the datagrams of a layer (`DatagramReader`).
///
/// Several readers of one layer may wait at once: each datagram goes to one
/// of them. Dropping a reader means nothing to the protocol.
pub trait DatagramReader: ConnectionCloseCause {
    /// What the application reads of one datagram received.
    type Received: Buf;
    /// The future of [`recv`](Self::recv).
    type Recv<'a>: Future<Output = Result<Self::Received, LayerEndedError<Self::CloseCause>>> + 'a
    where
        Self: 'a;

    /// The next datagram received, in the order they arrived. Dropping the
    /// future withdraws the wait: no datagram is lost by it, and nothing
    /// keeps the task's waker.
    ///
    /// # Errors
    ///
    /// [`LayerEndedError`] once the layer ended and every datagram it
    /// received was read.
    fn recv(&self) -> Self::Recv<'_>;
}

/// How many datagrams a layer received were dropped because the receive
/// queue was full (`DroppedDatagrams`); it only grows, and is still read
/// once the layer ended.
pub trait DroppedDatagrams {
    /// How many datagrams the layer received were dropped.
    fn dropped_datagrams(&self) -> u64;
}

#[cfg(test)]
mod tests;
