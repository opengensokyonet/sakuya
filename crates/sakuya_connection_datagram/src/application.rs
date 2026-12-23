//! What the application does with datagrams: the capability the handle of
//! an established layer gives for the layer's queues ([`Datagrams`],
//! [`DatagramsOwned`]), the writer that
//! sends ([`DatagramWriter`]) and what it sends through ([`DatagramSend`]);
//! and, on the same handle, how much one datagram can hold now
//! ([`DatagramPayloadSize`], [`WatchDatagramPayloadSize`]).
//!
//! Every implementation of the queues gives the same capability, so that
//! the application's code does not change with the implementation; an
//! implementation may add traits of its own. [`Datagrams`] sends and
//! receives through the shared connection; queues that give a share of
//! their send queue apart from the connection also give
//! [`DetachedDatagrams`]. The place of the datagram intent in the
//! composition's sum of intents is the capability's parameter `I`, which
//! follows from where the part is in the composition's parts; the writer
//! keeps it in its type, so that it need not be named.
//!
//! A writer always has send parameters and a destination, which its
//! datagrams are sent with, as a stream writer does: as taken from the
//! handle, the default parameters, to any active link path.

use core::{fmt, future::Future};

use bytes::{Buf, Bytes};
use sakuya_stream_v1::{
    connection::LayerEndedError,
    send_options::{
        SendOptions,
        destination::AnyActiveLinkPath,
        urgency::{SetSendUrgency, Urgency},
    },
};
use snafu::Snafu;

/// What a datagram may hold (`DatagramFrameLimits`), in bytes of payload:
/// two values that stay as they are while the layer lives.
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
/// of the send queue, through the shared connection or apart from it.
pub trait DatagramSend {
    /// The parameters a datagram is sent with.
    type Parameters;
    /// Where a datagram is sent.
    type Destination;
    /// This endpoint's reason for closing, which the layer's end carries.
    type CloseCause;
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
    type CloseCause = E::CloseCause;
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
pub trait WatchDatagramPayloadSize: DatagramPayloadSize {
    /// The handle that reads the size and waits for its changes, such as
    /// [`DatagramPayloadSizeWatch`](crate::shared::DatagramPayloadSizeWatch).
    type Watch: Clone;

    /// Watch how much a datagram to `destination` can hold, from now on:
    /// until the first read, a wait is for a change after this call.
    fn watch_datagram_payload_size(&self, destination: Self::Destination) -> Self::Watch;
}

// ---- the capability ----

/// Sending and receiving datagrams on a layer (`Datagrams`): what the
/// DATAGRAM extension gives the handle of an established layer, for the
/// layer's queues, through the shared connection.
///
/// `I` is where the datagram intents are in the composition's sum of
/// intents, which follows from where the part is in the composition's
/// parts. The future of
/// [`recv_datagram`](Self::recv_datagram) borrows the handle: several tasks
/// may receive on the same handle at once; [`DatagramsOwned`] gives one
/// that holds a clone of it instead.
pub trait Datagrams<I> {
    /// What the application reads of one datagram received.
    type Received: Buf;
    /// The capability of the send queue through the shared connection,
    /// which a writer holds.
    type SendCapability: DatagramSend;
    /// This endpoint's reason for closing, which the layer's end carries.
    type CloseCause;
    /// The future of [`recv_datagram`](Self::recv_datagram).
    type RecvDatagram<'a>: Future<Output = Result<Self::Received, LayerEndedError<Self::CloseCause>>>
        + 'a
    where
        Self: 'a;

    /// A writer that sends on the layer, with the default parameters, to any
    /// active link path.
    fn datagram_writer(&self) -> DatagramWriter<Self::SendCapability>;

    /// The next datagram received, in the order they arrived.
    ///
    /// # Errors
    ///
    /// [`LayerEndedError`] once the layer ended and every datagram it
    /// received was read.
    fn recv_datagram(&self) -> Self::RecvDatagram<'_>;
}

/// Receiving datagrams with a future that does not borrow the handle
/// (`DatagramsOwned`): it holds a clone of it, and may go to another task.
/// Every handle that has datagrams, can be cloned and is `'static` has it.
pub trait DatagramsOwned<I>: Datagrams<I> {
    /// The future of [`recv_datagram_owned`](Self::recv_datagram_owned).
    type RecvDatagramOwned: Future<Output = Result<Self::Received, LayerEndedError<Self::CloseCause>>>
        + 'static;

    /// As [`Datagrams::recv_datagram`], with a future of its own.
    fn recv_datagram_owned(&self) -> Self::RecvDatagramOwned;
}

/// A clone of the handle goes into the future.
impl<H, I> DatagramsOwned<I> for H
where
    H: Datagrams<I> + Clone + 'static,
    I: 'static,
{
    type RecvDatagramOwned =
        impl Future<Output = Result<Self::Received, LayerEndedError<Self::CloseCause>>> + 'static;

    fn recv_datagram_owned(&self) -> Self::RecvDatagramOwned {
        let handle = self.clone();
        async move { handle.recv_datagram().await }
    }
}

/// How many datagrams a layer received were dropped because the receive
/// queue was full (`DroppedDatagrams`); it only grows, and is still read
/// once the layer ended.
///
/// `I` is as for [`Datagrams`].
pub trait DroppedDatagrams<I> {
    /// How many datagrams the layer received were dropped.
    fn dropped_datagrams(&self) -> u64;
}

/// Sending datagrams on a layer with an independent share of its send
/// queue (`DetachedDatagrams`): what queues that give one add to
/// [`Datagrams`]. The writer and the tickets it gives hold the share apart
/// from the connection.
///
/// `I` is as for [`Datagrams`].
pub trait DetachedDatagrams<I> {
    /// This side's share of the send queue, which a writer holds.
    type SendShare: DatagramSend;

    /// A writer that sends on the layer with an independent share, with the
    /// default parameters, to any active link path; one taken once the layer
    /// ended reports the end.
    fn datagram_writer_detached(&self) -> DatagramWriter<Self::SendShare>;
}

#[cfg(test)]
mod tests;
