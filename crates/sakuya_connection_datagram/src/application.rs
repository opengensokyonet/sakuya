//! What the application does with datagrams: the capability the handle of
//! an established layer gives for the layer's queues ([`Datagrams`]), the
//! writer that sends ([`DatagramWriter`]), what it sends through
//! ([`DatagramSend`]) and the reader that receives ([`Datagrams::Reader`]);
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

use core::{
    fmt,
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use nitori_call::Receiver;
use nitori_io::{ReceiveItem, SendItem, Value};
use sakuya_connection::v1::application_handles::capabilities::ConnectionCloseCause;
use sakuya_stream_v1::{
    connection::LayerEndedError,
    send_options::{
        SendOptions,
        destination::AnyActiveLinkPath,
        urgency::{SetSendUrgency, Urgency},
    },
};
use sakuya_wire_datagram::MaxDatagramFrameSize;
use snafu::Snafu;

/// Prepare the task for a low-level queue or ticket poll before borrowing
/// the application or driver. Keep this handle until the borrow returns.
/// Clones made inside the borrow only increment an Arc reference count.
/// The high-level reader and ticket futures prepare their own tasks.
#[must_use = "pass the prepared waker into the borrow and keep it alive until the borrow returns"]
pub fn prepare_datagram_waker(task: &core::task::Waker) -> core::task::Waker {
    use std::sync::Arc;
    struct Task(core::task::Waker);
    impl std::task::Wake for Task {
        fn wake(self: Arc<Self>) {
            self.0.wake_by_ref();
        }
    }
    core::task::Waker::from(Arc::new(Task(task.clone())))
}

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
/// A peer frame size of 1 or 2 leaves no room for a positive payload.
/// At 1 even an empty frame with a Length field exceeds the limit.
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

impl DatagramFrameLimits {
    pub(crate) fn from_peer(peer: usize) -> Self {
        Self {
            guaranteed: peer.min(super::GUARANTEED_PAYLOAD),
            peer,
        }
    }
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
    /// The send queue cannot admit this datagram under its byte budget
    /// and overflow policy, or has exhausted its 64-bit key space. In the
    /// latter case no more datagrams can be queued on this layer.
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

    /// The guaranteed and peer payload limits from one observation of the layer.
    /// `None` means the peer advertised no nonzero frame size. A nonzero
    /// frame size can still give `Some` with both payload limits zero.
    ///
    /// # Errors
    ///
    /// Returns [`LayerEndedError`] once the layer ends, regardless of support.
    fn datagram_limits(
        &self,
    ) -> Result<Option<DatagramFrameLimits>, LayerEndedError<Self::CloseCause>>;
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

    fn datagram_limits(
        &self,
    ) -> Result<Option<DatagramFrameLimits>, LayerEndedError<Self::CloseCause>> {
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
///
/// It sends through [`SendItem`], which reports the datagram's ticket. **A
/// datagram taken is sent whatever becomes of its ticket:** a task that is
/// cancelled drops its ticket, and what it left in the queue still goes. To
/// keep it from going, withdraw the ticket before. With queues the connection
/// holds, the last ticket of a datagram must not be dropped while the
/// connection is borrowed
/// ([`LentDatagramTicket`](crate::owned::LentDatagramTicket)).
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
    #[must_use = "use the returned value to apply the configuration"]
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

    /// The guaranteed and peer payload limits from one observation of the layer.
    /// `None` means the peer advertised no nonzero frame size. A nonzero
    /// frame size can still give `Some` with both payload limits zero.
    ///
    /// # Errors
    ///
    /// Returns [`LayerEndedError`] once the layer ends, regardless of support.
    pub fn datagram_limits(
        &self,
    ) -> Result<Option<DatagramFrameLimits>, LayerEndedError<E::CloseCause>> {
        self.share.datagram_limits()
    }
}

/// Nothing of it is pinned.
impl<E: DatagramSend> Unpin for DatagramWriter<E> {}

nitori_call::family_receiver!(impl [E: DatagramSend] for DatagramWriter<E>);

/// Sends each item as one datagram, with the writer's options, and reports
/// its ticket. It never waits, and an item not taken stays in its slot. An
/// empty slot answers `None`, also once the layer ended.
impl<E: DatagramSend> SendItem<Bytes, ()> for DatagramWriter<E> {
    type Report = E::Ticket;
    type Error = SendDatagramError<E::CloseCause>;

    fn poll_send_item<'visit>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        _: &mut Context<'_>,
        value: &mut Option<Value<Bytes, &()>>,
    ) -> Poll<Result<Option<E::Ticket>, Self::Error>>
    where
        Self: 'visit,
    {
        let this = &*host.get_pin_mut().get_mut();
        Poll::Ready(send_from_slot(value, |payload, ()| {
            this.share.send_with(
                payload,
                this.options.parameters(),
                this.options.destination(),
            )
        }))
    }
}

/// As the writer sends without options, with those of the item in place of
/// the writer's.
impl<E: DatagramSend> SendItem<Bytes, SendOptions<E::Parameters, E::Destination>>
    for DatagramWriter<E>
{
    type Report = E::Ticket;
    type Error = SendDatagramError<E::CloseCause>;

    fn poll_send_item<'visit>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        _: &mut Context<'_>,
        value: &mut Option<Value<Bytes, &SendOptions<E::Parameters, E::Destination>>>,
    ) -> Poll<Result<Option<E::Ticket>, Self::Error>>
    where
        Self: 'visit,
    {
        let this = &*host.get_pin_mut().get_mut();
        Poll::Ready(send_from_slot(value, |payload, options| {
            this.share
                .send_with(payload, options.parameters(), options.destination())
        }))
    }
}

/// Sends the item in `slot`, which leaves it only once it was taken: its
/// ticket.
fn send_from_slot<O, T, C>(
    slot: &mut Option<Value<Bytes, &O>>,
    send: impl FnOnce(Bytes, &O) -> Result<T, SendDatagramError<C>>,
) -> Result<Option<T>, SendDatagramError<C>> {
    let Some(item) = slot else {
        return Ok(None);
    };
    let ticket = send(item.value.clone(), item.metadata)?;
    *slot = None;
    Ok(Some(ticket))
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

/// The receive limit this side announced on the established layer.
pub trait LocalDatagrams: ConnectionCloseCause {
    /// The `max_datagram_frame_size` sent in this handshake, in bytes
    /// including the frame header. An omitted parameter gives `None`.
    /// An explicit zero is preserved. Only a nonzero value permits receipt.
    ///
    /// # Errors
    ///
    /// [`LayerEndedError`] once this layer ended, even if another replaced it.
    fn local_max_datagram_frame_size(
        &self,
    ) -> Result<Option<MaxDatagramFrameSize>, LayerEndedError<Self::CloseCause>>;
}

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
    /// The reader the layer's queues give: a source of whole datagrams, in
    /// the order they arrived. Its metadata is what the side reads of each
    /// ([`DatagramSide::Metadata`](crate::DatagramSide::Metadata)).
    ///
    /// Several readers of one layer may wait at once: each datagram goes to
    /// one of them. Dropping a reader means nothing to the protocol. Once the
    /// layer ended and every datagram it received was read, it fails with
    /// [`LayerEndedError`]; it never ends with `None`.
    type Reader: Receiver<Family = Self::Reader>
        + ReceiveItem<Item = Bytes, Error = LayerEndedError<Self::CloseCause>>
        + ConnectionCloseCause<CloseCause = Self::CloseCause>
        + Clone
        + Unpin;

    /// A writer that sends on the layer, with the default parameters, to any
    /// active link path; one taken once the layer ended reports the end.
    fn datagram_writer(&self) -> DatagramWriter<Self::SendCapability>;

    /// A reader of the datagrams the layer receives; one taken once the
    /// layer ended reads those left unread, then reports the end.
    fn datagram_reader(&self) -> Self::Reader;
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
