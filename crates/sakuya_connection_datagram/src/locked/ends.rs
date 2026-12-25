//! The application's handles of the datagrams of [`LockedDatagramQueues`]
//! (see [`locked`](super)): each holds the queues' shared state, apart from
//! the connection; one taken once the layer ended holds how it ended.
//!
//! [`LockedDatagramQueues`]: super::LockedDatagramQueues

use alloc::sync::Arc;
use core::{
    fmt,
    pin::Pin,
    task::{Context, Poll, Waker},
};

use bytes::Bytes;
use nitori_io::ReceiveItem;
use sakuya_connection::{
    send_strategy::{HoldWakes, IntentTicketWithdraw, SendIntentHandle},
    v1::{
        application_handles::capabilities::ConnectionCloseCause,
        events::{NoEvents, SharedEvents},
    },
};
use sakuya_stream_v1::{
    connection::{LayerEnd, LayerEndedError},
    send_options::{
        destination::{AnyActiveLinkPath, SendDestination},
        urgency::Urgency,
    },
    waker_registration::WakerRegistration,
};

use super::QueuesShare;
use crate::{
    DatagramItem, DatagramSide,
    application::{DatagramFrameLimits, DatagramSend, SendDatagramError},
    remains::SharedRemains,
    send::{DatagramIntent, DatagramProgress, DatagramTicket},
};

/// This side's share of the send queue of a
/// [`LockedDatagramQueues`](super::LockedDatagramQueues)
/// (`LockedDatagramSendShare`), whose intents are published through the
/// handle `H` the queues keep; one taken once its layer ended reports the
/// end.
pub struct LockedDatagramSendShare<Lc, K, S: DatagramSide, H, E = NoEvents, D = AnyActiveLinkPath> {
    queue: SendQueueReach<Lc, K, S, H, E, D>,
}

/// What a share of the send queue reaches.
enum SendQueueReach<Lc, K, S: DatagramSide, H, E, D> {
    /// The queues' shared state.
    Queues(Arc<QueuesShare<Lc, K, S, H, E, D>>),
    /// Nothing: the layer had ended when the share was taken.
    Ended(LayerEnd<Lc>),
}

impl<Lc, K, S: DatagramSide, H, E, D> LockedDatagramSendShare<Lc, K, S, H, E, D> {
    pub(super) fn new(shared: Arc<QueuesShare<Lc, K, S, H, E, D>>) -> Self {
        Self {
            queue: SendQueueReach::Queues(shared),
        }
    }

    pub(super) fn ended(end: LayerEnd<Lc>) -> Self {
        Self {
            queue: SendQueueReach::Ended(end),
        }
    }
}

impl<Lc, K, S: DatagramSide, H, E, D> Clone for LockedDatagramSendShare<Lc, K, S, H, E, D> {
    fn clone(&self) -> Self {
        let queue = match &self.queue {
            SendQueueReach::Queues(shared) => SendQueueReach::Queues(Arc::clone(shared)),
            SendQueueReach::Ended(end) => SendQueueReach::Ended(end.clone()),
        };
        Self { queue }
    }
}

impl<Lc, K, S: DatagramSide, H, E, D> fmt::Debug for LockedDatagramSendShare<Lc, K, S, H, E, D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedDatagramSendShare")
            .finish_non_exhaustive()
    }
}

impl<Lc, K, S: DatagramSide, H, E, D> ConnectionCloseCause
    for LockedDatagramSendShare<Lc, K, S, H, E, D>
{
    type CloseCause = Lc;
}

/// Datagrams are sent with an urgency, to the send strategy's destination `D`.
impl<Lc, K, S, H, E, D> DatagramSend for LockedDatagramSendShare<Lc, K, S, H, E, D>
where
    K: IntentTicketWithdraw,
    S: DatagramSide,
    E: SharedEvents,
    D: SendDestination<Current = D> + Clone,
    H: SendIntentHandle<DatagramIntent<Urgency>, D, Outcome = K> + HoldWakes,
{
    type Parameters = Urgency;
    type Destination = D;
    type Ticket = DatagramTicket<K, D, Urgency>;

    fn send_with(
        &self,
        payload: Bytes,
        parameters: &Urgency,
        destination: &D,
    ) -> Result<Self::Ticket, SendDatagramError<Lc>> {
        match &self.queue {
            SendQueueReach::Queues(shared) => {
                shared.send(payload, *parameters, destination.clone())
            }
            SendQueueReach::Ended(end) => Err(LayerEndedError::new(end.clone()).into()),
        }
    }

    /// Nothing fits once the layer ended.
    fn datagram_limits(&self) -> DatagramFrameLimits {
        match &self.queue {
            SendQueueReach::Queues(shared) => shared.limits(),
            SendQueueReach::Ended(_) => DatagramFrameLimits {
                guaranteed: 0,
                peer: 0,
            },
        }
    }
}

/// The reader of the datagrams a
/// [`LockedDatagramQueues`](super::LockedDatagramQueues) receives
/// (`LockedDatagramReader`): it holds the queues' shared state, so a receive
/// borrows no connection and may run on any thread. A clone reads the same
/// datagrams.
///
/// It receives through [`ReceiveItem`]. A wait that is dropped leaves its
/// waker with the reader until the reader is polled again, gets a datagram or
/// is dropped.
pub struct LockedDatagramReader<Lc, K, S: DatagramSide, H, E = NoEvents, D = AnyActiveLinkPath> {
    queue: ReceiveQueueReach<Lc, K, S, H, E, D>,
    /// The latest wait.
    waiting: Option<WakerRegistration>,
}

/// What a reader reaches.
enum ReceiveQueueReach<Lc, K, S: DatagramSide, H, E, D> {
    /// The queues' shared state.
    Queues(Arc<QueuesShare<Lc, K, S, H, E, D>>),
    /// The layer had ended when the reader was taken: what its queues left,
    /// if it had any.
    Ended {
        left: Option<SharedRemains<Arc<DatagramProgress>>>,
        end: LayerEnd<Lc>,
    },
}

impl<Lc, K, S: DatagramSide, H, E, D> LockedDatagramReader<Lc, K, S, H, E, D> {
    pub(super) fn new(shared: Arc<QueuesShare<Lc, K, S, H, E, D>>) -> Self {
        Self {
            queue: ReceiveQueueReach::Queues(shared),
            waiting: None,
        }
    }

    pub(super) fn ended(
        left: Option<SharedRemains<Arc<DatagramProgress>>>,
        end: LayerEnd<Lc>,
    ) -> Self {
        Self {
            queue: ReceiveQueueReach::Ended { left, end },
            waiting: None,
        }
    }
}

impl<Lc, K, S: DatagramSide, H, E, D> Clone for LockedDatagramReader<Lc, K, S, H, E, D> {
    fn clone(&self) -> Self {
        let queue = match &self.queue {
            ReceiveQueueReach::Queues(shared) => ReceiveQueueReach::Queues(Arc::clone(shared)),
            ReceiveQueueReach::Ended { left, end } => ReceiveQueueReach::Ended {
                left: left.clone(),
                end: end.clone(),
            },
        };
        Self {
            queue,
            waiting: None,
        }
    }
}

impl<Lc, K, S: DatagramSide, H, E, D> fmt::Debug for LockedDatagramReader<Lc, K, S, H, E, D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedDatagramReader")
            .finish_non_exhaustive()
    }
}

impl<Lc, K, S: DatagramSide, H, E, D> ConnectionCloseCause
    for LockedDatagramReader<Lc, K, S, H, E, D>
{
    type CloseCause = Lc;
}

impl<Lc, K, S, H, E, D> ReceiveQueueReach<Lc, K, S, H, E, D>
where
    K: IntentTicketWithdraw,
    S: DatagramSide,
    E: SharedEvents,
    D: SendDestination<Current = D>,
    H: SendIntentHandle<DatagramIntent<Urgency>, D, Outcome = K> + HoldWakes,
{
    /// The next datagram, or a wait kept in `registration` in place of the
    /// earlier one.
    fn poll_receive(
        &self,
        registration: &mut Option<WakerRegistration>,
        waker: &Waker,
    ) -> Poll<Result<DatagramItem<S::Metadata>, LayerEndedError<Lc>>> {
        match self {
            Self::Queues(shared) => {
                // dropped once the queues' lock is let go
                let earlier = registration.take();
                let polled = shared.poll_receive(registration, waker);
                drop(earlier);
                polled
            }
            Self::Ended { left, end } => Poll::Ready(
                left.as_ref()
                    .and_then(|left| left.pop_received(S::metadata))
                    .ok_or_else(|| LayerEndedError::new(end.clone())),
            ),
        }
    }
}

nitori_call::family_receiver!(impl [Lc, K, S: DatagramSide, H, E, D] for LockedDatagramReader<Lc, K, S, H, E, D>);

/// Nothing of it is pinned.
impl<Lc, K, S: DatagramSide, H, E, D> Unpin for LockedDatagramReader<Lc, K, S, H, E, D> {}

/// Each poll takes the queues' lock. The source ends with
/// [`LayerEndedError`], never with `None`.
impl<Lc, K, S, H, E, D> ReceiveItem for LockedDatagramReader<Lc, K, S, H, E, D>
where
    K: IntentTicketWithdraw,
    S: DatagramSide,
    E: SharedEvents,
    D: SendDestination<Current = D>,
    H: SendIntentHandle<DatagramIntent<Urgency>, D, Outcome = K> + HoldWakes,
{
    type Item = Bytes;
    type Metadata = S::Metadata;
    type Error = LayerEndedError<Lc>;

    fn poll_receive_item<'visit>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<DatagramItem<S::Metadata>>, Self::Error>>
    where
        Self: 'visit,
    {
        let this = host.get_pin_mut().get_mut();
        this.queue
            .poll_receive(&mut this.waiting, cx.waker())
            .map_ok(Some)
    }
}
