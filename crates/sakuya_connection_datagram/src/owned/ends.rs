//! The application's handles of the datagrams of [`OwnedDatagramQueues`]:
//! each keeps the entry to the layer and borrows it once for each operation.
//!
//! What is read once the layer ended is shared with the queues from the
//! start, so the reader and the tickets keep a share of it, and need the
//! layer only while it runs.

use core::{
    fmt,
    future::{Future, poll_fn},
    marker::PhantomData,
    pin::Pin,
    task::{Context, Poll, Waker},
};

use bytes::Bytes;
use nitori_io::ReceiveItem;
use nitori_sync::{IntoShared, IsExclusive, LocalShare, SendShare, SyncShare};
use sakuya_connection::v1::{
    application_handles::{capabilities::ConnectionCloseCause, layer_call::LayerLender},
    events::SharedEvents,
};
use sakuya_stream_v1::{
    connection::LayerEndedError,
    send_options::{destination::SendDestination, urgency::Urgency},
    waker_registration::WakerRegistration,
};

use super::{OwnedDatagramQueues, placed};
use crate::{
    DatagramItem, DatagramSide,
    application::{DatagramFrameLimits, DatagramSend, SendDatagramError},
    remains::SharedRemains,
    send::{
        DatagramKey, DatagramSettlement, DatagramState, GONE, SettledWakes, WithdrawReport,
        holder::{ArcCounted, Exclusive, RcCounted, TicketHolder},
        settlement_after_end, withdraw_report_after_end,
    },
    shared::DatagramLender,
};

/// What a writer sends through on [`OwnedDatagramQueues`]
/// (`LentDatagramSend`): the entry `A` to their layer. Dropping it means
/// nothing to the protocol. A clone sends to the same queue.
#[derive(Clone)]
pub struct LentDatagramSend<A> {
    lender: A,
}

impl<A> LentDatagramSend<A> {
    pub(super) fn new(lender: A) -> Self {
        Self { lender }
    }
}

impl<A> fmt::Debug for LentDatagramSend<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LentDatagramSend").finish_non_exhaustive()
    }
}

impl<A: LayerLender> ConnectionCloseCause for LentDatagramSend<A> {
    type CloseCause = A::CloseCause;
}

/// Datagrams use an urgency and the send strategy's destination; each send
/// borrows the layer once. Who waited for a datagram dropped to make room is
/// woken once the layer is let go.
impl<A, Lc, K, S, E, D> DatagramSend for LentDatagramSend<A>
where
    A: DatagramLender<
            Set = OwnedDatagramQueues<Lc, K, S, E, D>,
            CloseCause = Lc,
            IntentTicket = K,
            Destination = D,
        >,
    S: DatagramSide,
    E: SharedEvents,
    D: SendDestination<Current = D> + Clone,
{
    type Parameters = Urgency;
    type Destination = D;
    type Ticket = LentDatagramTicket<A>;

    fn send_with(
        &self,
        payload: Bytes,
        parameters: &Urgency,
        destination: &D,
    ) -> Result<LentDatagramTicket<A>, SendDatagramError<Lc>> {
        let mut wakes = SettledWakes::default();
        // Return the ticket from the loan so `lend_queues` drops an
        // undelivered ticket after releasing the host lock and before
        // resuming any unwind from post-publication notification.
        let lender = self.lender.clone();
        self.lender.with_publisher(|queues, publish| {
            queues
                .send_through(
                    &mut placed::<_, A::Place>(publish),
                    payload,
                    *parameters,
                    destination.clone(),
                    &mut wakes,
                )
                .map(|key| LentDatagramTicket {
                    lender,
                    key,
                    left: queues.left.clone(),
                    holder: Some(Exclusive::default()),
                    give_back,
                })
        })?
    }

    fn datagram_limits(&self) -> Result<Option<DatagramFrameLimits>, LayerEndedError<Lc>> {
        self.lender.with(|queues, _| queues.limits_now())?
    }
}

/// The reader of the datagrams [`OwnedDatagramQueues`] receive
/// (`LentDatagramReader`), of what the side `S` reads: each poll of a receive
/// borrows the layer once through the entry `A`. A clone reads the same
/// datagrams.
///
/// The entry says how far it goes: one in an [`Rc`](alloc::rc::Rc) stays on
/// its thread, and so does the reader.
///
/// It receives through [`ReceiveItem`]. A wait that is dropped leaves its
/// waker with the reader until the reader is polled again, gets a datagram or
/// is dropped.
pub struct LentDatagramReader<A, S> {
    lender: A,
    /// What the queues leave, shared with them from the start; `None` when
    /// the layer ended without any.
    left: Option<SharedRemains<DatagramState>>,
    /// The latest wait.
    waiting: Option<WakerRegistration>,
    side: PhantomData<fn() -> S>,
}

impl<A, S> LentDatagramReader<A, S> {
    pub(super) fn new(lender: A, left: Option<SharedRemains<DatagramState>>) -> Self {
        Self {
            lender,
            left,
            waiting: None,
            side: PhantomData,
        }
    }
}

impl<A, Lc, K, S, E, D> LentDatagramReader<A, S>
where
    A: LayerLender<Set = OwnedDatagramQueues<Lc, K, S, E, D>, CloseCause = Lc>,
    S: DatagramSide,
    E: SharedEvents,
{
    /// The next datagram, or a wait kept in `registration` in place of the
    /// earlier one.
    fn poll_receive(
        lender: &A,
        left: Option<&SharedRemains<DatagramState>>,
        registration: &mut Option<WakerRegistration>,
        waker: &Waker,
    ) -> Poll<Result<DatagramItem<S::Metadata>, LayerEndedError<Lc>>> {
        // dropped once the layer is let go
        let earlier = registration.take();
        let mut task = Some(waker.clone());
        let polled = lender.with(|queues, _| queues.poll_receive_now(registration, &mut task));
        drop(earlier);
        polled.unwrap_or_else(|ended| {
            let unread = left.and_then(|left| left.pop_received(S::metadata));
            Poll::Ready(unread.ok_or(ended))
        })
    }
}

impl<A: Clone, S> Clone for LentDatagramReader<A, S> {
    fn clone(&self) -> Self {
        Self::new(self.lender.clone(), self.left.clone())
    }
}

impl<A, S> fmt::Debug for LentDatagramReader<A, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LentDatagramReader").finish_non_exhaustive()
    }
}

impl<A: LayerLender, S> ConnectionCloseCause for LentDatagramReader<A, S> {
    type CloseCause = A::CloseCause;
}

nitori_call::family_receiver!(impl [A, S] for LentDatagramReader<A, S>);

/// Nothing of it is pinned.
impl<A, S> Unpin for LentDatagramReader<A, S> {}

/// Once the layer ended, what the queues left is read first; the source ends
/// with [`LayerEndedError`] then, never with `None`.
impl<A, Lc, K, S, E, D> ReceiveItem for LentDatagramReader<A, S>
where
    A: LayerLender<Set = OwnedDatagramQueues<Lc, K, S, E, D>, CloseCause = Lc>,
    S: DatagramSide,
    E: SharedEvents,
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
        Self::poll_receive(
            &this.lender,
            this.left.as_ref(),
            &mut this.waiting,
            cx.waker(),
        )
        .map_ok(Some)
    }
}

/// The ticket of one datagram sent on [`OwnedDatagramQueues`]
/// (`LentDatagramTicket`): it tells where the datagram stands and waits for
/// it to be settled, as a [`DatagramTicket`](crate::send::DatagramTicket)
/// does. It names the datagram by its key, and each operation, and each poll
/// of a wait, borrows the layer once through the entry `A`; once the layer
/// ended, it reads what the queues left.
///
/// `H` is how the ticket is held: alone, until [`IntoShared`] makes one that
/// can be cloned. Dropping it withdraws nothing: the datagram is still sent,
/// and once the last holder drops its ticket the queues keep nothing for one.
/// Only a ticket held alone withdraws the datagram
/// ([`withdraw`](Self::withdraw)).
///
/// # Never drop the last ticket while the connection is borrowed
///
/// Dropping the last ticket of a datagram borrows the layer, as withdrawing it
/// does. Where the connection is borrowed already, that panics with a
/// `RefCell` and never returns with a `Mutex`
/// ([`layer_call`](sakuya_connection::v1::application_handles::layer_call)).
pub struct LentDatagramTicket<A, H: TicketHolder = Exclusive> {
    lender: A,
    pub(super) key: DatagramKey,
    /// What the queues leave, shared with them from the start.
    left: SharedRemains<DatagramState>,
    /// `None` only once it was let go or moved on.
    holder: Option<H>,
    give_back: fn(&A, &SharedRemains<DatagramState>, DatagramKey),
}

/// Give the datagram of `key` back without withdrawing it.
fn give_back<A, Lc, K, S, E, D>(lender: &A, left: &SharedRemains<DatagramState>, key: DatagramKey)
where
    A: LayerLender<Set = OwnedDatagramQueues<Lc, K, S, E, D>, CloseCause = Lc>,
    S: DatagramSide,
    E: SharedEvents,
{
    if lender
        .with(|queues, _| queues.release_held_now(key))
        .is_err()
    {
        left.take_ticket(key);
    }
}

/// Give the datagram of `key` back and withdraw it: what that reports.
fn withdraw<A, Lc, K, S, E, D>(
    lender: &A,
    left: &SharedRemains<DatagramState>,
    key: DatagramKey,
) -> WithdrawReport
where
    A: DatagramLender<
            Set = OwnedDatagramQueues<Lc, K, S, E, D>,
            CloseCause = Lc,
            IntentTicket = K,
            Destination = D,
        >,
    S: DatagramSide,
    E: SharedEvents,
{
    let mut wakes = SettledWakes::default();
    lender
        .with_publisher(|queues, publish| {
            queues.withdraw_held_through(&mut placed::<_, A::Place>(publish), key, &mut wakes)
        })
        .unwrap_or_else(|_| {
            left.take_ticket(key)
                .map_or(WithdrawReport::Withdrawn, withdraw_report_after_end)
        })
}

impl<A: Clone> LentDatagramTicket<A> {
    /// The same ticket, held as `H` says.
    fn held_by<H: TicketHolder + From<Exclusive>>(mut self) -> LentDatagramTicket<A, H> {
        LentDatagramTicket {
            lender: self.lender.clone(),
            key: self.key,
            left: self.left.clone(),
            holder: self.holder.take().map(H::from),
            give_back: self.give_back,
        }
    }
}

/// The copies stay on one thread.
impl<A: Clone> IntoShared<LocalShare> for LentDatagramTicket<A> {
    type Shared = LentDatagramTicket<A, RcCounted>;

    fn into_shared(self) -> Self::Shared {
        self.held_by()
    }
}

/// Each copy has its own clone of the entry, so the entry need not be [`Sync`].
impl<A: Clone + Send> IntoShared<SendShare> for LentDatagramTicket<A> {
    type Shared = LentDatagramTicket<A, ArcCounted>;

    fn into_shared(self) -> Self::Shared {
        self.held_by()
    }
}

impl<A: Clone + Send + Sync> IntoShared<SyncShare> for LentDatagramTicket<A> {
    type Shared = LentDatagramTicket<A, ArcCounted>;

    fn into_shared(self) -> Self::Shared {
        self.held_by()
    }
}

/// A clone is a ticket of the same datagram.
impl<A: Clone, H: TicketHolder + Clone> Clone for LentDatagramTicket<A, H> {
    fn clone(&self) -> Self {
        Self {
            lender: self.lender.clone(),
            key: self.key,
            left: self.left.clone(),
            holder: self.holder.clone(),
            give_back: self.give_back,
        }
    }
}

impl<A, H: TicketHolder> IsExclusive for LentDatagramTicket<A, H> {
    fn is_exclusive(&self) -> bool {
        self.holder.as_ref().is_some_and(H::is_exclusive)
    }
}

impl<A, H: TicketHolder> fmt::Debug for LentDatagramTicket<A, H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LentDatagramTicket")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

/// The last holder gives the datagram back when it drops its ticket; it is
/// still sent.
impl<A, H: TicketHolder> Drop for LentDatagramTicket<A, H> {
    fn drop(&mut self) {
        if self.holder.take().is_some_and(H::let_go) {
            (self.give_back)(&self.lender, &self.left, self.key);
        }
    }
}

impl<A, Lc, K, S, E, D> LentDatagramTicket<A>
where
    A: DatagramLender<
            Set = OwnedDatagramQueues<Lc, K, S, E, D>,
            CloseCause = Lc,
            IntentTicket = K,
            Destination = D,
        >,
    S: DatagramSide,
    E: SharedEvents,
{
    /// Withdraw the datagram, as
    /// [`DatagramTicket::withdraw`](crate::send::DatagramTicket::withdraw)
    /// does; once the layer ended, what withdrawing would have reported then.
    /// Only a ticket held alone withdraws.
    pub fn withdraw(mut self) -> WithdrawReport {
        self.holder = None;
        withdraw(&self.lender, &self.left, self.key)
    }
}

impl<A, Lc, K, S, E, D, H> LentDatagramTicket<A, H>
where
    A: DatagramLender<
            Set = OwnedDatagramQueues<Lc, K, S, E, D>,
            CloseCause = Lc,
            IntentTicket = K,
            Destination = D,
        >,
    S: DatagramSide,
    E: SharedEvents,
    H: TicketHolder,
{
    /// Where the datagram stands now: one that waits may wait as too large
    /// for now ([`DatagramState::WaitingTooLarge`]); once the layer ended, as
    /// its queues left it.
    pub fn state(&self) -> DatagramState {
        self.lender
            .with_publisher(|queues, publish| {
                queues.held_state(self.key, |ticket| {
                    sakuya_connection::send_strategy::IntentTicketChanges::waits_too_large(
                        &*publish, ticket,
                    )
                })
            })
            .unwrap_or_else(|_| self.state_after_end())
    }

    /// Done once the datagram was acknowledged, declared lost, or withdrawn
    /// without its holder asking, as
    /// [`DatagramTicket::settled`](crate::send::DatagramTicket::settled)
    /// is; a datagram that waits as too large for now goes on waiting. Once
    /// the layer ended, as its queues left it. Dropping the future withdraws
    /// the wait: nothing keeps the task's waker.
    ///
    /// Each call registers an independent wait, even on the same ticket.
    pub fn settled(&self) -> impl Future<Output = DatagramSettlement> + '_ {
        let mut registration = None;
        poll_fn(move |cx| {
            // dropped once the layer is let go
            let earlier = registration.take();
            let mut task = Some(cx.waker().clone());
            let polled = self
                .lender
                .with(|queues, _| queues.poll_held_settled(self.key, &mut registration, &mut task));
            drop(earlier);
            polled.unwrap_or_else(|_| Poll::Ready(settlement_after_end(self.state_after_end())))
        })
    }

    fn state_after_end(&self) -> DatagramState {
        self.left
            .ticket(self.key)
            .unwrap_or(DatagramState::Withdrawn(GONE))
    }
}
