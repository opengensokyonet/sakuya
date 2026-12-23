//! A credential belongs to one activation, even when another connection or
//! the successor of a rejected early layer issues the very same key.

use std::{
    collections::BTreeMap,
    marker::PhantomData,
    mem,
    sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak},
    task::{Context, Poll, Waker},
};

use bytes::Bytes;
use sakuya_connection::v1::send_planning::{
    HostSendStrategyTypes, StrategyDestinationOf, StrategyPublisherFor, StrategyPublisherOf,
};
use sakuya_stream_v1::send_options::urgency::Urgency;

use crate::{
    DatagramLayerRemains, DatagramQueues,
    application::SendDatagramError,
    send::{
        DatagramIntent, DatagramKey, DatagramSettlement, DatagramState, DatagramTicketCredential,
        DatagramWithdrawCause, WithdrawReport, settlement_after_end, withdraw_report_after_end,
    },
};

struct Finished {
    state: DatagramState,
    settlement: DatagramSettlement,
    withdrawal: WithdrawReport,
}

enum Return {
    Withdraw(DatagramTicketCredential),
    Release(DatagramTicketCredential),
}

#[derive(Default)]
struct Returns {
    pending: Vec<Return>,
    task: Option<Waker>,
}

fn lock(returns: &Mutex<Returns>) -> MutexGuard<'_, Returns> {
    returns.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A unique ticket for a datagram sent through [DatagramAccess].
///
/// Drop requests withdrawal at the owner's next synchronization. A frame
/// already written cannot be withdrawn. Call [Self::release] to leave the
/// datagram queued instead. Neither operation reenters the connection.
#[must_use = "dropping the ticket requests withdrawal of an unsent datagram"]
pub struct SelectedDatagramTicket {
    credential: Option<DatagramTicketCredential>,
    returns: Weak<Mutex<Returns>>,
    finished: Arc<OnceLock<Finished>>,
}

impl std::fmt::Debug for SelectedDatagramTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SelectedDatagramTicket")
            .field("finished_state", &self.finished_state())
            .finish_non_exhaustive()
    }
}

impl SelectedDatagramTicket {
    fn post(&mut self, action: impl FnOnce(DatagramTicketCredential) -> Return) {
        let Some(held) = self.credential.take() else {
            return;
        };
        let Some(returns) = self.returns.upgrade() else {
            return;
        };
        let task = {
            let mut state = lock(&returns);
            state.pending.push(action(held));
            state.task.take()
        };
        if let Some(task) = task {
            task.wake();
        }
    }

    /// Give up tracking without withdrawing the datagram.
    pub fn release(mut self) {
        self.post(Return::Release);
    }

    /// The last state once the owner has processed this layer's end.
    /// While active use [DatagramAccess::state] for live information.
    pub fn finished_state(&self) -> Option<DatagramState> {
        Some(self.finished.get()?.state)
    }

    /// The settlement after layer teardown, including a rejected early layer.
    pub fn finished_settlement(&self) -> Option<DatagramSettlement> {
        Some(self.finished.get()?.settlement)
    }

    /// Consume a finished ticket without borrowing the replacement layer.
    ///
    /// # Errors
    ///
    /// Returns this ticket unchanged while the owner still has it.
    pub fn withdraw_finished(self) -> Result<WithdrawReport, Self> {
        match self.finished.get() {
            Some(result) => Ok(result.withdrawal),
            None => Err(self),
        }
    }
}

impl Drop for SelectedDatagramTicket {
    fn drop(&mut self) {
        self.post(Return::Withdraw);
    }
}

// Only the owner edits the index. Dropping a ticket can only post a return.
// Its weak reference keeps neither the activation nor the driver's task alive.
#[derive(Default)]
pub(super) struct Tickets {
    holders: BTreeMap<DatagramKey, Weak<OnceLock<Finished>>>,
    channel: Channel,
}

enum Channel {
    Idle(Option<Waker>),
    Open(Arc<Mutex<Returns>>),
}

impl Default for Channel {
    fn default() -> Self {
        Self::Idle(None)
    }
}

impl Tickets {
    pub(super) fn register(&mut self, waker: &Waker) {
        match &mut self.channel {
            Channel::Idle(slot) => *slot = Some(waker.clone()),
            Channel::Open(returns) => {
                let next = waker.clone();
                let previous = lock(returns).task.replace(next);
                drop(previous);
            }
        }
    }

    fn issue(&mut self, key: DatagramKey) -> SelectedDatagramTicket {
        let returns = match &mut self.channel {
            Channel::Idle(task) => {
                let returns = Arc::new(Mutex::new(Returns {
                    task: task.take(),
                    ..Returns::default()
                }));
                let weak = Arc::downgrade(&returns);
                self.channel = Channel::Open(returns);
                weak
            }
            Channel::Open(returns) => Arc::downgrade(returns),
        };
        let finished = Arc::new(OnceLock::new());
        self.holders.insert(key, Arc::downgrade(&finished));
        SelectedDatagramTicket {
            credential: Some(DatagramTicketCredential::new(key)),
            returns,
            finished,
        }
    }

    fn owns(&self, ticket: &SelectedDatagramTicket) -> bool {
        matches!(&self.channel, Channel::Open(returns)
            if Weak::ptr_eq(&ticket.returns, &Arc::downgrade(returns)))
    }

    pub(super) fn drain(&mut self, mut apply: impl FnMut(&DatagramTicketCredential, bool)) {
        let Channel::Open(returns) = &self.channel else {
            return;
        };
        let pending = mem::take(&mut lock(returns).pending);
        for action in pending {
            let (held, withdraw) = match action {
                Return::Withdraw(held) => (held, true),
                Return::Release(held) => (held, false),
            };
            self.holders.remove(&held.key());
            apply(&held, withdraw);
        }
    }

    pub(super) fn finish(&mut self, remains: &mut impl DatagramLayerRemains) {
        // Disconnect before touching application records. A racing return is
        // already covered by its key here, even if the ticket is gone now.
        self.channel = Channel::default();
        for (key, holder) in mem::take(&mut self.holders) {
            let state = remains
                .ticket_state(key)
                .unwrap_or(DatagramState::Withdrawn(DatagramWithdrawCause::LayerEnded));
            let settlement = remains
                .ticket_settlement(key)
                .unwrap_or_else(|| settlement_after_end(state));
            let withdrawal = remains
                .take_ticket(key)
                .unwrap_or_else(|| withdraw_report_after_end(state));
            if let Some(finished) = holder.upgrade() {
                let _ = finished.set(Finished {
                    state,
                    settlement,
                    withdrawal,
                });
            }
        }
    }
}

/// A short loan of the actual selected queues and their publisher. No
/// credential can be detached from a ticket or lent to a different layer.
pub struct DatagramAccess<'a, Q, Lc, I: HostSendStrategyTypes, Idx> {
    queues: &'a mut Q,
    publisher: &'a mut StrategyPublisherOf<I>,
    tickets: &'a mut Tickets,
    types: PhantomData<fn(Lc, Idx)>,
}

impl<'a, Q, Lc, I, Idx> DatagramAccess<'a, Q, Lc, I, Idx>
where
    I: HostSendStrategyTypes,
    Q: DatagramQueues<Lc, I>,
    StrategyPublisherOf<I>:
        StrategyPublisherFor<DatagramIntent<Urgency>, Idx, StrategyDestinationOf<I>>,
{
    pub(super) fn new(
        queues: &'a mut Q,
        publisher: &'a mut StrategyPublisherOf<I>,
        tickets: &'a mut Tickets,
    ) -> Self {
        Self {
            queues,
            publisher,
            tickets,
            types: PhantomData,
        }
    }

    pub(super) fn with_queues<O>(
        self,
        op: impl FnOnce(&mut Q, &mut StrategyPublisherOf<I>) -> O,
    ) -> O {
        op(self.queues, self.publisher)
    }

    /// Send with the selected queues, retaining the credential only on success.
    ///
    /// # Errors
    ///
    /// Returns the queue's refusal without creating a ticket.
    pub fn send_with(
        &mut self,
        payload: Bytes,
        parameters: &Urgency,
        destination: &StrategyDestinationOf<I>,
    ) -> Result<SelectedDatagramTicket, SendDatagramError<Lc>> {
        let key =
            self.queues
                .send_held::<Idx, _, _>(self.publisher, payload, parameters, destination)?;
        Ok(self.tickets.issue(key))
    }

    /// Send a datagram whose outcome no one asks for: as
    /// [`send_with`](Self::send_with) with the ticket released at once, in
    /// one operation that makes no ticket.
    ///
    /// # Errors
    ///
    /// Returns the queue's refusal; nothing is taken then.
    pub fn send_and_release(
        &mut self,
        payload: Bytes,
        parameters: &Urgency,
        destination: &StrategyDestinationOf<I>,
    ) -> Result<(), SendDatagramError<Lc>> {
        self.queues
            .send_and_release::<Idx, _, _>(self.publisher, payload, parameters, destination)
    }

    /// Read the live state. A ticket of a different activation returns None.
    pub fn state(&self, ticket: &SelectedDatagramTicket) -> Option<DatagramState> {
        if !self.tickets.owns(ticket) {
            return None;
        }
        Some(
            self.queues
                .ticket_state::<_, _>(self.publisher, ticket.credential.as_ref()?),
        )
    }

    /// Poll the actual queue's settlement, including late acknowledgments.
    /// Returns None for a foreign ticket. Reborrow for every poll.
    pub fn poll_settled(
        &mut self,
        ticket: &SelectedDatagramTicket,
        cx: &mut Context<'_>,
    ) -> Option<Poll<DatagramSettlement>> {
        if !self.tickets.owns(ticket) {
            return None;
        }
        Some(
            self.queues
                .poll_ticket_settled(ticket.credential.as_ref()?, cx),
        )
    }

    /// Give the credential back immediately and withdraw an unsent datagram.
    ///
    /// # Errors
    ///
    /// Returns a foreign ticket unchanged for use with its own layer.
    pub fn withdraw(
        &mut self,
        mut ticket: SelectedDatagramTicket,
    ) -> Result<WithdrawReport, SelectedDatagramTicket> {
        if !self.tickets.owns(&ticket) {
            return Err(ticket);
        }
        let Some(held) = ticket.credential.take() else {
            return Err(ticket);
        };
        self.tickets.holders.remove(&held.key());
        Ok(self
            .queues
            .withdraw_held::<Idx, _, _>(self.publisher, &held))
    }
}
