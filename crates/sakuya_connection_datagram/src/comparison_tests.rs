//! The two implementations of the datagram queues give the application and
//! the peer the same: one random sequence of operations runs on each, and
//! every step is compared.
//!
//! A sequence comes from a seed and from what the steps before gave, so both
//! meet the same operations until one answers differently. The steps are the
//! application's, through the handles the queues give, and the driver's; the
//! layer ends before any of them. What is compared of a step ([`Step`]) is
//! its result with the kind of its error, the wakers it woke, the bytes
//! written, and how many received datagrams were dropped so far. The intents
//! are not: the two publish them in different ways.

use alloc::{rc::Rc, sync::Arc};
use core::{
    cell::RefCell,
    fmt::Debug,
    future::Future,
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use nitori_call::Receiver;
use nitori_io::{ReceiveItem, prelude::*};
use std::{sync::Mutex, task::Wake};

use bytes::Bytes;
use sakuya_connection::{
    send_strategy::{
        SharedSendStrategy as _,
        ranked::{KeyIntentTicket, RankedSendPublisher},
    },
    v1::{
        application_handles::layer_call::LayerLender, events::NoEvents,
        send_planning::PlacedIntakeHandle,
    },
    write::{Last, NotLast, OpenPacket, PacketPosition},
};
use sakuya_stream_v1::{
    connection::{LayerEnd, LayerEndedError},
    send_options::{
        destination::{AnyActiveLinkPath, Unfulfilled},
        urgency::Urgency,
    },
};
use sakuya_test_support::network::SplitMix64;
use sakuya_var_int::VarInt;
use sakuya_wire::parts::In;
use sakuya_wire_datagram::MaxDatagramFrameSize;
use sakuya_wire_v1::{encryption_level::EncryptionLevel, frame::write::InFlightClass};

use crate::{
    DatagramEventSink, DatagramOverflow, DatagramQueueBounds, DatagramQueues, DatagramQueuesFacts,
    application::DatagramSend,
    locked::{
        LockedDatagramQueues, LockedDatagramQueuesConfig,
        tests::{Core, Publish, Ticket, frame, idle},
    },
    owned::{LentDatagramTicket, OwnedDatagramQueues, OwnedDatagramQueuesConfig},
    send::{
        DatagramKey, DatagramSettlement, DatagramState, DatagramSummary, DatagramTicket,
        WithdrawReport,
        tests::{SummaryWriter, TestSide, TestTypes, Written},
    },
    shared::DatagramLender,
};

type Owned = OwnedDatagramQueues<(), KeyIntentTicket, TestSide, NoEvents>;
type Locked = LockedDatagramQueues<(), Ticket, TestSide, Publish, NoEvents>;
type Publisher = RankedSendPublisher<TestTypes>;
/// The datagram intents are the first of the first part of the intents.
type Place = (In<0>, In<0>);

struct Layer<Q> {
    /// `None` once the layer ended.
    queues: Option<Q>,
    publisher: Publisher,
    /// The strategy the queues publish to, if they do so by themselves.
    _core: Option<Core>,
}

/// The entry to a layer, as a connection on one thread has it.
struct Entry<Q>(Rc<RefCell<Layer<Q>>>, LayerEnd<()>);

impl<Q> Clone for Entry<Q> {
    fn clone(&self) -> Self {
        Self(Rc::clone(&self.0), self.1.clone())
    }
}

impl<Q> LayerLender for Entry<Q> {
    type Set = Q;
    type Publisher = ();
    type CloseCause = ();

    fn with<R>(&self, op: impl FnOnce(&mut Q, &mut ()) -> R) -> Result<R, LayerEndedError<()>> {
        self.with_publisher(|queues, _| op(queues, &mut ()))
    }
}

impl<Q> DatagramLender for Entry<Q> {
    type Place = Place;
    type Destination = AnyActiveLinkPath;
    type IntentTicket = KeyIntentTicket;
    type DatagramPublisher<'p> = Publisher;

    fn with_publisher<R>(
        &self,
        op: impl FnOnce(&mut Q, &mut Publisher) -> R,
    ) -> Result<R, LayerEndedError<()>> {
        let layer = &mut *self.0.borrow_mut();
        match &mut layer.queues {
            Some(queues) => Ok(op(queues, &mut layer.publisher)),
            None => Err(LayerEndedError::new(self.1.clone())),
        }
    }
}

/// Queues that are compared, with their handles.
trait ComparedQueues: DatagramQueues<(), TestTypes, Metadata = ()> + 'static {
    type Writer: DatagramSend<
            CloseCause = (),
            Parameters = Urgency,
            Destination = AnyActiveLinkPath,
            Ticket: ComparedTicket,
        >;
    type Handed: Receiver<Family = Self::Handed>
        + ReceiveItem<Item = Bytes, Metadata = (), Error = LayerEndedError<()>>
        + Clone
        + Unpin
        + 'static;

    /// The queues, and the strategy they publish to by themselves, if they
    /// do.
    fn made(
        peer: MaxDatagramFrameSize,
        receive: DatagramQueueBounds,
        send: DatagramQueueBounds,
    ) -> (Self, Option<Core>);

    /// What sends and receives on the queues the layer of `entry` has.
    fn handles(&self, entry: &Entry<Self>) -> (Self::Writer, Self::Handed);

    /// The same, taken once the layer ended and left `left`.
    fn handles_after_end(entry: &Entry<Self>, left: &Self::Remains)
    -> (Self::Writer, Self::Handed);
}

/// What the steps do with the ticket of a datagram.
trait ComparedTicket: 'static {
    fn state(&self) -> DatagramState;
    fn settled(&mut self) -> impl Future<Output = DatagramSettlement>;
    fn withdraw(self) -> WithdrawReport;
}

macro_rules! compared {
    ($queues:ty, $config:ident, $publishing:expr) => {
        impl ComparedQueues for $queues {
            type Writer = <Self as DatagramQueues<(), TestTypes>>::Send<Entry<Self>>;
            type Handed = <Self as DatagramQueues<(), TestTypes>>::Reader<Entry<Self>>;

            fn made(
                peer: MaxDatagramFrameSize,
                receive: DatagramQueueBounds,
                send: DatagramQueueBounds,
            ) -> (Self, Option<Core>) {
                let (intake, core) = $publishing;
                let queues = <Self as DatagramQueues<(), TestTypes>>::new(
                    DatagramQueuesFacts { peer },
                    $config { receive, send },
                    DatagramEventSink::new::<In<0>>(NoEvents),
                    intake,
                );
                (queues, core)
            }

            fn handles(&self, entry: &Entry<Self>) -> (Self::Writer, Self::Handed) {
                (
                    <Self as DatagramQueues<(), TestTypes>>::datagram_send(self, entry),
                    <Self as DatagramQueues<(), TestTypes>>::datagram_reader(self, entry),
                )
            }

            fn handles_after_end(
                entry: &Entry<Self>,
                left: &Self::Remains,
            ) -> (Self::Writer, Self::Handed) {
                let end = &entry.1;
                (
                    <Self as DatagramQueues<(), TestTypes>>::datagram_send_after_end(
                        entry,
                        end.clone(),
                    ),
                    <Self as DatagramQueues<(), TestTypes>>::datagram_reader_after_end(
                        entry,
                        Some(left),
                        end.clone(),
                    ),
                )
            }
        }
    };
}

compared!(Owned, OwnedDatagramQueuesConfig, ((), None));
compared!(Locked, LockedDatagramQueuesConfig, {
    let mut core = Core::new();
    (PlacedIntakeHandle::new::<Place>(core.intake()), Some(core))
});

macro_rules! compared_ticket {
    ($ticket:ty) => {
        impl ComparedTicket for $ticket {
            fn state(&self) -> DatagramState {
                self.state()
            }

            fn settled(&mut self) -> impl Future<Output = DatagramSettlement> {
                self.settled()
            }

            fn withdraw(self) -> WithdrawReport {
                self.withdraw()
            }
        }
    };
}

compared_ticket!(LentDatagramTicket<Entry<Owned>>);
compared_ticket!(DatagramTicket<Ticket, AnyActiveLinkPath, Urgency>);

/// What is compared of one step.
#[derive(Debug, PartialEq, Eq)]
struct Step {
    /// What was done, and what it gave.
    text: String,
    /// The steps whose wakers it woke.
    woken: Vec<usize>,
    /// The received datagrams dropped so far, while the layer goes on.
    dropped: Option<u64>,
}

/// A waker that notes the step it was made in.
struct NotedWaker {
    step: usize,
    woken: Arc<Mutex<Vec<usize>>>,
}

impl Wake for NotedWaker {
    fn wake(self: Arc<Self>) {
        self.woken.lock().expect("not poisoned").push(self.step);
    }
}

type TicketOf<Q> = <<Q as ComparedQueues>::Writer as DatagramSend>::Ticket;

/// What an operation that waits gives.
enum Given<Q: ComparedQueues> {
    Received(Result<Bytes, LayerEndedError<()>>),
    Settled(DatagramSettlement, TicketOf<Q>),
}

type Wait<Q> = Pin<Box<dyn Future<Output = Given<Q>>>>;

/// The steps after the one the layer ends in.
const AFTER_END: usize = 20;

struct Run<Q: ComparedQueues> {
    random: SplitMix64,
    entry: Entry<Q>,
    left: Option<Q::Remains>,
    writer: Q::Writer,
    reader: Q::Handed,
    woken: Arc<Mutex<Vec<usize>>>,
    /// The operations that wait, each with the step it began in.
    waits: Vec<(usize, Wait<Q>)>,
    tickets: Vec<TicketOf<Q>>,
    /// The key the next datagram gets, and those of the datagrams before.
    next_key: DatagramKey,
    keys: Vec<DatagramKey>,
    in_flight: Vec<DatagramKey>,
    peer: u32,
    step: usize,
}

/// Run the steps of `seed` on queues of its own, whose layer ends in one of
/// the first `steps`.
fn run<Q: ComparedQueues>(seed: u64, steps: u64) -> Vec<Step> {
    let mut random = SplitMix64::new(seed);
    let ends_in = usize::try_from(random.below(steps)).expect("a few");
    let mut run = Run::<Q>::new(random);
    (0..=ends_in + AFTER_END)
        .map(|step| run.step(step, ends_in))
        .collect()
}

impl<Q: ComparedQueues> Run<Q> {
    fn new(mut random: SplitMix64) -> Self {
        let mut bounds = || DatagramQueueBounds {
            datagrams: NonZeroUsize::new([1, 3, 8][random.below(3) as usize]).expect("not zero"),
            bytes: [40, 100, 1000][random.below(3) as usize],
            overflow: if random.below(2) == 0 {
                DatagramOverflow::DropOldest
            } else {
                DatagramOverflow::RejectNew
            },
        };
        let (receive, send) = (bounds(), bounds());
        let end = if random.below(2) == 0 {
            LayerEnd::ZeroRttRejected
        } else {
            idle()
        };
        let peer = [0, 40, 1200][random.below(3) as usize];
        let (queues, core) = Q::made(size(peer), receive, send);
        let entry = Entry(
            Rc::new(RefCell::new(Layer {
                queues: None,
                publisher: Publisher::default(),
                _core: core,
            })),
            end,
        );
        let (writer, reader) = queues.handles(&entry);
        entry.0.borrow_mut().queues = Some(queues);
        Self {
            random,
            entry,
            left: None,
            writer,
            reader,
            woken: Arc::default(),
            waits: Vec::new(),
            tickets: Vec::new(),
            next_key: DatagramKey::FIRST,
            keys: Vec::new(),
            in_flight: Vec::new(),
            peer,
            step: 0,
        }
    }

    fn step(&mut self, step: usize, ends_in: usize) -> Step {
        self.step = step;
        let text = if step == ends_in {
            self.end()
        } else if step > ends_in || self.random.below(2) == 0 {
            self.application()
        } else {
            self.driver()
        };
        // which of those it woke is woken first is the executor's to use
        let mut woken = core::mem::take(&mut *self.woken.lock().expect("not poisoned"));
        woken.sort_unstable();
        let queues = &self.entry.0.borrow().queues;
        Step {
            text,
            woken,
            dropped: queues.as_ref().map(Q::dropped_datagrams),
        }
    }

    /// The place of one of `len` things, of which there is one at least.
    fn pick(&mut self, len: usize) -> usize {
        self.random.below(len as u64) as usize
    }

    // ---- the application's steps ----

    fn application(&mut self) -> String {
        match self.random.below(16) {
            0..4 => self.send(),
            4 => format!("limits: {:?}", self.writer.datagram_limits()),
            5..9 => {
                let mut reader = self.reader.clone();
                // a wait given up takes its reader, and the waker with it
                let wait = Box::pin(async move {
                    let received = reader.receive_item_unpin().await;
                    Given::Received(received.map(|item| item.expect("it never ends").value))
                });
                format!("recv: {}", self.poll(self.step, wait))
            }
            9 | 10 if !self.waits.is_empty() => {
                let place = self.pick(self.waits.len());
                let (begun, wait) = self.waits.remove(place);
                format!("poll the wait of {begun}: {}", self.poll(begun, wait))
            }
            11 if !self.waits.is_empty() => {
                let place = self.pick(self.waits.len());
                let (begun, wait) = self.waits.remove(place);
                drop(wait);
                format!("give up the wait of {begun}")
            }
            12 if self.random.below(4) == 0 => {
                (self.writer, self.reader) = match (&self.entry.0.borrow().queues, &self.left) {
                    (Some(queues), _) => queues.handles(&self.entry),
                    (None, Some(left)) => Q::handles_after_end(&self.entry, left),
                    (None, None) => unreachable!("the end leaves its remains"),
                };
                "take the handles again".into()
            }
            _ if !self.tickets.is_empty() => self.ticket(),
            _ => self.send(),
        }
    }

    fn send(&mut self) -> String {
        let len = self.random.below(60) as usize;
        let payload = Bytes::from(vec![self.step as u8; len]);
        let (urgency, destination) = (Urgency::default(), AnyActiveLinkPath);
        let (sent, result) = if self.random.below(4) == 0 {
            // the ticket is dropped at once
            let sent = self
                .writer
                .send_with(payload, &urgency, &destination)
                .map(drop);
            (sent.is_ok(), format!("send and drop {len}: {sent:?}"))
        } else {
            let sent = self.writer.send_with(payload, &urgency, &destination);
            let result = format!("send {len}: {:?}", sent.as_ref().map(ComparedTicket::state));
            let took = sent.is_ok();
            self.tickets.extend(sent);
            (took, result)
        };
        if sent {
            self.keys.push(self.next_key);
            self.next_key = self.next_key.next();
        }
        result
    }

    fn ticket(&mut self) -> String {
        let place = self.pick(self.tickets.len());
        match self.random.below(8) {
            0..3 => format!("state of {place}: {:?}", self.tickets[place].state()),
            3 | 4 => {
                let mut ticket = self.tickets.remove(place);
                let wait = Box::pin(async move {
                    let settlement = ticket.settled().await;
                    Given::Settled(settlement, ticket)
                });
                format!("settled {place}: {}", self.poll(self.step, wait))
            }
            5 => format!(
                "withdraw {place}: {:?}",
                self.tickets.remove(place).withdraw()
            ),
            _ => {
                drop(self.tickets.remove(place));
                format!("drop {place}")
            }
        }
    }

    /// Poll `wait`, which began in the step `begun`, and keep it while it
    /// waits.
    fn poll(&mut self, begun: usize, mut wait: Wait<Q>) -> String {
        let waker = Waker::from(Arc::new(NotedWaker {
            step: self.step,
            woken: Arc::clone(&self.woken),
        }));
        match wait.as_mut().poll(&mut Context::from_waker(&waker)) {
            Poll::Pending => {
                self.waits.push((begun, wait));
                "Pending".into()
            }
            Poll::Ready(Given::Received(received)) => format!("{received:?}"),
            Poll::Ready(Given::Settled(settlement, ticket)) => {
                self.tickets.push(ticket);
                format!("{settlement:?}")
            }
        }
    }

    // ---- the driver's steps ----

    fn drive<R>(&self, op: impl FnOnce(&mut Q, &mut Publisher) -> R) -> R {
        self.entry
            .with_publisher(op)
            .expect("the driver's steps come before the end")
    }

    /// The layer ends and takes the queues with it, but for what they leave.
    fn end(&mut self) -> String {
        let panicked = self.random.below(4) == 0;
        let end = self.entry.1.clone();
        let text = format!("the layer ends, panicked {panicked}: {end:?}");
        self.left = Some(self.drive(|queues, publisher| {
            if panicked {
                queues.driver_panicked(end);
            } else {
                queues.layer_ended(publisher, end);
            }
            queues.remains()
        }));
        let queues = self.entry.0.borrow_mut().queues.take();
        drop(queues);
        text
    }

    fn driver(&mut self) -> String {
        match self.random.below(16) {
            0..5 => {
                let data = vec![self.step as u8; self.random.below(50) as usize];
                self.drive(|queues, _| {
                    queues.on_datagram_frame(EncryptionLevel::OneRtt, frame(&data));
                });
                format!("receive {}", data.len())
            }
            5 => {
                // a server that accepts 0-RTT does not lower it
                self.peer += u32::try_from(self.random.below(100)).expect("below 100");
                let peer = size(self.peer);
                self.drive(|queues, _| queues.peer_transport_parameters_known(peer));
                format!("the peer takes {}", self.peer)
            }
            6..9 if !self.in_flight.is_empty() => {
                let place = self.pick(self.in_flight.len());
                let key = self.in_flight.remove(place);
                let lost = self.random.below(3) == 0;
                self.drive(|queues, _| {
                    if lost {
                        queues.on_frame_lost(DatagramSummary { key });
                    } else {
                        queues.on_frame_delivered(DatagramSummary { key });
                    }
                });
                format!("lost {lost}: {key:?}")
            }
            9 if !self.keys.is_empty() => {
                let place = self.pick(self.keys.len());
                let key = self.keys[place];
                let cause = if self.random.below(2) == 0 {
                    Unfulfilled::Rejected
                } else {
                    Unfulfilled::Ended
                };
                self.drive(|queues, publisher| {
                    queues.on_intent_unfulfilled::<_, _>(publisher, key, cause);
                });
                format!("unfulfilled {key:?}: {cause:?}")
            }
            _ if !self.keys.is_empty() => {
                // mostly one of the last, which may still wait
                let last = self.keys.len().min(4);
                let back = 1 + self.pick(last);
                let key = self.keys[self.keys.len() - back];
                if self.random.below(2) == 0 {
                    self.supply::<Last>(key)
                } else {
                    self.supply::<NotLast>(key)
                }
            }
            _ => "nothing to send".into(),
        }
    }

    fn supply<P: PacketPosition>(&mut self, key: DatagramKey) -> String {
        let room = 10 + self.random.below(80) as usize;
        let out = Rc::new(RefCell::new(Written::default()));
        self.drive(|queues, publisher| {
            let packet =
                OpenPacket::<_, InFlightClass, P>::new(SummaryWriter::new(room, &out), &());
            drop(queues.supply_datagram::<_, _, _, _, Place>(publisher, key, packet));
        });
        let written = out.take();
        if !written.summaries.is_empty() {
            self.in_flight.push(key);
        }
        format!("supply {key:?} with {room}: {:?}", written.bytes)
    }
}

fn size(value: u32) -> MaxDatagramFrameSize {
    MaxDatagramFrameSize::new(VarInt::from_u32(value))
}

/// How many sequences run, and the steps the layer ends in one of: a second
/// in a debug build.
const SEEDS: u64 = 3000;
const STEPS: u64 = 120;

#[test]
fn the_same_steps_give_the_same_on_both_queues() {
    let mut different = Vec::new();
    for seed in 0..SEEDS {
        let owned = run::<Owned>(seed, STEPS);
        let locked = run::<Locked>(seed, STEPS);
        if let Some(at) = owned
            .iter()
            .zip(&locked)
            .position(|(owned, locked)| owned != locked)
        {
            different.push((at, seed, owned, locked));
        }
    }
    let Some((at, seed, owned, locked)) = different.iter().min_by_key(|(at, ..)| *at) else {
        return;
    };
    let before: String = owned[..*at]
        .iter()
        .enumerate()
        .map(|(index, step)| format!("  {index}: {step:?}\n"))
        .collect();
    let others: String = different
        .iter()
        .map(|(at, seed, owned, locked)| {
            format!(
                "  seed {seed}: owned {:?}, locked {:?}\n",
                owned[*at], locked[*at]
            )
        })
        .collect();
    panic!(
        "{} of {SEEDS} seeds differ; the soonest, seed {seed}, after\n{before}at step {at}\n  \
         owned:  {:?}\n  locked: {:?}\nthe first difference of each:\n{others}",
        different.len(),
        owned[*at],
        locked[*at],
    );
}
