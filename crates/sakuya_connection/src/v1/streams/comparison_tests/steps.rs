//! The steps of a sequence, and what is compared of each.

use alloc::sync::Arc;
use core::{
    fmt::{Debug, Write as _},
    future::Future,
    num::NonZeroUsize,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};
use std::{sync::Mutex, task::Wake};

use bytes::{BufMut, Bytes};
use nitori_sync::{IntoShared, LocalShare};
use sakuya_stream_v1::{
    connection::{CloseReason, LayerEnd, LayerEndedError},
    send::{
        SendTerminalState,
        write::{WriteError, WriteReport},
    },
    send_options::{SendOptions, destination::AnyActiveLinkPath, urgency::Urgency},
};
use sakuya_var_int::VarIntField;
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode,
    encryption_level::EncryptionLevel,
    frame::{max_data::MaxDataFrame, max_streams::MaxStreamsFrame},
    role::Role,
    stream_id::Directionality,
    transport_parameters::integer::{
        InitialMaxData, InitialMaxStreamDataBidiLocal, InitialMaxStreamDataBidiRemote,
        InitialMaxStreamDataUni, InitialMaxStreamsBidi, InitialMaxStreamsUni,
    },
};

use super::{
    super::{
        CongestionScaledSendBufferLimit, FlowControlParameters, SendBufferLimit, StreamSetFacts,
        StreamSetFrameError,
        frame_release_tests::Intake,
        locked::tests::{Read, TestPublisher, publisher, written_through},
        send::{
            DataBlockedSummary, MaxDataSummary, MaxStreamDataSummary, MaxStreamsSummary,
            ResetStreamSummary, StopSendingSummary, StreamDataBlockedSummary, StreamIntentKey,
            StreamSetFrameSummary, StreamSummary,
        },
    },
    AbortReading as _, AccountedEnd as _, ApplicationStreams, CloseStream as _, ComparedReader,
    ComparedSet, ComparedWriter, IsReadingEnded as _, LayerLender as _, Lender, Lent,
    LocalFinalSize as _, Place, Random, Rc, RefCell, RemoteFinalSize as _, ResetReceived as _,
    ResetStream as _, SplitMix64, StopStream as _, StreamIdAccess as _, StreamWrite as _,
    StreamWriteLent as _,
    peer::{self, Peer, count, v},
    role,
};
use crate::v1::{
    ack::stream_data::{DeliveredFrame, JoinStreamData},
    application_handles::{
        layer_call::LayerCall,
        stream::{AllAcknowledgedError, StreamWriter},
    },
};

/// The steps after the one the layer ends in.
const AFTER_END: usize = 30;

type Sending<S> = <S as ApplicationStreams<Lender<S>, Place, role::Client>>::SendStream;
type Receiving<S> = <S as ApplicationStreams<Lender<S>, Place, role::Client>>::ReceiveStream;
type Writer<S> = <Sending<S> as IntoShared<LocalShare>>::Shared;
type Reader<S> = <Receiving<S> as IntoShared<LocalShare>>::Shared;

/// What is compared of one step.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Step {
    /// What was done, and what it gave.
    text: String,
    /// The steps whose wakers it woke.
    woken: Vec<usize>,
    /// The intents it published.
    published: Vec<String>,
}

/// How the frames one ACK acknowledges go back to the set.
#[derive(Clone, Copy)]
pub(super) enum Acknowledged {
    /// Each frame on its own.
    Apart,
    /// With the stream data that continues joined, as the driver does.
    Joined,
}

/// Run the steps of `seed` on a set of its own, whose layer ends in one of
/// the first `steps`. The number is of the frames joined to one before.
pub(super) fn run<S: ComparedSet>(
    seed: u64,
    steps: usize,
    acknowledged: Acknowledged,
) -> (Vec<Step>, usize) {
    let mut run = Run::<S>::new(seed, steps, acknowledged);
    let mut given = Vec::new();
    while given.len() < run.stop_at {
        given.push(run.step(given.len()));
    }
    (given, run.joined)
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

/// What an operation that waits gives.
#[allow(clippy::type_complexity)] // a writer and a reader
enum Given<S: ComparedSet> {
    Both(Result<(StreamWriter<Sending<S>>, Receiving<S>), LayerEndedError<()>>),
    Writer(Result<StreamWriter<Sending<S>>, LayerEndedError<()>>),
    Reader(Result<Receiving<S>, LayerEndedError<()>>),
    Acknowledged(Result<(), AllAcknowledgedError<()>>),
}

type Wait<S> = Pin<Box<dyn Future<Output = Given<S>>>>;

struct Run<S: ComparedSet> {
    random: Random,
    lender: Lender<S>,
    intake: Intake,
    peer: Peer,
    woken: Arc<Mutex<Vec<usize>>>,
    /// The operations that wait, each with the step it began in.
    waits: Vec<(usize, Wait<S>)>,
    writers: Vec<Writer<S>>,
    readers: Vec<Reader<S>>,
    in_flight: Vec<StreamSetFrameSummary>,
    acknowledged: Acknowledged,
    joined: usize,
    /// The intents taken in the middle of a step.
    published: Vec<StreamIntentKey>,
    /// The connection limit the peer sent last.
    send_credit: u32,
    /// The step the layer ends in, if it does not before.
    ends_in: usize,
    ended: bool,
    /// How many steps there are.
    stop_at: usize,
    step: usize,
}

impl<S: ComparedSet> Run<S> {
    fn new(seed: u64, steps: usize, acknowledged: Acknowledged) -> Self {
        let mut random = Random(SplitMix64::new(seed));
        let receive_credit = [150, 100_000][random.below(2) as usize];
        let send_credit = [30, 120, 1000][random.below(3) as usize];
        let limit = match random.below(4) {
            0 => SendBufferLimit::Unbounded,
            1 => SendBufferLimit::Fixed(some(50)),
            2 => SendBufferLimit::CongestionScaled(
                CongestionScaledSendBufferLimit::new(some(1), some(20), some(200))
                    .expect("the floor is below the ceiling"),
            ),
            _ => SendBufferLimit::default(),
        };
        let facts = StreamSetFacts {
            role: Role::Client,
            granted_to_peer: FlowControlParameters {
                initial_max_data: InitialMaxData::new(v(receive_credit)),
                initial_max_stream_data_bidi_local: InitialMaxStreamDataBidiLocal::new(v(
                    peer::OPENED_HERE,
                )),
                initial_max_stream_data_bidi_remote: InitialMaxStreamDataBidiRemote::new(v(
                    peer::OPENED_BY_PEER,
                )),
                initial_max_stream_data_uni: InitialMaxStreamDataUni::new(v(peer::UNIDIRECTIONAL)),
                initial_max_streams_bidi: InitialMaxStreamsBidi::new(count(peer::STREAMS)),
                initial_max_streams_uni: InitialMaxStreamsUni::new(count(peer::STREAMS)),
            },
            granted_by_peer: FlowControlParameters {
                initial_max_data: InitialMaxData::new(v(send_credit)),
                initial_max_stream_data_bidi_local: InitialMaxStreamDataBidiLocal::new(v(50)),
                initial_max_stream_data_bidi_remote: InitialMaxStreamDataBidiRemote::new(v(40)),
                initial_max_stream_data_uni: InitialMaxStreamDataUni::new(v(30)),
                initial_max_streams_bidi: InitialMaxStreamsBidi::new(count(2)),
                initial_max_streams_uni: InitialMaxStreamsUni::new(count(1)),
            },
            peer_reset_support: false,
        };
        let intake = Intake::default();
        let lent = Lent {
            set: S::made(facts, limit, &intake),
            publish: publisher(),
            end: None,
        };
        let ends_in = random.pick(steps);
        Self {
            random,
            lender: Lender(Rc::new(RefCell::new(lent))),
            intake,
            peer: Peer::new(receive_credit),
            woken: Arc::default(),
            waits: Vec::new(),
            writers: Vec::new(),
            readers: Vec::new(),
            in_flight: Vec::new(),
            acknowledged,
            joined: 0,
            published: Vec::new(),
            send_credit,
            ends_in,
            ended: false,
            stop_at: ends_in + 1 + AFTER_END,
            step: 0,
        }
    }

    fn step(&mut self, step: usize) -> Step {
        self.step = step;
        let text = if step >= self.ends_in && !self.ended {
            self.end()
        } else if self.ended || self.random.one_in(2) {
            self.application()
        } else {
            self.driver()
        };
        // which of those it woke is woken first is the executor's to use
        let mut woken = core::mem::take(&mut *self.woken.lock().expect("not poisoned"));
        woken.sort_unstable();
        let mut published = core::mem::take(&mut self.published);
        {
            let publish = &mut self.lender.0.borrow_mut().publish;
            published.extend(S::published(publish, &self.intake));
        }
        let mut published: Vec<_> = published.iter().map(|key| format!("{key:?}")).collect();
        published.sort_unstable();
        Step {
            text,
            woken,
            published,
        }
    }

    // ---- the application's steps ----

    fn application(&mut self) -> String {
        match self.random.below(24) {
            4 => self.try_open(),
            5 | 6 if !self.waits.is_empty() => self.poll_again(),
            7 if !self.waits.is_empty() => self.give_up_wait(),
            8..17 if !self.writers.is_empty() => self.write(),
            17.. if !self.readers.is_empty() => self.read(),
            _ => self.begin(),
        }
    }

    /// Begin to open or accept a stream.
    fn begin(&mut self) -> String {
        let lender = self.lender.clone();
        let (name, wait): (_, Wait<S>) = match self.random.below(4) {
            0 => {
                let call = LayerCall::new(lender, S::open_bi());
                ("open_bi", Box::pin(async { Given::Both(call.await) }))
            }
            1 => {
                let call = LayerCall::new(lender, S::open_uni());
                ("open_uni", Box::pin(async { Given::Writer(call.await) }))
            }
            2 => {
                let call = LayerCall::new(lender, S::accept_bi());
                ("accept_bi", Box::pin(async { Given::Both(call.await) }))
            }
            _ => {
                let call = LayerCall::new(lender, S::accept_uni());
                ("accept_uni", Box::pin(async { Given::Reader(call.await) }))
            }
        };
        format!("{name}: {}", self.poll(self.step, wait))
    }

    /// Poll `wait`, which began in the step `begun`, and keep it while it
    /// waits.
    fn poll(&mut self, begun: usize, mut wait: Wait<S>) -> String {
        let waker = self.waker();
        let Poll::Ready(given) = wait.as_mut().poll(&mut Context::from_waker(&waker)) else {
            self.waits.push((begun, wait));
            return "Pending".into();
        };
        match given {
            Given::Both(Ok((writer, reader))) => {
                let writer = self.keep_writer(writer);
                format!("{writer}, {}", self.keep_reader(reader))
            }
            Given::Writer(Ok(writer)) => self.keep_writer(writer),
            Given::Reader(Ok(reader)) => self.keep_reader(reader),
            Given::Both(Err(ended)) | Given::Writer(Err(ended)) | Given::Reader(Err(ended)) => {
                format!("{ended:?}")
            }
            // the sets may differ here, as the module says
            Given::Acknowledged(_) if self.ended => "all acknowledged, or the end".into(),
            Given::Acknowledged(result) => format!("{result:?}"),
        }
    }

    fn keep_writer(&mut self, writer: StreamWriter<Sending<S>>) -> String {
        let writer = writer.share.into_shared();
        let stream = writer.stream_id();
        if stream.initiator() == sakuya_wire_v1::stream_id::Initiator::Client {
            self.peer.opened(stream);
        }
        self.writers.push(writer);
        format!("writer of {stream:?}")
    }

    fn keep_reader(&mut self, reader: Receiving<S>) -> String {
        let reader = reader.into_shared();
        let stream = reader.stream_id();
        self.readers.push(reader);
        format!("reader of {stream:?}")
    }

    fn try_open(&mut self) -> String {
        let lender = self.lender.clone();
        if self.random.one_in(2) {
            let opened = lender.with(|set, publish| S::try_open_bi(set, publish, &lender));
            match opened {
                Ok(Ok((writer, reader))) => {
                    let writer = self.keep_writer(writer);
                    format!("try_open_bi: {writer}, {}", self.keep_reader(reader))
                }
                Ok(Err(error)) => format!("try_open_bi: {error:?}"),
                Err(ended) => format!("try_open_bi: {ended:?}"),
            }
        } else {
            let opened = lender.with(|set, publish| S::try_open_uni(set, publish, &lender));
            match opened {
                Ok(Ok(writer)) => format!("try_open_uni: {}", self.keep_writer(writer)),
                Ok(Err(error)) => format!("try_open_uni: {error:?}"),
                Err(ended) => format!("try_open_uni: {ended:?}"),
            }
        }
    }

    fn poll_again(&mut self) -> String {
        let place = self.random.pick(self.waits.len());
        let (begun, wait) = self.waits.remove(place);
        format!("poll the wait of {begun}: {}", self.poll(begun, wait))
    }

    fn give_up_wait(&mut self) -> String {
        let place = self.random.pick(self.waits.len());
        let (begun, wait) = self.waits.remove(place);
        drop(wait);
        format!("give up the wait of {begun}")
    }

    fn write(&mut self) -> String {
        let place = self.random.pick(self.writers.len());
        let waker = self.waker();
        let cx = &mut Context::from_waker(&waker);
        let (code, len) = (self.code(), self.random.below(40) as usize);
        let writer = &mut self.writers[place];
        let mut text = format!("{:?} ", writer.stream_id());
        match self.random.below(19) {
            16.. => {
                let writes: Vec<_> = (0..1 + self.random.below(4))
                    .map(|_| (self.random.one_in(3), self.random.below(40) as usize))
                    .collect();
                // another handle may write, close or reset the stream after the
                // first write
                let mut other = (writer.clone(), self.random.below(8));
                let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
                let mut view = writer.write_view(&options);
                for (at, (lend, len)) in writes.into_iter().enumerate() {
                    if lend {
                        let written =
                            Writer::<S>::poll_write_lent(&mut view, cx, some(len + 1), |lent| {
                                let granted = lent.granted().get();
                                lent.buffer().put_bytes(3, granted);
                                Ok::<_, ()>(granted)
                            });
                        note(&mut text, "lend in a view", (len, written));
                    } else {
                        let mut input = Bytes::from(vec![4; len]);
                        let written = Writer::<S>::poll_write(&mut view, cx, &mut input);
                        note(&mut text, "write in a view", (len, written));
                    }
                    // taken at once: the strategy's publisher forgets an
                    // intent that is withdrawn before it is taken
                    {
                        let publish = &mut self.lender.0.borrow_mut().publish;
                        self.published.extend(S::published(publish, &self.intake));
                    }
                    let (other, does) = &mut other;
                    match (at, *does) {
                        (0, 0) => note(&mut text, "close beside it", other.close()),
                        (0, 1) => note(&mut text, "reset beside it", other.reset(code)),
                        (0, 2 | 3) => {
                            let mut input = Bytes::from(vec![5; 3]);
                            let written = write_once(other, cx, &mut input);
                            note(&mut text, "write beside it", written);
                        }
                        _ => {}
                    }
                }
            }
            0..6 => {
                // a long one is taken without a copy
                let long = self.random.one_in(4);
                let len = if long { 1025 + len } else { len };
                let mut input = Bytes::from(vec![1; len]);
                let written = write_once(writer, cx, &mut input);
                note(&mut text, "write", (len, written));
            }
            6 | 7 => {
                let wanted = some(len + 1);
                let put = self.random.below(4) > 0;
                // another handle may close the stream in the meantime
                let mut other = self.random.one_in(4).then(|| writer.clone());
                let mut closed = None;
                let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
                let written = Writer::<S>::poll_write_lent(
                    &mut writer.write_view(&options),
                    cx,
                    wanted,
                    |lent| {
                        closed = other.as_mut().map(|other| other.close());
                        if put {
                            let granted = lent.granted().get();
                            lent.buffer().put_bytes(1, granted);
                            Ok(granted)
                        } else {
                            Err(())
                        }
                    },
                );
                note(&mut text, "write_lent", (wanted, written, closed));
            }
            8 | 9 => note(&mut text, "close", writer.close()),
            10 if self.random.one_in(2) => note(&mut text, "reset", writer.reset(code)),
            10 | 11 => {
                let flushed = pin!(writer.flush()).poll(cx);
                note(&mut text, "flush", flushed);
            }
            12 if self.random.one_in(2) => {
                note(&mut text, "final size", writer.poll_final_size(cx));
            }
            12 | 13 => {
                let mut writer = writer.clone();
                let wait =
                    Box::pin(async move { Given::Acknowledged(writer.all_acknowledged().await) });
                let polled = self.poll(self.step, wait);
                note(&mut text, "all_acknowledged", polled);
            }
            14 => {
                drop(self.writers.remove(place));
                text += "drop the writer";
            }
            _ => {
                let writer = writer.clone();
                self.writers.push(writer);
                text += "clone the writer";
            }
        }
        text
    }

    fn read(&mut self) -> String {
        let place = self.random.pick(self.readers.len());
        let waker = self.waker();
        let cx = &mut Context::from_waker(&waker);
        let (code, len) = (self.code(), 1 + self.random.below(40) as usize);
        let reader = &mut self.readers[place];
        let mut text = format!("{:?} ", reader.stream_id());
        match self.random.below(17) {
            14 => {
                let answer = reader.poll_final_size(cx, None);
                if let Poll::Ready(Ok(known)) = answer {
                    // wait for the next change
                    let next = reader.poll_final_size(cx, Some(known));
                    note(&mut text, "final size after", (known, next));
                } else {
                    note(&mut text, "peer's final size", answer);
                }
            }
            15 => {
                let offset = v(self.random.below(80));
                let beyond = reader.poll_accounted_beyond(cx, offset);
                note(&mut text, "accounted beyond", (offset, beyond));
            }
            16 => note(&mut text, "accounted end", reader.accounted_end()),
            0..7 => {
                let mut into = Vec::new().limit(len);
                let read = read_into(reader, cx, &mut into);
                note(&mut text, "read", (len, read, into.into_inner()));
                // has a small read reported
                let mut no_room: &mut [u8] = &mut [];
                let read = read_into(reader, cx, &mut no_room);
                note(&mut text, "nothing", read);
            }
            7 => note(&mut text, "stop", reader.stop(code)),
            8 if self.random.one_in(2) => {
                reader.abort_reading(code);
                text += "abort reading";
            }
            8 | 9 => note(&mut text, "is_reading_ended", reader.is_reading_ended()),
            10 | 11 => note(&mut text, "reset received", reader.poll_reset_received(cx)),
            12 => {
                drop(self.readers.remove(place));
                text += "drop the reader";
            }
            _ => {
                let reader = reader.clone();
                self.readers.push(reader);
                text += "clone the reader";
            }
        }
        text
    }

    // ---- the driver's steps ----

    fn drive<R>(&self, op: impl FnOnce(&mut S, &mut TestPublisher) -> R) -> R {
        let lent = &mut *self.lender.0.borrow_mut();
        op(&mut lent.set, &mut lent.publish)
    }

    fn end(&mut self) -> String {
        self.ended = true;
        self.stop_at = self.step + 1 + AFTER_END;
        let end = if self.random.one_in(2) {
            LayerEnd::ZeroRttRejected
        } else {
            LayerEnd::ConnectionClosed(CloseReason::IdleTimeout)
        };
        let panicked = self.random.one_in(4);
        self.drive(|set, publish| {
            if panicked {
                set.driver_panicked(end.clone());
            } else {
                set.layer_ended(publish, end.clone());
            }
        });
        let text = format!("the layer ends, panicked {panicked}: {end:?}");
        self.lender.0.borrow_mut().end = Some(end);
        text
    }

    fn driver(&mut self) -> String {
        match self.random.below(25) {
            0..7 => {
                let frame = self.peer.data(&mut self.random);
                let text = format!(
                    "{:?} data {}+{}, fin {}",
                    frame.stream_id().get(),
                    frame.data_offset().get(),
                    frame.data().len(),
                    frame.fin()
                );
                let taken = self.drive(|set, publish| {
                    set.on_stream_frame(publish, EncryptionLevel::OneRtt, frame)
                });
                self.taken(text, taken)
            }
            7 if self.random.one_in(2) => {
                let frame = self.peer.reset(&mut self.random);
                let taken = self.drive(|set, publish| set.on_reset_stream(publish, frame));
                self.taken(format!("{frame:?}"), taken)
            }
            8 if self.random.one_in(2) => {
                let frame = self.peer.stop(&mut self.random);
                let taken = self.drive(|set, publish| set.on_stop_sending(publish, frame));
                self.taken(format!("{frame:?}"), taken)
            }
            9 | 10 => {
                // now and then one that came late, below the last
                let more = self.random.below(60);
                self.send_credit = (self.send_credit + more).saturating_sub(20);
                let frame = MaxDataFrame::new(VarIntField::shortest(v(self.send_credit)));
                let taken = self.drive(|set, publish| set.on_max_data(publish, frame));
                self.taken(format!("{frame:?}"), taken)
            }
            11 | 12 => {
                let frame = self.peer.max_stream_data(&mut self.random);
                let taken = self.drive(|set, publish| set.on_max_stream_data(publish, frame));
                self.taken(format!("{frame:?}"), taken)
            }
            13 => {
                let limit = VarIntField::shortest(count(1 + self.random.below(6)));
                let frame = MaxStreamsFrame::new(self.directionality(), limit);
                let taken = self.drive(|set, publish| set.on_max_streams(publish, frame));
                self.taken(format!("{frame:?}"), taken)
            }
            14 => {
                let window = self.random.below(300) as usize;
                self.drive(|set, _| set.update_congestion_window(window));
                format!("the congestion window is {window}")
            }
            15 => {
                let frame = self.peer.data_blocked(&mut self.random);
                let taken = self.drive(|set, publish| set.on_data_blocked(publish, frame));
                self.taken(format!("{frame:?}"), taken)
            }
            16..21 => self.supply(),
            _ => {
                if self.in_flight.is_empty() {
                    return self.supply();
                }
                let place = self.random.pick(self.in_flight.len());
                if self.random.one_in(4) {
                    let summary = self.in_flight[place];
                    // the packet may still be acknowledged, late
                    if self.random.one_in(2) {
                        self.in_flight.remove(place);
                    }
                    self.drive(|set, publish| set.on_frame_lost(publish, summary));
                    return format!("lost: {summary:?}");
                }
                let end = place + 1 + self.random.pick(self.in_flight.len() - place);
                let frames: Vec<_> = self.in_flight.drain(place..end).collect();
                self.acknowledge(&frames);
                format!("acknowledged: {frames:?}")
            }
        }
    }

    /// One ACK acknowledges `frames`.
    fn acknowledge(&mut self, frames: &[StreamSetFrameSummary]) {
        let summaries = match self.acknowledged {
            Acknowledged::Apart => frames.to_vec(),
            Acknowledged::Joined => JoinStreamData::new(
                frames.iter().copied(),
                |summary| DeliveredFrame::from(*summary),
                StreamSetFrameSummary::Stream,
            )
            .collect(),
        };
        self.joined += frames.len() - summaries.len();
        self.drive(|set, publish| {
            for summary in summaries {
                set.on_frame_delivered(publish, summary);
            }
        });
    }

    /// A frame the set does not take closes the connection.
    fn taken<R: Debug>(
        &mut self,
        mut text: String,
        taken: Result<(), StreamSetFrameError<R>>,
    ) -> String {
        note(&mut text, "", &taken);
        if taken.is_err() {
            text += &self.end();
        }
        text
    }

    /// Have the set write one of its frames into a packet.
    fn supply(&mut self) -> String {
        let random = &mut self.random;
        let key = match random.below(16) {
            0..8 => StreamIntentKey::Stream(self.peer.receivable(random)),
            8 => StreamIntentKey::ResetStream(self.peer.receivable(random)),
            9 => StreamIntentKey::StreamDataBlocked(self.peer.receivable(random)),
            10 => StreamIntentKey::StopSending(self.peer.any(random)),
            11 => StreamIntentKey::MaxStreamData(self.peer.any(random)),
            12 => StreamIntentKey::MaxData,
            13 => StreamIntentKey::DataBlocked,
            14 => StreamIntentKey::MaxStreams(self.directionality()),
            _ => StreamIntentKey::StreamsBlocked(self.directionality()),
        };
        if matches!(key, StreamIntentKey::Stream(_)) && self.random.one_in(2) {
            // one packet after another with little room carries on the data
            return (0..5).map(|_| self.supply_packet(key, 12)).collect();
        }
        let room = 20 + self.random.below(60) as usize;
        self.supply_packet(key, room)
    }

    /// Have the set write its frames of `key` into a packet with `room`.
    fn supply_packet(&mut self, key: StreamIntentKey, room: usize) -> String {
        let last = self.random.one_in(2);
        let frames = self.drive(|set, publish| written_through(set, publish, key, room, last));
        let text = format!("supply {key:?} with {room}, last {last}: {frames:?}");
        for frame in frames {
            self.sent(key, frame);
        }
        text
    }

    /// The peer reads `frame`, whose packet is in flight.
    fn sent(&mut self, key: StreamIntentKey, frame: Read) {
        self.in_flight.push(match (key, frame) {
            (
                _,
                Read::Stream {
                    stream,
                    offset,
                    len,
                    fin,
                },
            ) => StreamSetFrameSummary::Stream(StreamSummary {
                stream_id: stream,
                offset,
                len,
                fin,
            }),
            (_, Read::ResetStream { stream, final_size }) => {
                StreamSetFrameSummary::ResetStream(ResetStreamSummary {
                    stream_id: stream,
                    final_size,
                    reliable_size: v(0),
                    acknowledged_state: SendTerminalState::ResetRecvd,
                })
            }
            (_, Read::DataBlocked { limit }) => {
                StreamSetFrameSummary::DataBlocked(DataBlockedSummary {
                    maximum_data: limit,
                })
            }
            (_, Read::StreamDataBlocked { stream, limit }) => {
                StreamSetFrameSummary::StreamDataBlocked(StreamDataBlockedSummary {
                    stream_id: stream,
                    maximum_stream_data: limit,
                })
            }
            (_, Read::MaxStreamData { stream, limit }) => {
                self.peer.stream_limit(stream, limit);
                StreamSetFrameSummary::MaxStreamData(MaxStreamDataSummary {
                    stream_id: stream,
                    maximum_stream_data: limit,
                })
            }
            (
                _,
                Read::MaxStreams {
                    directionality,
                    limit,
                },
            ) => {
                self.peer.streams_limit(directionality, limit);
                StreamSetFrameSummary::MaxStreams(MaxStreamsSummary {
                    directionality,
                    maximum_streams: limit,
                })
            }
            (_, Read::MaxData { limit }) => {
                self.peer.connection_limit(limit);
                StreamSetFrameSummary::MaxData(MaxDataSummary {
                    maximum_data: limit,
                })
            }
            (StreamIntentKey::StopSending(stream_id), Read::Other) => {
                StreamSetFrameSummary::StopSending(StopSendingSummary {
                    stream_id,
                    application_error_code: ApplicationErrorCode::new(v(0)),
                })
            }
            (_, Read::Other) => return,
        });
    }

    fn directionality(&mut self) -> Directionality {
        if self.random.one_in(2) {
            Directionality::Bidirectional
        } else {
            Directionality::Unidirectional
        }
    }

    fn code(&mut self) -> ApplicationErrorCode {
        ApplicationErrorCode::new(v(10 + self.random.below(3)))
    }

    fn waker(&self) -> Waker {
        Waker::from(Arc::new(NotedWaker {
            step: self.step,
            woken: Arc::clone(&self.woken),
        }))
    }
}

/// Write from `input` through a view of its own, the one write of a poll.
#[allow(clippy::type_complexity)] // the write's result
fn write_once<W: ComparedWriter>(
    writer: &mut W,
    cx: &mut Context<'_>,
    input: &mut Bytes,
) -> Poll<Result<WriteReport, WriteError<W::WriteLimitReason, W::CloseCause>>> {
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    W::poll_write(&mut writer.write_view(&options), cx, input)
}

/// Read into `into` through a view of `reader`; how many bytes came.
fn read_into<R: ComparedReader>(
    reader: &mut R,
    cx: &mut Context<'_>,
    into: &mut impl BufMut,
) -> Poll<Result<Option<NonZeroUsize>, <R as nitori_io::Read>::Error>> {
    let view = pin!(nitori_call::Receiver::view(Pin::new(reader)));
    <R as nitori_io::Read>::poll_read(view, cx, into)
        .map_ok(|segment| segment.map(|segment| segment.count))
}

/// Add what `what` gave to `text`.
fn note(text: &mut String, what: &str, gave: impl Debug) {
    write!(text, "{what}: {gave:?}").expect("a String takes all");
}

fn some(value: usize) -> NonZeroUsize {
    NonZeroUsize::new(value).expect("not zero")
}
