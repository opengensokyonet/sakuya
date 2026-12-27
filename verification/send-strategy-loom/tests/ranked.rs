//! A sending call and an application's thread on one ranked strategy.
use std::{
    cell::Cell,
    rc::Rc,
    task::{Context, Poll},
};

use bytes::BytesMut;
use loom::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};
use sakuya_connection::{
    send_strategy::{
        DatagramFillPlan, DatagramLimits, DriverContent, FrameSourceCursor, FrameSourceSet,
        IntentTicketResize, IntentTicketWithdraw, LinkPathRoleKind, LinkPathSendPlanner,
        MinimumLengths, Observe, PacketOverheads, PlanChange, PlannedDatagram, PlannedPacket,
        SendIntent, SendIntentHandle, SendIntentIntake, SendStrategy, SendStrategyTypes,
        SharedSendStrategy,
        ranked::{
            CellIntentTicket, RankedIntent, RankedLinkPathSendPlanner, RankedSendIntake,
            RankedSendPublisher, RankedSendStrategy, SendPriority, SendRank,
        },
    },
    write::{ClassOfSource, NotLast, OpenPacket, PacketWriting, Supplied},
};
use sakuya_recovery_v1::send_journals::PacketSendAttempt;
use sakuya_stream_v1::send_options::destination::AnyActiveLinkPath;
use sakuya_wire::parts::{In, Sum1};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::write::{DelimitedFrame, FlightClass, FrameProperties, InFlightClass},
    packet_number::PacketNumber,
};

/// How many frames a datagram takes.
const FRAMES: usize = 2;

/// The room a datagram has for frames beside the overhead.
const ROOM: usize = 100;
const OVERHEAD: usize = 30;

/// Limits that leave [`ROOM`] and make no stream wait.
const LIMITS: DatagramLimits = DatagramLimits {
    link_ceiling: Some(1500),
    peer_max_udp_payload: 65527,
    pmtu_conclusion: 1200,
    anti_amplification_credit: Some((OVERHEAD + ROOM) as u64),
    congestion_window_left: 12_000,
    path_challenge_window_left: 12_000,
    nothing_in_flight: false,
    pacing_allowance: usize::MAX,
    pacing_release_pending: false,
    probe_permits: 0,
    probe_timeout_backoff: 0,
};

/// The window leaves [`ROOM`], less than a datagram: a stream that could write
/// more waits for another to open the datagram.
const SHORT_WINDOW: DatagramLimits = DatagramLimits {
    anti_amplification_credit: None,
    congestion_window_left: OVERHEAD + ROOM,
    ..LIMITS
};

/// The data of a stream to send.
#[derive(Debug, Clone, Copy)]
struct Stream {
    id: usize,
    min: usize,
    /// How many bytes it could write.
    ready_len: usize,
}

fn lengths(min: usize) -> MinimumLengths {
    MinimumLengths {
        with_length: min,
        as_last: min,
    }
}

impl SendIntent for Stream {
    type SourceKey = usize;
    type Class = InFlightClass;

    fn source_key(&self) -> usize {
        self.id
    }

    fn min_lengths(&self) -> MinimumLengths {
        lengths(self.min)
    }
}

impl RankedIntent for Stream {
    fn rank(&self) -> SendRank {
        SendRank {
            priority: SendPriority::ApplicationData,
            holds_place: false,
        }
    }

    fn is_stream(&self) -> bool {
        true
    }

    fn ready_len(&self) -> usize {
        self.ready_len
    }

    fn stays_after_writing(&self) -> bool {
        true
    }
}

type Intents = Sum1<Sum1<Stream>>;

fn inner(intent: &Intents) -> &Stream {
    match intent {
        Sum1::V0(Sum1::V0(intent)) => intent,
        Sum1::V0(Sum1::Next(never)) => match *never {},
        Sum1::Next(never) => match *never {},
    }
}

/// The packets of application data carry the streams.
enum Data {}

impl FrameSourceSet for Data {
    type Intents = Intents;
    type Item<'a> = usize;

    fn item(intent: &Intents) -> Option<usize> {
        Some(inner(intent).id)
    }
}

enum Types {}

impl SendStrategyTypes for Types {
    type SendIntents = Intents;
    type FrameSourceId = usize;
    type LinkPathIdentifier = u8;
    type CloseCause = ();
    type InitialFrameSources = Data;
    type HandshakeFrameSources = Data;
    type ZeroRttFrameSources = Data;
    type OneRttFrameSources = Data;
    type ProbeFrameSources = Data;
    type SettlingFrameSources = Data;

    fn frame_source(intent: &Intents) -> usize {
        inner(intent).id
    }

    fn min_lengths(intent: &Intents) -> MinimumLengths {
        inner(intent).min_lengths()
    }

    fn flight_class(_: &Intents) -> FlightClass {
        FlightClass::InFlight
    }
}

type Handle = <RankedSendIntake<Types> as SendIntentIntake<AnyActiveLinkPath>>::Handle<
    Stream,
    (In<0>, In<0>),
>;

/// Counts the wakes, as loom's threads see them.
struct Wakes(AtomicUsize);

impl std::task::Wake for Wakes {
    fn wake(self: std::sync::Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// The frame source of a stream with one frame to send, and its state, under
/// one lock as a stream set's.
#[derive(Default)]
struct Source {
    ticket: Option<CellIntentTicket<()>>,
    written: bool,
    reset: bool,
}

type Sources = Arc<Vec<Mutex<Source>>>;

fn publish(handle: &Handle, sources: &Sources, stream: Stream) {
    let mut source = sources[stream.id].lock().unwrap();
    source.ticket = Some(handle.publish_to(stream, AnyActiveLinkPath));
}

fn reset(sources: &Sources, id: usize) {
    let mut source = sources[id].lock().unwrap();
    source.reset = true;
    if let Some(ticket) = source.ticket.take() {
        let _ = ticket.withdraw();
    }
}

/// A packet writer with room for [`FRAMES`] frames.
struct Writer {
    buffer: BytesMut,
    frames: Rc<Cell<usize>>,
}

impl PacketWriting for Writer {
    type Attempt = NoAttempt;
    type FillToken = ();

    fn room(&self, _: FlightClass) -> usize {
        ROOM
    }

    fn buffer(&mut self) -> &mut BytesMut {
        &mut self.buffer
    }

    fn buffer_len(&self) -> usize {
        self.buffer.len()
    }

    fn frame_written(&mut self, (): (), _: bool, _: bool, _: bool) {
        self.frames.set(self.frames.get() + 1);
    }

    fn close(&mut self) {}

    fn conclude(&mut self, _: bool) {}
}

enum NoAttempt {}

impl PacketSendAttempt for NoAttempt {
    type Summary = ();
    type Sealed = ();

    fn packet_number(&self) -> PacketNumber {
        match *self {}
    }

    fn record_frame(&mut self, (): (), _: bool, _: bool) {
        match *self {}
    }

    fn seal(self, _: usize, _: bool, _: sakuya_link::EcnMarking) -> Option<()> {
        match self {}
    }
}

#[derive(Debug)]
struct Frame;

impl FrameProperties for Frame {
    type Class = InFlightClass;
    const ACK_ELICITING: bool = true;
}

impl DelimitedFrame for Frame {
    fn encoded_len(&self) -> usize {
        1
    }

    fn write_to(self, buffer: &mut BytesMut) {
        buffer.extend_from_slice(&[0]);
    }
}

/// The sending call of a connection with one link path.
struct Sending {
    core: RankedSendStrategy<Types>,
    planner: RankedLinkPathSendPlanner<Types>,
    published: RankedSendPublisher<Types>,
    sources: Sources,
    wakes: std::sync::Arc<Wakes>,
    seen: usize,
}

impl Sending {
    /// A sending call with `streams` to send, of which it knows already.
    fn new(streams: usize) -> (Self, Handle) {
        let mut core = RankedSendStrategy::new();
        let _ = core.send_keys_available(EncryptionLevel::OneRtt);
        let mut planner = core.add_link_path(1, LinkPathRoleKind::Active);
        // the anti-amplification limit, not the window, makes the room small
        let _ = planner.observe(LIMITS);
        let _ = planner.observe(PacketOverheads {
            one_rtt: Some(OVERHEAD),
            ..PacketOverheads::default()
        });
        let handle = core.intake().handle::<Stream, _>();
        let sending = Self {
            core,
            planner,
            published: RankedSendPublisher::default(),
            sources: Arc::new((0..streams).map(|_| Mutex::default()).collect()),
            wakes: std::sync::Arc::new(Wakes(AtomicUsize::new(0))),
            seen: 0,
        };
        (sending, handle)
    }

    /// Send until nothing goes and nothing woke the call.
    fn send(&mut self) {
        loop {
            while self.fill() {}
            if !self.woken() {
                return;
            }
        }
    }

    /// Whether the call was woken since this was last asked.
    fn woken(&mut self) -> bool {
        let wakes = self.wakes.0.load(Ordering::SeqCst);
        std::mem::replace(&mut self.seen, wakes) != wakes
    }

    /// Plan and fill a datagram: whether anything was written.
    fn fill(&mut self) -> bool {
        let driver = DriverContent::new();
        let waker = std::task::Waker::from(std::sync::Arc::clone(&self.wakes));
        let Poll::Ready(PlannedDatagram::Fill(mut plan)) = self.planner.poll_plan(
            &mut self.core,
            &mut self.published,
            &driver,
            &mut Context::from_waker(&waker),
        ) else {
            return false;
        };
        let frames = Rc::new(Cell::new(0));
        let mut open = OpenPacket::<_, ClassOfSource, NotLast>::new(
            Writer {
                buffer: BytesMut::new(),
                frames: Rc::clone(&frames),
            },
            &(),
        );
        while let Some(packet) = plan.next_packet() {
            let PlannedPacket::OneRtt(mut cursor) = packet else {
                panic!("only 1-RTT packets are planned")
            };
            while let Some(item) = FrameSourceCursor::<Data>::next(&mut cursor) {
                if frames.get() == FRAMES {
                    drop(item);
                    cursor.pass_over(0);
                    continue;
                }
                let supplied = item.supply(open, |id, open| {
                    let mut open = open.into_source_class::<InFlightClass>(&());
                    let mut source = self.sources[id].lock().unwrap();
                    // taken once the stream was written or reset
                    if let Some(ticket) = source.ticket.take() {
                        assert!(!source.written && !source.reset);
                        open.write_frame(Frame, ()).unwrap();
                        source.written = true;
                        let _ = ticket.withdraw();
                    }
                    Supplied::Open(open).into_class_of_source(&())
                });
                let Supplied::Open(packet) = supplied else {
                    panic!("a packet in a position other than the last stays open")
                };
                open = packet;
            }
        }
        drop(plan);
        open.conclude(&(), false);
        frames.get() > 0
    }

    fn written(&self) -> Vec<bool> {
        self.sources
            .iter()
            .map(|source| source.lock().unwrap().written)
            .collect()
    }
}

/// Three streams wait; `application` runs beside the sending call, which then
/// goes on with what woke it. What each stream wrote.
fn beside(
    streams: usize,
    mins: &[usize],
    application: impl FnOnce(&Handle, &Sources) + Send + 'static,
) -> Vec<bool> {
    let (mut sending, handle) = Sending::new(streams);
    for (id, &min) in mins.iter().enumerate() {
        publish(
            &handle,
            &sending.sources,
            Stream {
                id,
                min,
                ready_len: 0,
            },
        );
    }
    let sources = Arc::clone(&sending.sources);
    let application = thread::spawn(move || application(&handle, &sources));
    sending.send();
    application.join().unwrap();
    // it waits, and sends again only if something woke it
    if sending.woken() {
        sending.send();
    }
    sending.written()
}

fn model(check: impl Fn() + Send + Sync + 'static) {
    let mut model = loom::model::Builder::new();
    model.preemption_bound = Some(4);
    model.max_branches = 10_000;
    model.check(check);
}

#[test]
fn a_reset_leaves_the_other_streams_written() {
    model(|| {
        let written = beside(4, &[10; 4], |_, sources| reset(sources, 2));
        assert!(written[0] && written[1] && written[3], "{written:?}");
    });
}

#[test]
fn a_stream_opened_meanwhile_is_written() {
    model(|| {
        let written = beside(4, &[10; 3], |handle, sources| {
            publish(
                handle,
                sources,
                Stream {
                    id: 3,
                    min: 10,
                    ready_len: 0,
                },
            );
        });
        assert_eq!(written, [true; 4]);
    });
}

/// The resets may leave a datagram that was planned with nothing to write:
/// the call then waits without planning again.
#[test]
fn a_stream_opened_after_all_others_were_reset_is_written() {
    model(|| {
        let written = beside(4, &[10; 3], |handle, sources| {
            for id in 0..3 {
                reset(sources, id);
            }
            publish(
                handle,
                sources,
                Stream {
                    id: 3,
                    min: 10,
                    ready_len: 0,
                },
            );
        });
        assert!(written[3], "{written:?}");
    });
}

#[test]
fn a_stream_that_comes_to_fit_is_written() {
    model(|| {
        let written = beside(4, &[10, ROOM + 1, 10, 10], |_, sources| {
            let mut source = sources[1].lock().unwrap();
            if let Some(ticket) = &mut source.ticket {
                ticket.resize(lengths(10));
            }
        });
        assert_eq!(written, [true; 4]);
    });
}

/// The window holds back streams with much to write; `application` runs
/// beside the sending call, which goes on only with what woke it. Then the
/// window opens, and tells the call if it has to plan. What each stream wrote
/// before and after that.
fn held_back(
    streams: usize,
    ready_lens: &[usize],
    application: impl FnOnce(&Handle, &Sources) + Send + 'static,
) -> [Vec<bool>; 2] {
    let (mut sending, handle) = Sending::new(streams);
    let _ = sending.planner.observe(SHORT_WINDOW);
    for (id, &ready_len) in ready_lens.iter().enumerate() {
        let stream = Stream {
            id,
            min: 10,
            ready_len,
        };
        publish(&handle, &sending.sources, stream);
    }
    let sources = Arc::clone(&sending.sources);
    let application = thread::spawn(move || application(&handle, &sources));
    sending.send();
    application.join().unwrap();
    if sending.woken() {
        sending.send();
    }
    let before = sending.written();
    if sending.planner.observe(LIMITS) == PlanChange::Possible {
        sending.send();
    }
    [before, sending.written()]
}

/// A stream that could open the datagram gets more to write while the call
/// plans, and may wait then too: the window lets it go all the same.
#[test]
fn a_stream_that_comes_to_wait_for_the_window_is_written_once_it_opens() {
    model(|| {
        let [_, after] = held_back(3, &[10, 10, 10], |_, sources| {
            for source in &sources[..] {
                if let Some(ticket) = &mut source.lock().unwrap().ticket {
                    ticket.set_ready_len(10 * ROOM);
                }
            }
        });
        assert_eq!(after, [true; 3]);
    });
}

/// One with little to write opens the datagram for those the window holds
/// back.
#[test]
fn a_stream_opened_while_the_window_holds_the_others_back_is_written() {
    model(|| {
        let much = 10 * ROOM;
        let [before, after] = held_back(4, &[much; 3], |handle, sources| {
            let stream = Stream {
                id: 3,
                min: 10,
                ready_len: 0,
            };
            publish(handle, sources, stream);
        });
        assert!(before[3], "{before:?}");
        assert_eq!(after, [true; 4]);
    });
}

#[test]
fn a_reset_leaves_the_streams_held_back_to_the_window() {
    model(|| {
        let [_, after] = held_back(3, &[10 * ROOM; 3], |_, sources| reset(sources, 0));
        assert!(after[1] && after[2], "{after:?}");
    });
}

/// At exactly two streams the second minimum is read while filling.
/// Planning both at once would still have the old minimum of 12.
#[test]
fn two_streams_read_the_second_minimum_after_planning() {
    model(|| {
        let (mut sending, handle) = Sending::new(2);
        for (id, min) in [10, 12].into_iter().enumerate() {
            publish(
                &handle,
                &sending.sources,
                Stream {
                    id,
                    min,
                    ready_len: 0,
                },
            );
        }
        let driver = DriverContent::new();
        let waker = std::task::Waker::from(sending.wakes.clone());
        let Poll::Ready(PlannedDatagram::Fill(mut plan)) = sending.planner.poll_plan(
            &mut sending.core,
            &mut sending.published,
            &driver,
            &mut Context::from_waker(&waker),
        ) else {
            panic!("two waiting streams fit")
        };
        let sources = sending.sources.clone();
        thread::spawn(move || {
            sources[1]
                .lock()
                .unwrap()
                .ticket
                .as_mut()
                .unwrap()
                .resize(lengths(17));
        })
        .join()
        .unwrap();
        let Some(PlannedPacket::OneRtt(mut cursor)) = plan.next_packet() else {
            panic!("one application packet")
        };
        assert_eq!(
            FrameSourceCursor::<Data>::next(&mut cursor).unwrap().min(),
            lengths(10)
        );
        assert_eq!(
            FrameSourceCursor::<Data>::next(&mut cursor).unwrap().min(),
            lengths(17)
        );
        assert!(FrameSourceCursor::<Data>::next(&mut cursor).is_none());
    });
}
