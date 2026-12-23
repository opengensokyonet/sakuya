//! Reads a client's first flight before the connection exists, from
//! datagrams the fuzzer composes. It chooses the packets of each datagram,
//! their CRYPTO fragments, duplicates, damage, and links, and where the
//! reading is cancelled and started again. The packets are protected with
//! the client's real Initial keys, as anyone who sees or picks a connection
//! ID can.
//!
//! A model keeps the CRYPTO bytes that must have arrived and those that can
//! have. The reading gives a prefix of the stream between the two, across
//! cancellations; ends in an error only for a reason that was sent; and
//! keeps what it holds within its limits.
#![no_main]
#![recursion_limit = "512"]
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the in-memory routing domain runs on one thread"
)]

use std::{
    cell::{Cell, RefCell},
    pin::Pin,
    task::Poll,
};

use bytes::Bytes;
use common::{TestClock, TestLink, TestReceiver};
use kasen_handshake::message::MessageLimits;
use libfuzzer_sys::fuzz_target;
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::{
    clock::ConnectionChoices,
    error::ConnectionErrorOf,
    v1::{
        self,
        first_flight::{
            FirstFlightReadState, PacketLayout, ReadFirstFlightError, read_initial_with_for,
        },
        input::HeldInput,
    },
};
use sakuya_connection_handshake::first_flight::read_first_flight_for;
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_packet_protection_v2::{V1OrV2, V1OrV2Recognizer};
use sakuya_recovery_v1::receive_journals::MaxAckRanges;
use sakuya_test_support::tls::ServerEngine;
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    header::{LongHeaderVersion as _, LongPacketHeader},
    packet_number::PacketNumberLength,
};
use unauthenticated_fuzz::{InitialKeys, InitialPacket, Input, opaque_long_packet};

#[path = "../../../crates/sakuya_connection/tests/common/mod.rs"]
#[allow(missing_docs)]
mod common;
#[path = "../../../crates/sakuya_connection/tests/common/handshake_native.rs"]
mod fixtures;

include!("../../../crates/sakuya_connection/tests/common/choices.rs");

choices!(
    ServerChoices,
    v1::Server<ServerEngine, common::TestNewTokenIssuer>,
    common::events::RecordingEvents
);

type Parts = sakuya_wire::parts::List![v1::Part];
type ReadError = ReadFirstFlightError<ConnectionErrorOf<Parts>>;
type Reading<'a> = Pin<Box<dyn Future<Output = Result<(), ReadError>> + 'a>>;

/// Rounds of delivering and polling in one run.
const MAX_ROUNDS: usize = 64;
/// The frames of one packet stop growing here.
const MAX_FRAMES: usize = 4000;
/// No more datagrams are delivered while this many bytes wait, so that the
/// receive area never drops one.
const MAX_WAITING: usize = 16 * 1024;

const PING: u8 = 0x01;
const CRYPTO: u8 = 0x06;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Initial,
    ZeroRtt,
    Other,
}

/// A packet as it was made.
#[derive(Clone)]
struct Packet {
    kind: Kind,
    scid: ConnectionId,
    /// Of the version being read, with its Fixed Bit set.
    readable: bool,
    /// The CRYPTO data it carries, as ranges of the stream.
    crypto: Vec<(usize, usize)>,
    /// Reading it ends the attempt.
    fatal: bool,
}

#[derive(Clone)]
struct Datagram {
    bytes: Bytes,
    packets: Vec<Packet>,
    /// Changed after it was made.
    damaged: bool,
    /// The same bytes were delivered before.
    replayed: bool,
}

/// What the client sent and what the server must have made of it.
struct Model {
    /// The CRYPTO stream at Initial.
    stream: Vec<u8>,
    /// The bytes of the stream that were surely received.
    received: Vec<bool>,
    /// The bytes of the stream that were sent at all.
    sent: Vec<bool>,
    /// The link and the connection ID of the attempt.
    attempt: Option<(usize, ConnectionId)>,
    /// A damaged datagram may have started the attempt, so nothing is surely
    /// received.
    attempt_unknown: bool,
    /// The sizes of the datagrams read, while they are known.
    size: Option<usize>,
    zero_rtt: Vec<Vec<u8>>,
    /// What followed the packets of a datagram, as the fuzzer wrote it. It may
    /// spell a 0-RTT packet, which nothing authenticates here.
    junk: Vec<Vec<u8>>,
    closed: bool,
    illegal: bool,
    must_fail: bool,
    /// Bytes that are no part of the stream were sent as if they were.
    foreign_data: bool,
    any_damaged: bool,
    largest_datagram: usize,
}

fn contiguous(bytes: &[bool]) -> usize {
    bytes.iter().take_while(|&&there| there).count()
}

impl Model {
    /// Takes `datagram` into account, in the order the server reads them.
    fn deliver(&mut self, datagram: &Datagram, link: usize) {
        self.largest_datagram = self.largest_datagram.max(datagram.bytes.len());
        if datagram.damaged {
            self.any_damaged = true;
            self.size = None;
            self.attempt_unknown |= self.attempt.is_none();
            return;
        }
        let first = &datagram.packets[0];
        if !first.readable || first.kind == Kind::Other {
            return;
        }
        let attempt = *self.attempt.get_or_insert((link, first.scid));
        if attempt != (link, first.scid) {
            return;
        }
        if let Some(size) = &mut self.size {
            *size += datagram.bytes.len();
        }
        if datagram.bytes.len() < MIN_DATAGRAM_SIZE || datagram.replayed {
            return;
        }
        for packet in &datagram.packets {
            if packet.kind != Kind::Initial || !packet.readable || packet.scid != first.scid {
                continue;
            }
            self.must_fail |= packet.fatal;
            for &(from, to) in &packet.crypto {
                self.received[from..to].fill(true);
            }
        }
    }

    /// Checks the bytes the server read so far.
    fn check_read(&self, read: &[u8]) {
        if !self.foreign_data {
            assert!(read.len() <= contiguous(&self.sent), "bytes never sent");
            assert!(self.stream.starts_with(read), "bytes out of place");
        }
    }

    /// Checks a reading that wants more after every datagram was read.
    fn check_waiting(&self, read: usize) {
        if self.attempt_unknown {
            return;
        }
        assert!(!self.must_fail, "a fatal packet was passed over");
        if !self.foreign_data {
            assert!(read >= contiguous(&self.received), "bytes were lost");
        }
    }
}

struct Client {
    keys: InitialKeys,
    dcid: ConnectionId,
    number: u32,
}

impl Client {
    fn frames(&self, input: &mut Input<'_>, model: &mut Model, packet: &mut Packet) -> Vec<u8> {
        let mut frames = Vec::new();
        let crypto = |frames: &mut Vec<u8>, stream: &[u8], from: usize, to: usize| {
            frames.push(CRYPTO);
            for value in [from, to - from] {
                // invariant: the stream is shorter than 2^14 bytes.
                frames.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes());
            }
            frames.extend_from_slice(&stream[from..to]);
        };
        let len = model.stream.len();
        let shape = input.byte();
        for _ in 0..=shape % 6 {
            if frames.len() >= MAX_FRAMES {
                break;
            }
            let room = MAX_FRAMES - frames.len();
            match input.byte() % 16 {
                // the next bytes that were not sent
                0..=3 => {
                    let from = contiguous(&model.sent);
                    let to = len.min(from + 1 + input.below(room));
                    packet.crypto.push((from, to));
                    crypto(&mut frames, &model.stream, from, to);
                }
                4..=6 => {
                    let from = input.below(len + 1);
                    let to = len.min(from + input.below(room));
                    packet.crypto.push((from, to));
                    crypto(&mut frames, &model.stream, from, to);
                }
                // one byte in every `step`
                7 => {
                    let mut from = input.below(len + 1);
                    let step = 1 + usize::from(input.byte() % 4);
                    for _ in 0..input.below(room / 6) {
                        if from >= len {
                            break;
                        }
                        packet.crypto.push((from, from + 1));
                        crypto(&mut frames, &model.stream, from, from + 1);
                        from += step;
                    }
                }
                8 => {
                    let offset = input.byte() & 0x3f;
                    for _ in 0..input.below(room / 3) {
                        frames.extend_from_slice(&[CRYPTO, offset, 0]);
                    }
                }
                9 => frames.push(PING),
                10 => frames.resize(frames.len() + input.below(room), 0),
                11 => {
                    // CONNECTION_CLOSE, no error, no reason
                    frames.extend_from_slice(&[0x1c, 0, 0, 0]);
                    packet.fatal = true;
                    model.closed = true;
                }
                12 => {
                    let illegal: &[u8] = match input.byte() % 6 {
                        // CRYPTO beyond the window, and beyond 2^62
                        0 => &[CRYPTO, 0xbf, 0xff, 0xff, 0xff, 1, 0],
                        1 => &[CRYPTO, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1, 0],
                        // ACK of a packet the server has not sent
                        2 => &[0x02, 0, 0, 0, 0],
                        3 => &[0x1e],
                        // an application's CONNECTION_CLOSE
                        4 => &[0x1d, 0, 0],
                        _ => &[0x3f],
                    };
                    frames.extend_from_slice(illegal);
                    packet.fatal = true;
                    model.illegal = true;
                }
                13 => {
                    let count = usize::from(input.byte() % 32);
                    frames.extend_from_slice(input.bytes(count));
                    model.foreign_data = true;
                    model.closed = true;
                    model.illegal = true;
                }
                _ => frames.push(0),
            }
            for &(from, to) in &packet.crypto {
                model.sent[from..to].fill(true);
            }
        }
        // enough for the header protection sample
        frames.resize(frames.len().max(4), 0);
        frames
    }

    /// Makes a datagram of one to four packets. A datagram with an Initial
    /// packet is padded to 1200 bytes unless the input says otherwise.
    fn datagram(&mut self, input: &mut Input<'_>, model: &mut Model) -> Datagram {
        let shape = input.byte();
        let version = self.keys.version();
        let other_version = match version {
            V1OrV2::V1 => V1OrV2::V2,
            V1OrV2::V2 => V1OrV2::V1,
        };
        let mut bytes = Vec::new();
        let mut packets = Vec::new();
        let count = 1 + usize::from(shape & 0b11);
        for index in 0..count {
            let kind = input.byte();
            let scid = if kind & 0xf0 == 0xf0 {
                fixtures::cid(&fixtures::SERVER_CID)
            } else {
                fixtures::cid(&fixtures::CLIENT_CID)
            };
            let mut packet = Packet {
                kind: Kind::Other,
                scid,
                readable: true,
                crypto: Vec::new(),
                fatal: false,
            };
            match kind & 0x0f {
                0..=11 => {
                    packet.kind = Kind::Initial;
                    let mut frames = self.frames(input, model, &mut packet);
                    self.number += 1 + u32::from(input.byte() % 32);
                    let token = [0x70; 40];
                    let mut initial = InitialPacket {
                        dcid: self.dcid,
                        scid,
                        token: &token[..usize::from(input.byte() % 41)],
                        number: self.number,
                        // One byte is enough while no earlier number is 128
                        // away, two for all the numbers of a run.
                        number_length: if self.number < 128 {
                            PacketNumberLength::One
                        } else {
                            PacketNumberLength::Two
                        },
                        reserved: 0,
                        frames: &[],
                    };
                    if kind & 0x0f == 11 {
                        initial.reserved = 1 + input.byte() % 3;
                        packet.fatal = true;
                        model.illegal = true;
                    }
                    if index + 1 == count && shape & 0x1c != 0 {
                        let size = bytes.len() + initial.size(version) + frames.len();
                        frames.resize(frames.len() + MIN_DATAGRAM_SIZE.saturating_sub(size), 0);
                    }
                    initial.frames = &frames;
                    let at = bytes.len();
                    if kind & 0x0f == 10 {
                        let keys = InitialKeys::new(other_version, &self.dcid);
                        bytes.extend_from_slice(&initial.protect(&keys));
                        packet.readable = false;
                    } else {
                        bytes.extend_from_slice(&initial.protect(&self.keys));
                    }
                    if kind & 0x0f == 9 {
                        // the Fixed Bit
                        bytes[at] &= !0x40;
                        packet.readable = false;
                    }
                }
                12 | 13 => {
                    packet.kind = Kind::ZeroRtt;
                    let body = vec![0x0a; 21 + input.below(1200)];
                    let wire = opaque_long_packet(
                        |number, length| {
                            LongPacketHeader::zero_rtt_for(version, self.dcid, scid, number, length)
                        },
                        &body,
                    );
                    model.zero_rtt.push(wire.clone());
                    bytes.extend_from_slice(&wire);
                }
                14 => bytes.extend_from_slice(&opaque_long_packet(
                    |number, length| {
                        LongPacketHeader::handshake_for(version, self.dcid, scid, number, length)
                    },
                    &[0x0b; 40],
                )),
                _ if index > 0 => {
                    let count = usize::from(input.byte());
                    let junk = input.bytes(count);
                    bytes.extend_from_slice(junk);
                    model.junk.push(junk.to_vec());
                    // Nothing after it is surely found.
                    break;
                }
                _ => {
                    // an unknown version
                    bytes.extend_from_slice(&[0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 8]);
                    bytes.extend_from_slice(self.dcid.as_bytes());
                    bytes.push(0);
                    bytes.resize(MIN_DATAGRAM_SIZE, 0);
                    packets.push(packet);
                    break;
                }
            }
            packets.push(packet);
        }
        let mut damaged = false;
        if shape & 0xe0 == 0xe0 {
            damaged = true;
            if shape & 0x10 == 0 {
                let at = input.below(bytes.len());
                bytes[at] ^= input.byte().max(1);
            } else {
                bytes.truncate(1 + input.below(bytes.len()));
            }
        }
        Datagram {
            bytes: Bytes::from(bytes),
            packets,
            damaged,
            replayed: false,
        }
    }
}

/// A ClientHello with an extension of `padding` bytes, four at least, as its
/// extensions take eight.
fn client_hello(padding: usize) -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x5a; 32]);
    body.extend_from_slice(&[0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
    body.extend_from_slice(&((padding + 4) as u16).to_be_bytes());
    body.extend_from_slice(&[0xfa, 0xfa]);
    body.extend_from_slice(&(padding as u16).to_be_bytes());
    body.resize(body.len() + padding, 0x5b);
    let mut message = (body.len() as u32 | 0x0100_0000).to_be_bytes().to_vec();
    message.extend_from_slice(&body);
    message
}

fn run(input: &mut Input<'_>) {
    let shape = input.byte();
    let version = if shape & 1 == 0 {
        V1OrV2::V1
    } else {
        V1OrV2::V2
    };
    let parses = shape & 2 != 0;
    let mut whole = true;
    let stream = if parses {
        let mut hello = client_hello(4 + input.below(8000));
        if shape & 0x1c == 0x1c {
            let at = input.below(hello.len());
            hello[at] ^= input.byte();
            whole = false;
        }
        hello
    } else {
        (0..=input.below(12_000))
            .map(|at| (at ^ (at >> 8)) as u8)
            .collect()
    };
    let len = stream.len();
    let mut model = Model {
        stream,
        received: vec![false; len],
        sent: vec![false; len],
        attempt: None,
        attempt_unknown: false,
        size: Some(0),
        zero_rtt: Vec::new(),
        junk: Vec::new(),
        closed: false,
        illegal: false,
        must_fail: false,
        foreign_data: false,
        any_damaged: false,
        largest_datagram: 0,
    };
    let dcid = fixtures::cid(&fixtures::CLIENT_DCID);
    let mut client = Client {
        keys: InitialKeys::new(version, &dcid),
        dcid,
        number: 0,
    };
    let (max_held, max_held_bytes) = (usize::from(input.byte() % 5), input.below(4096));
    let mut max_retained = input.below(1 << 15);
    let mut state = FirstFlightReadState::<ServerChoices, V1OrV2>::new_for(
        version,
        &AwsLcBackend,
        &dcid,
        &fixtures::server_capacities(),
        MaxAckRanges::DEFAULT,
        max_held,
        max_held_bytes,
    );
    let layout = shape & 0x20 != 0;
    if layout {
        state.keep_layout();
    }
    state.set_max_retained_bytes(max_retained);
    let (routing, mut receiver) = fixtures::Routing::with_recognizer(
        &[dcid],
        &[8],
        V1OrV2Recognizer,
        [V1OrV2::V1.version(), V1OrV2::V2.version()],
    );
    let links = [fixtures::link(), fixtures::link()];
    let outer = common::Outer::new();
    let read = RefCell::new(Vec::new());
    let wanted = Cell::new(0);
    let mut history: Vec<Datagram> = Vec::new();
    let mut taken = Vec::new();
    for _ in 0..input.byte() % 3 {
        let datagram = client.datagram(input, &mut model);
        model.deliver(&datagram, 0);
        taken.push(fixtures::arrived(datagram.bytes.clone(), &links[0]));
        history.push(datagram);
    }

    let mut rounds = 0;
    // A reading that ends leaves the datagrams it did not need; one that
    // waits has read them all.
    let mut waiting = 0;
    'attempt: while rounds < MAX_ROUNDS {
        let mut reading: Reading<'_> = if parses {
            Box::pin(read_first_flight_for::<_, Parts, _, _, _, _>(
                &mut state,
                V1OrV2Recognizer,
                std::mem::take(&mut taken),
                &mut receiver,
                MessageLimits::default(),
            ))
        } else {
            Box::pin(read_initial_with_for::<_, Parts, _, _, _, _, _>(
                &mut state,
                V1OrV2Recognizer,
                std::mem::take(&mut taken),
                &mut receiver,
                |mut bytes, cx| {
                    let mut read = read.borrow_mut();
                    while read.len() < wanted.get() {
                        let mut chunk = [0; 512];
                        let room = chunk.len().min(wanted.get() - read.len());
                        let Poll::Ready(count) = bytes.poll_read(cx, &mut &mut chunk[..room])
                        else {
                            return Poll::Pending;
                        };
                        read.extend_from_slice(&chunk[..count]);
                    }
                    Poll::Ready(())
                },
            ))
        };
        let result = loop {
            rounds += 1;
            let step = input.byte();
            for _ in 0..step % 4 {
                if waiting >= MAX_WAITING {
                    break;
                }
                let how = input.byte();
                let datagram = if how & 0x0c == 0x0c && !history.is_empty() {
                    let mut datagram = history[input.below(history.len())].clone();
                    datagram.replayed = true;
                    datagram
                } else {
                    let datagram = client.datagram(input, &mut model);
                    history.push(datagram.clone());
                    datagram
                };
                let link = usize::from(how & 0x03 == 0x03);
                model.deliver(&datagram, link);
                waiting += datagram.bytes.len();
                routing.deliver(datagram.bytes, &links[link]);
            }
            wanted.set(if step & 0x10 == 0 {
                len + 1
            } else {
                input.below(len + 1)
            });
            match outer.poll(&mut reading) {
                Poll::Ready(result) => break Some(result),
                Poll::Pending => {
                    waiting = 0;
                    if parses {
                        assert!(
                            !whole
                                || model.foreign_data
                                || model.attempt_unknown
                                || contiguous(&model.received) < len,
                            "a whole ClientHello was not read"
                        );
                        model.check_waiting(len);
                    } else {
                        model.check_waiting(read.borrow().len());
                    }
                    if input.is_empty() || rounds >= MAX_ROUNDS {
                        break 'attempt;
                    }
                    // The parser's progress would go with the reading.
                    if step & 0x20 != 0 && (!parses || contiguous(&model.sent) == 0) {
                        break None;
                    }
                }
            }
        };
        drop(reading);
        model.check_read(&read.borrow());
        match result {
            None => {
                if let Some(size) = model.size {
                    assert_eq!(state.received_bytes(), size);
                }
            }
            Some(Ok(())) if parses => {
                let hello = state.first_client_hello().unwrap().encoded().encoded();
                if !model.foreign_data {
                    assert!(model.stream.starts_with(hello));
                    assert!(!whole || hello.len() == len);
                }
                break;
            }
            Some(Ok(())) => assert!(read.borrow().len() >= wanted.get()),
            Some(Err(ReadFirstFlightError::RetainedBytesExceeded {
                retained_bytes,
                max_retained_bytes,
            })) => {
                assert_eq!(max_retained_bytes, max_retained);
                assert!(retained_bytes > max_retained);
                // Three datagrams at most are read past the limit, the two
                // taken and one more. Each leaves its plaintext, 16 bytes for
                // each CRYPTO frame of three bytes or more, and a record of a
                // fixed size for each packet.
                let bound = 3 * (8 * model.largest_datagram + 2048);
                assert!(retained_bytes <= max_retained + bound, "{retained_bytes}");
                if parses && contiguous(&model.sent) > 0 {
                    break;
                }
                max_retained += input.below(1 << 14);
                state.set_max_retained_bytes(max_retained);
            }
            Some(Err(ReadFirstFlightError::PeerClosed { .. })) => {
                assert!(model.closed);
                break;
            }
            Some(Err(ReadFirstFlightError::Connection { .. })) => {
                assert!(model.illegal);
                break;
            }
            Some(Err(ReadFirstFlightError::ClientHello { .. })) => {
                assert!(!whole || model.foreign_data);
                break;
            }
            Some(Err(ReadFirstFlightError::ExtensionFrame)) => {
                unreachable!("the composition has no extension")
            }
        }
        if input.is_empty() {
            break;
        }
    }

    let received = state.received_bytes();
    let (_, held, kept) = state.into_parts();
    assert_eq!(kept.is_some(), layout);
    assert!(held.len() <= max_held);
    let mut held_bytes = 0;
    for input in &held {
        let HeldInput::Packet(packet) = input else {
            panic!("no candidate is held before the connection")
        };
        let bytes = packet.packet().bytes();
        held_bytes += bytes.len();
        assert!(
            model.any_damaged
                || model.zero_rtt.iter().any(|sent| sent[..] == bytes[..])
                || (model.junk.iter())
                    .any(|junk| junk.windows(bytes.len()).any(|at| at == &bytes[..])),
            "a packet never sent is held"
        );
    }
    assert!(held_bytes <= max_held_bytes);
    if let Some(kept) = kept {
        let sizes = kept.datagrams().iter().map(|datagram| datagram.size());
        assert_eq!(sizes.sum::<usize>(), received);
        let mut next_held = 0;
        for datagram in kept.datagrams() {
            let mut size = 0;
            for packet in datagram.packets() {
                match packet {
                    PacketLayout::Initial(initial) => size += initial.length(),
                    PacketLayout::ZeroRtt(at) => {
                        assert_eq!(*at, next_held);
                        next_held += 1;
                    }
                }
            }
            assert!(size <= datagram.size());
        }
        assert_eq!(next_held, held.len());
    }
}

fuzz_target!(|input: &[u8]| run(&mut Input(input)));
