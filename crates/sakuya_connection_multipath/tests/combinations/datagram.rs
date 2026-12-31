//! `[v1, multipath, DATAGRAM]`: both ends negotiate the two extensions, the
//! client's DATAGRAM frames go on the paths its send strategy lets carry
//! them, the server's application receives each, and the answer to how
//! large a datagram may be follows the paths that carry.
//!
//! The parts end with the external part the claims of paths need; see
//! [`fixture`].

use core::marker::PhantomData;
use std::{cell::RefCell, rc::Rc, task::Poll};

use bytes::Bytes;
use nitori_driver::nitori_hetero::sum::Sum4;
use nitori_io::prelude::*;
use sakuya_connection::{
    connection_driver::Connection as Transport,
    kind::Established,
    prelude::*,
    send_strategy::{AnyActiveLinkPath, datagram_room::LinkPathDatagramRoom},
    v1::{
        self,
        application_handles::established_layer::EstablishedLayerHandle,
        datagram_room::{DatagramRoomNeeds, LendDatagramRoom},
    },
};
use sakuya_connection_datagram::{
    self as datagram, DatagramChoices, DatagramConnectionArgs,
    application::{DatagramPayloadSize as _, Datagrams as _},
    owned::OwnedDatagramQueuesConfig,
    send::{DatagramState, WithdrawReport},
};
use sakuya_connection_multipath::{
    self as multipath, LinkPathId,
    application::{AbandonPaths as _, ReadPathStatuses as _, SetPathStatuses as _},
    paths::PathStatus,
};
use sakuya_wire::parts::{List, Sum};
use sakuya_wire_multipath::{error::APPLICATION_ABANDON_PATH, frame::Frame, path_id::PathId};
use sakuya_wire_v1::{frame::set::Frames, role::Role};

use self::fixture::{Flight, PATH_ONE, Wire};
use crate::v1_edition::{Recognizer, Version, client_head, routing, server_head};
use crate::{
    common::{self, events::RecordingEvents},
    ext_fixture::{ExtChoices, ServerRole, mock_ext},
    fixtures::{ClientConfiguration, poll_now, ready},
};

/// The argument list: those of the version and of multipath, those of the
/// extension, and those of the external part.
macro_rules! arguments {
    ($head:expr, $multipath:expr, $role:expr) => {
        nitori_driver::nitori_hetero::list![$head, $multipath, super::extension($role), ()]
    };
}

#[allow(
    clippy::duplicate_mod,
    reason = "each combination runs the fixture on the types of its own"
)]
#[path = "fixture.rs"]
mod fixture;
#[path = "key_update.rs"]
mod key_update;

type Events = RecordingEvents<Sum![datagram::DatagramEvent]>;
type ClientChoices = ExtChoices<
    v1::Client<ClientConfiguration, common::TestTokenSink, v1::retry::ContinueOnRetry>,
    Events,
>;
type ServerChoices = ExtChoices<ServerRole, Events>;
impl<S: 'static> DatagramChoices for ExtChoices<S, Events> {}

type Parts = List![v1::Part, multipath::Part, datagram::Part, mock_ext::Part];

struct ClientComp;
sakuya_connection::composition!(
    impl for ClientComp: client ClientChoices,
    [v1::Part, multipath::Part, datagram::Part, mock_ext::Part]
);
struct ServerComp;
sakuya_connection::composition!(
    impl for ServerComp: server ServerChoices,
    [v1::Part, multipath::Part, datagram::Part, mock_ext::Part]
);

/// Both ends announce the recommended `max_datagram_frame_size`.
fn extension(_: Role) -> DatagramConnectionArgs<OwnedDatagramQueuesConfig> {
    DatagramConnectionArgs::recommended()
}

/// What the tests look for in a packet.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Seen {
    /// A DATAGRAM frame, with its data.
    Datagram(Vec<u8>),
    /// A PATH_ABANDON frame, for this path.
    PathAbandon(PathId),
}

fn seen(payload: &[u8]) -> Vec<Seen> {
    Frames::new(payload, PhantomData::<Parts>)
        .filter_map(|frame| match frame.unwrap() {
            Sum4::V2(frame) => Some(Seen::Datagram(frame.into_data().to_vec())),
            Sum4::V1(Frame::PathAbandon(frame)) => Some(Seen::PathAbandon(frame.path_id().get())),
            _ => None,
        })
        .collect()
}

/// A datagram of `len` bytes that all are `mark`.
fn datagram(mark: u8, len: usize) -> Vec<u8> {
    vec![mark; len]
}

/// The data of the DATAGRAM frames among `flights`, on path one or on path
/// zero, with whether the network took the packet.
fn frames(flights: &[Flight], path_one: bool) -> Vec<(&[u8], bool)> {
    flights
        .iter()
        .filter(|flight| flight.on_path_one == path_one)
        .flat_map(|flight| {
            flight.seen.iter().filter_map(|seen| match seen {
                Seen::Datagram(data) => Some((&data[..], flight.delivered)),
                Seen::PathAbandon(_) => None,
            })
        })
        .collect()
}

/// The marks of the datagrams of `frames`.
fn marks(frames: &[(&[u8], bool)]) -> Vec<u8> {
    let mut marks: Vec<u8> = frames.iter().map(|(data, _)| data[0]).collect();
    marks.sort_unstable();
    marks
}

type Shared<C> = Rc<RefCell<Transport<C>>>;

/// The client and the server layers of a connection.
struct Layers {
    client: EstablishedLayerHandle<Shared<ClientComp>>,
    server: EstablishedLayerHandle<Shared<ServerComp>>,
}

impl Layers {
    fn of(wire: &Wire) -> Self {
        Self {
            client: ready(wire.net.client.established()).expect("the client's handshake completed"),
            server: ready(wire.net.server.established()).expect("the server's handshake completed"),
        }
    }

    /// The client sends one datagram for each of `marks`, of `len` bytes.
    fn send(&self, marks: impl IntoIterator<Item = u8>, len: usize) {
        let mut writer = self.client.datagram_writer();
        for mark in marks {
            writer
                .sync_send_unpin(Bytes::from(datagram(mark, len)), ())
                .expect("the server announced DATAGRAM");
        }
    }

    /// The datagram size the client's application is told it may send.
    fn capacity(&self) -> Option<usize> {
        self.client.datagram_payload_size(&AnyActiveLinkPath)
    }

    /// Run `milliseconds`, and read what the server's application
    /// receives, as the marks of the datagrams, each of which is checked
    /// to be whole.
    fn run_receiving(&self, wire: &mut Wire, milliseconds: u64, len: usize) -> Vec<u8> {
        Self::run_reading(wire, milliseconds, len, || {
            match poll_now(self.server.datagram_reader().receive_item_unpin()) {
                Poll::Ready(read) => {
                    let datagram = read.expect("the layer goes on");
                    Some(datagram.expect("a datagram reader never ends").value)
                }
                Poll::Pending => None,
            }
        })
    }

    /// As [`run_receiving`](Self::run_receiving), for the client's
    /// application.
    fn run_receiving_at_client(&self, wire: &mut Wire, milliseconds: u64, len: usize) -> Vec<u8> {
        Self::run_reading(wire, milliseconds, len, || {
            match poll_now(self.client.datagram_reader().receive_item_unpin()) {
                Poll::Ready(read) => {
                    let datagram = read.expect("the layer goes on");
                    Some(datagram.expect("a datagram reader never ends").value)
                }
                Poll::Pending => None,
            }
        })
    }

    fn run_reading(
        wire: &mut Wire,
        milliseconds: u64,
        len: usize,
        mut receive: impl FnMut() -> Option<Bytes>,
    ) -> Vec<u8> {
        let mut received = Vec::new();
        for _ in 0..milliseconds {
            wire.step();
            while let Some(data) = receive() {
                assert!(
                    data.len() == len && data.iter().all(|byte| *byte == data[0]),
                    "a datagram arrived whole"
                );
                received.push(data[0]);
            }
        }
        received.sort_unstable();
        received
    }

    /// The server sends one datagram for each of `marks`, of `len` bytes.
    fn server_send(&self, marks: impl IntoIterator<Item = u8>, len: usize) {
        let mut writer = self.server.datagram_writer();
        for mark in marks {
            writer
                .sync_send_unpin(Bytes::from(datagram(mark, len)), ())
                .expect("the client announced DATAGRAM");
        }
    }
}

type Needs = DatagramRoomNeeds<ClientChoices, Parts, List![]>;

/// The room for a DATAGRAM frame on each path's link path of the client,
/// as the strategy is told it, in the order of the paths.
fn rooms(wire: &Wire) -> Vec<(PathId, usize)> {
    let answer = wire.net.pair.client.borrow_mut().lend::<_, Needs, _>(
        &Established::<ClientChoices, Parts>::at(),
        |view| {
            <ClientComp as LendDatagramRoom<ClientChoices, Parts, List![]>>::lend_datagram_rooms(
                view,
                |_| (),
                |_, rooms: &[LinkPathDatagramRoom<LinkPathId<common::TestLinkId>>]| rooms.to_vec(),
            )
        },
    );
    let Ok(Some(((), mut rooms))) = answer else {
        panic!("the client's rooms were not read: {answer:?}");
    };
    rooms.sort_by_key(|room| room.link_path.path);
    rooms
        .into_iter()
        .map(|room| (room.link_path.path, room.frame_room))
        .collect()
}

/// Both ends negotiated multipath and DATAGRAM: path one is open, and the
/// client may send a datagram. A burst of datagrams, more than a path's
/// window takes in one flight, goes on both paths, each in a DATAGRAM frame
/// once and received whole. The server then abandons path one; the datagrams
/// the client sends after that go on path zero alone and are received.
#[test]
fn datagrams_go_on_both_paths_until_the_peer_abandons_one_and_then_on_the_other_alone() {
    const LEN: usize = 1_000;
    let mut wire = Wire::open(8);
    let layers = Layers::of(&wire);
    assert!(wire.net.client.path_statuses(PATH_ONE).is_ok());
    // Each end negotiated both extensions: the server too has a path one,
    // and each end's application may send a datagram of some size.
    assert!(wire.net.server.path_statuses(PATH_ONE).is_ok());
    assert!(layers.capacity().is_some_and(|capacity| capacity > 0));
    assert!(
        layers
            .server
            .datagram_payload_size(&AnyActiveLinkPath)
            .is_some_and(|capacity| capacity > 0)
    );

    let first: Vec<u8> = (1..=24).collect();
    layers.send(first.iter().copied(), LEN);
    let received = layers.run_receiving(&mut wire, 100, LEN);
    assert_eq!(received, first);
    let (zero, one) = (frames(&wire.log, false), frames(&wire.log, true));
    assert!(!zero.is_empty() && !one.is_empty(), "{zero:?} {one:?}");
    assert!(zero.iter().chain(&one).all(|(_, delivered)| *delivered));
    let mut sent_once: Vec<u8> = marks(&zero);
    sent_once.extend(marks(&one));
    sent_once.sort_unstable();
    assert_eq!(sent_once, first, "each datagram went in one frame");

    // The other way: a burst of the server's datagrams goes on both paths,
    // in the frames of its packets, once each, and the client's application
    // receives each whole.
    let from = wire.server_log.len();
    let reverse: Vec<u8> = (201..=224).collect();
    layers.server_send(reverse.iter().copied(), LEN);
    let received = layers.run_receiving_at_client(&mut wire, 100, LEN);
    assert_eq!(received, reverse);
    let (zero, one) = (
        frames(&wire.server_log[from..], false),
        frames(&wire.server_log[from..], true),
    );
    assert!(!zero.is_empty() && !one.is_empty(), "{zero:?} {one:?}");
    assert!(zero.iter().chain(&one).all(|(_, delivered)| *delivered));
    let mut sent_once: Vec<u8> = marks(&zero);
    sent_once.extend(marks(&one));
    sent_once.sort_unstable();
    assert_eq!(
        sent_once, reverse,
        "each of the server's datagrams went in one frame"
    );

    // The server abandons path one; the client answers with its own
    // PATH_ABANDON, and the abandoned path is out of use.
    wire.net
        .server
        .abandon_path(PATH_ONE, APPLICATION_ABANDON_PATH);
    layers.run_receiving(&mut wire, 100, LEN);
    assert!(
        wire.log
            .iter()
            .any(|flight| flight.seen.contains(&Seen::PathAbandon(PATH_ONE))),
        "the client did not abandon path one"
    );
    let from = wire.log.len();
    let second: Vec<u8> = (101..=124).collect();
    layers.send(second.iter().copied(), LEN);
    let received = layers.run_receiving(&mut wire, 100, LEN);
    assert_eq!(received, second);
    assert_eq!(frames(&wire.log[from..], true), []);
    let zero = frames(&wire.log[from..], false);
    assert_eq!(marks(&zero), second);
    assert!(zero.iter().all(|(_, delivered)| *delivered));
}

/// With the server's connection IDs for path one four bytes longer than
/// those of path zero, the two paths have room for different DATAGRAMs.
/// The answer to how large a datagram may be is that of the paths that
/// carry: it follows when either end marks a path as backup, and the
/// frames go on the regular path alone.
#[test]
fn the_answer_for_the_datagram_size_and_the_frames_follow_the_regular_path() {
    const ROOM_ZERO: usize = 1200 - (1 + 8 + 4 + 16);
    const ROOM_ONE: usize = 1200 - (1 + 12 + 4 + 16);
    let mut wire = Wire::open(12);
    let layers = Layers::of(&wire);
    // A frame at the end of a packet needs one byte more than its data.
    let (capacity_zero, capacity_one) = (ROOM_ZERO - 1, ROOM_ONE - 1);
    assert_eq!(
        rooms(&wire),
        [(PathId::ZERO, ROOM_ZERO), (PATH_ONE, ROOM_ONE)]
    );

    // Both paths are regular: a datagram that either takes may be sent.
    assert_eq!(layers.capacity(), Some(capacity_zero));

    // This end marks path zero as backup: the answer is path one's, and
    // the datagrams go on path one.
    wire.net
        .client
        .set_path_status(PathId::ZERO, PathStatus::Backup)
        .unwrap();
    wire.run(5);
    assert_eq!(layers.capacity(), Some(capacity_one));
    let from = wire.log.len();
    let marked: Vec<u8> = (1..=10).collect();
    layers.send(marked.iter().copied(), capacity_one);
    assert_eq!(layers.run_receiving(&mut wire, 50, capacity_one), marked);
    assert_eq!(frames(&wire.log[from..], false), []);
    assert_eq!(marks(&frames(&wire.log[from..], true)), marked);

    // A datagram one byte larger than the answer fits the regular path no
    // more. It is within what the peer takes, so the writer takes it, and
    // it waits as too large for now (nothing is dropped, and nothing is
    // sent): no frame of it goes on either path, not on the backup path
    // that has the room. The holder withdraws it.
    let from = wire.log.len();
    let oversize = layers
        .client
        .datagram_writer()
        .sync_send_unpin(Bytes::from(datagram(0xee, capacity_one + 1)), ())
        .expect("the peer takes datagrams of this size");
    wire.run(50);
    assert_eq!(oversize.state(), DatagramState::WaitingTooLarge);
    assert!(
        [false, true]
            .into_iter()
            .all(|path_one| frames(&wire.log[from..], path_one)
                .iter()
                .all(|(data, _)| data.len() <= capacity_one)),
        "a frame of the datagram that is too large was sent"
    );
    assert!(matches!(oversize.withdraw(), WithdrawReport::Withdrawn));

    // This end marks path one as backup and path zero as available again:
    // the answer is path zero's, which is larger than path one's room, and
    // a datagram of that size goes on path zero.
    wire.net
        .client
        .set_path_status(PathId::ZERO, PathStatus::Available)
        .unwrap();
    wire.net
        .client
        .set_path_status(PATH_ONE, PathStatus::Backup)
        .unwrap();
    wire.run(5);
    assert_eq!(layers.capacity(), Some(capacity_zero));
    let from = wire.log.len();
    let marked: Vec<u8> = (21..=30).collect();
    layers.send(marked.iter().copied(), capacity_zero);
    assert_eq!(layers.run_receiving(&mut wire, 50, capacity_zero), marked);
    assert_eq!(frames(&wire.log[from..], true), []);
    assert_eq!(marks(&frames(&wire.log[from..], false)), marked);

    // The peer marks path zero as backup instead: the same as when this
    // end does.
    wire.net
        .client
        .set_path_status(PATH_ONE, PathStatus::Available)
        .unwrap();
    wire.net
        .server
        .set_path_status(PathId::ZERO, PathStatus::Backup)
        .unwrap();
    wire.run(10);
    assert_eq!(layers.capacity(), Some(capacity_one));
    let from = wire.log.len();
    let marked: Vec<u8> = (41..=50).collect();
    layers.send(marked.iter().copied(), capacity_one);
    assert_eq!(layers.run_receiving(&mut wire, 50, capacity_one), marked);
    assert_eq!(frames(&wire.log[from..], false), []);
    assert_eq!(marks(&frames(&wire.log[from..], true)), marked);
}
