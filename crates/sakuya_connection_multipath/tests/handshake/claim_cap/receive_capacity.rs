//! Inheritance of the initial receive area's increased capacity.

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
};

use bytes::Bytes;
use nitori_driver::nitori_hetero::sum::Sum3;
use sakuya_connection::v1::handshake::transport::Transport as _;
use sakuya_datagram_routing_v1::claim::queue::DatagramDeliveryQueue as _;
use sakuya_var_int::VarInt;
use sakuya_wire_multipath::frame::Frame;
use sakuya_wire_v1::connection_id::NonEmptyCid;

use super::{
    EncryptionLevel, ExtParts, Frames, PathId, PhantomData, Rc, Role, advance_to, common,
    fixture::connect_with_receivers, link, ms, multipath_args, native_link,
};
use crate::{
    Routing, cid,
    ext_fixture::{RegistrationProbe, RoutedReceiver},
    fixtures::RECEIVE_AREA_BYTES,
};

const REQUESTED: usize = 3 * RECEIVE_AREA_BYTES;

fn preloaded(
    label: u8,
    capacity: usize,
    first_id: Rc<Cell<Option<NonEmptyCid>>>,
) -> RoutedReceiver {
    let (routing, mut queue) = Routing::new(&[cid(&[label; 8])]);
    assert_eq!(
        queue.lock().ensure_byte_capacity(capacity).unwrap(),
        capacity > RECEIVE_AREA_BYTES
    );
    let mut packet = vec![label; 32];
    packet[0] = 0x40;
    let cached = Bytes::from(packet);
    routing.deliver(cached.clone(), &link());
    assert_eq!(queue.lock().front().unwrap().bytes(), cached.as_ref());
    RoutedReceiver {
        queue: RefCell::new(queue),
        probe: Some(RegistrationProbe {
            minimum: capacity.max(REQUESTED),
            cached,
            first_id,
        }),
    }
}

// Identify the queue behind each path independently of path construction order.
fn advertised() -> BTreeMap<PathId, NonEmptyCid> {
    let mut ids = BTreeMap::new();
    for (level, _, _, payload) in common::events::sent_details(Role::Client) {
        if level != EncryptionLevel::OneRtt {
            continue;
        }
        for frame in Frames::new(&payload[..], PhantomData::<ExtParts>) {
            if let Sum3::V1(Frame::PathNewConnectionId(new)) = frame.unwrap()
                && new.sequence_number().get() == VarInt::ZERO
            {
                ids.insert(new.path_id().get(), new.connection_id());
            }
        }
    }
    ids
}

#[test]
fn each_additional_path_inherits_growth_before_its_first_registration() {
    let first = [0x21, 0x22, 0x23].map(|label| (label, Rc::new(Cell::new(None))));
    let receivers = first
        .iter()
        .zip([
            RECEIVE_AREA_BYTES,
            4 * RECEIVE_AREA_BYTES,
            RECEIVE_AREA_BYTES,
        ])
        .map(|((label, id), capacity)| preloaded(*label, capacity, id.clone()))
        .collect();
    let limit = Some(PathId::new(3));
    let pair = connect_with_receivers(
        multipath_args(limit),
        multipath_args(limit),
        receivers,
        |start| {
            let mut grow = |bytes| {
                start
                    .handshake
                    .interact(&mut start.connection, |transport| {
                        transport.ensure_receive_queue_byte_capacity(bytes)
                    })
                    .unwrap()
                    .unwrap()
            };
            assert!(grow(2 * RECEIVE_AREA_BYTES));
            assert!(grow(REQUESTED));
            assert!(!grow(REQUESTED));
            assert!(!grow(RECEIVE_AREA_BYTES));
        },
    );

    for _ in 0..200 {
        if advertised().len() == first.len() {
            break;
        }
        advance_to(common::now() + ms(1));
        native_link::poll_and_deliver(
            &pair.server_outer,
            &mut *pair.server_driver.borrow_mut(),
            &pair.client_routing,
            &pair.client_link,
        );
        native_link::poll_and_deliver(
            &pair.client_outer,
            &mut *pair.client_driver.borrow_mut(),
            &pair.server_routing,
            &pair.server_link,
        );
    }
    let ids = advertised();
    assert_eq!(
        ids.keys().copied().collect::<Vec<_>>(),
        [PathId::new(1), PathId::new(2), PathId::new(3)]
    );
    let registered: BTreeSet<_> = first.iter().map(|(_, id)| id.get().unwrap()).collect();
    assert_eq!(registered.len(), first.len());
    assert_eq!(registered, ids.into_values().collect());
}
