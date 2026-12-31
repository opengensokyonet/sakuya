//! How often a send and the drop of its ticket borrow the connection, and what
//! a send refused leaves.

use std::{cell::Cell, rc::Rc, task::Poll};

use bytes::Bytes;
use nitori_io::{Value, calls::SendError, prelude::*};
use nitori_sync::SharedState;
use sakuya_connection::{prelude::*, v1::application_handles::connection::ConnectionHandle};
use sakuya_connection_datagram::{
    DatagramConnectionArgs, DatagramOverflow, DatagramQueueBounds,
    application::{Datagrams, SendDatagramError},
};
use sakuya_var_int::VarInt;
use sakuya_wire_datagram::MaxDatagramFrameSize;

use crate::{
    BORROWS_FOR_AN_OPERATION, ClientDriver, QueueConfig,
    fixtures::poll_now,
    loopback::{Client, handshake},
    poll_datagram,
};

/// The client's connection, which counts how often it is borrowed through
/// this wrapper.
#[derive(Clone)]
pub(super) struct Counted {
    pub(super) connection: Client,
    pub(super) borrows: Rc<Cell<usize>>,
}

impl nitori_sync::MutState for Counted {
    type State = sakuya_connection::connection_driver::Connection<ClientDriver>;

    fn with_mut<R>(&mut self, op: impl FnOnce(&mut Self::State) -> R) -> R {
        nitori_sync::SharedState::with(self, op)
    }
}

impl SharedState for Counted {
    fn with<R>(&self, op: impl FnOnce(&mut Self::State) -> R) -> R {
        self.borrows.set(self.borrows.get() + 1);
        self.connection.with(op)
    }
}

/// A send is one operation, also when it fails, and the drop of its ticket one
/// more. The peer receives a datagram whose ticket was dropped at once as it
/// does one whose ticket was kept a while.
#[test]
fn a_send_borrows_once_and_the_drop_of_its_ticket_once_more() {
    let mut sent = false;
    let mut received = Vec::new();
    handshake(
        |_| DatagramConnectionArgs {
            transport_parameters: sakuya_wire::parts::list![Some(MaxDatagramFrameSize::new(
                VarInt::from_u32(65535)
            ))],
            ..DatagramConnectionArgs::default()
        },
        |run| {
            if !sent {
                let borrows = Rc::new(Cell::new(0));
                let handle = ConnectionHandle::new(Counted {
                    connection: run.client.clone(),
                    borrows: Rc::clone(&borrows),
                })
                .unwrap();
                let Poll::Ready(Ok(layer)) = poll_now(handle.established()) else {
                    return false;
                };
                let mut writer = layer.datagram_writer();
                borrows.set(0);
                // the ticket goes with the statement
                writer
                    .sync_send_unpin(Bytes::from_static(b"at once"), ())
                    .expect("the server announced support");
                assert_eq!(borrows.take(), 2 * BORROWS_FOR_AN_OPERATION);

                let ticket = writer
                    .sync_send_unpin(Bytes::from_static(b"by its ticket"), ())
                    .expect("the server announced support");
                assert_eq!(borrows.take(), BORROWS_FOR_AN_OPERATION);
                drop(ticket);
                assert_eq!(borrows.take(), BORROWS_FOR_AN_OPERATION);

                assert!(
                    writer
                        .sync_send_unpin(Bytes::from(vec![0; 65536]), ())
                        .is_err()
                );
                assert_eq!(borrows.take(), BORROWS_FOR_AN_OPERATION);
                sent = true;
            }
            let Poll::Ready(Ok(server)) = poll_now(run.server_handle.established()) else {
                return false;
            };
            while let Poll::Ready(datagram) = poll_datagram(&mut server.datagram_reader()) {
                received.push(datagram.expect("the layer goes on").value);
            }
            received.len() == 2
        },
    );
    received.sort();
    assert_eq!(received, [&b"at once"[..], b"by its ticket"]);
}

/// Once the layer ended, it fails with the end, in one operation too.
#[test]
fn it_fails_once_the_layer_ended() {
    let run = handshake(
        |_| DatagramConnectionArgs::recommended(),
        |run| poll_now(run.client_handle.established()).is_ready(),
    );
    // The client's driver was dropped with the run.
    let borrows = Rc::new(Cell::new(0));
    let handle = ConnectionHandle::new(Counted {
        connection: run.client.clone(),
        borrows: Rc::clone(&borrows),
    })
    .unwrap();
    let Poll::Ready(Ok(layer)) = poll_now(handle.established()) else {
        panic!("the layer was established");
    };
    let mut writer = layer.datagram_writer();
    borrows.set(0);
    assert!(matches!(
        writer.sync_send_unpin(Bytes::from_static(b"late"), ()),
        Err(SendError::Receiver {
            source: SendDatagramError::LayerEnded { .. }
        })
    ));
    assert_eq!(borrows.take(), BORROWS_FOR_AN_OPERATION);
    let empty = writer.sync_send_item_unpin(&mut None::<Value<Bytes, &()>>);
    assert!(matches!(empty, Ok(None)));
}

/// An empty slot is answered with `None`; an item the queues refuse, as too
/// large or with the send queue full, stays in its slot.
#[test]
fn a_refused_item_stays_in_its_slot() {
    handshake(
        |_| DatagramConnectionArgs {
            queues: QueueConfig {
                send: DatagramQueueBounds {
                    bytes: sakuya_connection_datagram::SEND_DATAGRAM_OVERHEAD + 16,
                    overflow: DatagramOverflow::RejectNew,
                },
                ..QueueConfig::default()
            },
            ..DatagramConnectionArgs::recommended()
        },
        |run| {
            let Poll::Ready(Ok(client)) = poll_now(run.client_handle.established()) else {
                return false;
            };
            let mut writer = client.datagram_writer();
            let empty = writer.sync_send_item_unpin(&mut None::<Value<Bytes, &()>>);
            assert!(matches!(empty, Ok(None)));
            let slot_of = |value| {
                Some(Value {
                    value,
                    metadata: &(),
                })
            };
            let held =
                |slot: &Option<Value<Bytes, &()>>| slot.as_ref().map(|item| item.value.len());

            let mut slot = slot_of(Bytes::from(vec![0; 65536]));
            assert!(matches!(
                writer.sync_send_item_unpin(&mut slot),
                Err(SendDatagramError::TooLarge { .. })
            ));
            assert_eq!(held(&slot), Some(65536));

            // nothing is driven in between: the first fills the queue
            let mut slot = slot_of(Bytes::from_static(b"first"));
            assert!(matches!(
                writer.sync_send_item_unpin(&mut slot),
                Ok(Some(_))
            ));
            assert_eq!(held(&slot), None);
            let mut slot = slot_of(Bytes::from_static(b"second"));
            assert!(matches!(
                writer.sync_send_item_unpin(&mut slot),
                Err(SendDatagramError::QueueFull)
            ));
            assert_eq!(held(&slot), Some(6));
            true
        },
    );
}
