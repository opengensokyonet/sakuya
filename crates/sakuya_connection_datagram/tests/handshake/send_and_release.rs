//! A datagram whose outcome no one asks for is sent in one borrow of the
//! connection at most.

use std::{cell::Cell, rc::Rc, task::Poll};

use bytes::Bytes;
use nitori_sync::SharedState;
use sakuya_connection::{
    connection_driver::ConnectionDriver, prelude::*,
    v1::application_handles::connection::ConnectionHandle,
};
use sakuya_connection_datagram::{
    DatagramConnectionArgs,
    application::{DatagramReader, Datagrams, SendDatagramError},
};
use sakuya_var_int::VarInt;
use sakuya_wire_datagram::MaxDatagramFrameSize;

use crate::{
    BORROWS_FOR_AN_OPERATION, ClientDriver,
    fixtures::poll_now,
    loopback::{Client, handshake},
};

/// The client's connection, which counts how often it is borrowed through
/// this wrapper.
#[derive(Clone)]
pub(super) struct Counted {
    pub(super) connection: Client,
    pub(super) borrows: Rc<Cell<usize>>,
}

impl SharedState for Counted {
    type State = ConnectionDriver<ClientDriver>;

    fn with<R>(&self, op: impl FnOnce(&mut Self::State) -> R) -> R {
        self.borrows.set(self.borrows.get() + 1);
        self.connection.with(op)
    }
}

/// `send_and_release` is one operation, also when it fails; `send` and then
/// the release of the ticket are two. The peer receives both datagrams.
#[test]
fn a_datagram_is_sent_and_released_in_one_operation() {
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
                });
                let Poll::Ready(Ok(layer)) = poll_now(handle.established()) else {
                    return false;
                };
                let writer = layer.datagram_writer();
                borrows.set(0);
                writer
                    .send_and_release(Bytes::from_static(b"at once"))
                    .expect("the server announced support");
                assert_eq!(borrows.take(), BORROWS_FOR_AN_OPERATION);

                writer
                    .send(Bytes::from_static(b"by its ticket"))
                    .expect("the server announced support")
                    .release();
                assert_eq!(borrows.take(), 2 * BORROWS_FOR_AN_OPERATION);

                assert!(
                    writer
                        .send_and_release(Bytes::from(vec![0; 65536]))
                        .is_err()
                );
                assert_eq!(borrows.take(), BORROWS_FOR_AN_OPERATION);
                sent = true;
            }
            let Poll::Ready(Ok(server)) = poll_now(run.server_handle.established()) else {
                return false;
            };
            while let Poll::Ready(datagram) = poll_now(server.datagram_reader().recv()) {
                received.push(datagram.expect("the layer goes on").into_bytes());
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
        |_| DatagramConnectionArgs::default(),
        |run| poll_now(run.client_handle.established()).is_ready(),
    );
    // The client's driver was dropped with the run.
    let borrows = Rc::new(Cell::new(0));
    let handle = ConnectionHandle::new(Counted {
        connection: run.client.clone(),
        borrows: Rc::clone(&borrows),
    });
    let Poll::Ready(Ok(layer)) = poll_now(handle.established()) else {
        panic!("the layer was established");
    };
    let writer = layer.datagram_writer();
    borrows.set(0);
    assert!(matches!(
        writer.send_and_release(Bytes::from_static(b"late")),
        Err(SendDatagramError::LayerEnded { .. })
    ));
    assert_eq!(borrows.take(), BORROWS_FOR_AN_OPERATION);
}
