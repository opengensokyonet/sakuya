//! What the handles of a client's datagrams report once its layer ended,
//! however it ended and whichever queues the binary chose, while the
//! connection's tree may still stand and after it is gone.

use nitori_io::{Value, calls::SendError, prelude::*};
use std::{
    panic::{AssertUnwindSafe, catch_unwind, panic_any},
    task::Poll,
};

use bytes::Bytes;
use nitori_driver::{nitori_hetero::list_pat, request::NodeRequest, structure::KeyAddress};
use sakuya_connection::{
    kind::{Connection, ConnectionRequest, StartInitialPath},
    prelude::*,
};
use sakuya_connection_datagram::{
    DatagramConnectionArgs,
    application::{DatagramSend, DatagramWriter, Datagrams, LocalDatagrams, SendDatagramError},
    send::{DatagramSettlement, DatagramState, DatagramWithdrawCause, WithdrawReport},
};
use sakuya_stream_v1::{
    connection::{CloseReason, ImmediateClose, LayerEnd},
    send_options::destination::AnyActiveLinkPath,
};
use sakuya_wire::parts::list;
use sakuya_wire_datagram::MaxDatagramFrameSize;
use sakuya_wire_v1::role::Role;

use crate::{
    ClientChoices, Parts, QueueConfig,
    common::AppClose,
    fixtures::{Waiting, panicked, poll_now},
    loopback::{InjectedPanic, handshake},
};

type ClientRoot = Connection<ClientChoices, Parts>;

/// How the client's layer ends.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Ending {
    /// The client's application closes the connection.
    ClosedHere,
    /// The server's application closes it.
    ClosedByPeer,
    /// The future that drives it is dropped.
    DriverDropped,
    /// An operation on it panics.
    Panicked,
    /// It ends as one of rejected 0-RTT does, and another takes its place.
    Replaced,
}

impl Ending {
    const ALL: [Self; 5] = [
        Self::ClosedHere,
        Self::ClosedByPeer,
        Self::DriverDropped,
        Self::Panicked,
        Self::Replaced,
    ];

    /// Whether `end` is the end of a layer that ended so.
    fn is<C>(self, end: &LayerEnd<C>) -> bool {
        let reason = match end {
            LayerEnd::ZeroRttRejected => return self == Self::Replaced,
            LayerEnd::ConnectionClosed(reason) => reason,
        };
        match self {
            Self::ClosedHere => matches!(reason, CloseReason::Local(_)),
            Self::ClosedByPeer => matches!(
                reason,
                CloseReason::Peer(ImmediateClose::Application(close)) if close.code.get().get() == 7
            ),
            Self::DriverDropped => matches!(reason, CloseReason::Aborted(_)) && !panicked(end),
            Self::Panicked => panicked(end),
            Self::Replaced => false,
        }
    }
}

/// A connection whose server takes DATAGRAM frames only if `server_takes`.
fn arguments(server_takes: bool) -> impl Fn(Role) -> DatagramConnectionArgs<QueueConfig> {
    move |role| {
        let mut arguments = DatagramConnectionArgs::recommended();
        if role == Role::Server && !server_takes {
            arguments.transport_parameters = list![None::<MaxDatagramFrameSize>];
        }
        arguments
    }
}

/// Nothing fits, and every send reports the end first, whatever the peer takes.
fn check_writer<S>(writer: &mut DatagramWriter<S>, ending: Ending, when: &str)
where
    S: DatagramSend<Parameters: Default, Destination: From<AnyActiveLinkPath>>,
{
    assert!(
        matches!(writer.datagram_limits(), Err(error) if ending.is(error.end())),
        "{ending:?}, {when}"
    );
    // the second is larger than any peer takes
    for len in [4, 1 << 17] {
        let payload = Bytes::from(vec![0; len]);
        let sent = writer.sync_send_unpin(payload.clone(), ());
        assert!(
            matches!(
                &sent,
                Err(SendError::Receiver { source: SendDatagramError::LayerEnded { source } })
                    if ending.is(source.end())
            ),
            "{len} bytes, {ending:?}, {when}"
        );
        // offered in a slot, it stays there
        let mut slot = Some(Value {
            value: payload,
            metadata: &(),
        });
        let sent = writer.sync_send_item_unpin(&mut slot);
        assert!(
            matches!(&sent, Err(SendDatagramError::LayerEnded { source }) if ending.is(source.end())),
            "{len} bytes, {ending:?}, {when}"
        );
        assert!(slot.is_some(), "{len} bytes, {ending:?}, {when}");
    }
    // an empty slot is answered, with the layer ended too
    let empty = writer.sync_send_item_unpin(&mut None::<Value<Bytes, &()>>);
    assert!(matches!(empty, Ok(None)), "{ending:?}, {when}");
}

/// End the client's layer as `ending` says, with a receive and a ticket
/// waiting, and look at its handles.
fn end_as(ending: Ending, server_takes: bool) {
    let mut layer = None;
    let mut taken_before = None;
    let mut receiving = None;
    let mut settling = None;
    handshake(arguments(server_takes), |run| {
        if layer.is_none() {
            let (Poll::Ready(Ok(client)), Poll::Ready(Ok(_))) = (
                poll_now(run.client_handle.established()),
                poll_now(run.server_handle.established()),
            ) else {
                return false;
            };
            let mut writer = client.datagram_writer();
            assert_eq!(writer.datagram_limits().unwrap().is_some(), server_takes);
            let reader = client.datagram_reader();
            let mut receive = Waiting::new(async move {
                let mut reader = reader;
                reader.receive_item_unpin().await
            });
            assert!(receive.poll().is_pending(), "the server sent nothing");
            receiving = Some(receive);
            // one sent before the peer closes would leave before the end
            if server_takes && ending != Ending::ClosedByPeer {
                let mut ticket = writer
                    .sync_send_unpin(Bytes::from_static(b"waits"), ())
                    .expect("the server takes it");
                let mut settle = Waiting::new(async move {
                    let settlement = ticket.settled().await;
                    (settlement, ticket)
                });
                assert!(settle.poll().is_pending(), "the datagram waits");
                settling = Some(settle);
            }
            taken_before = Some(writer);
            layer = Some(client);
            let root = KeyAddress::<ClientRoot, ClientRoot>::here();
            match ending {
                Ending::ClosedHere => run.client_handle.close(AppClose(7)),
                Ending::ClosedByPeer => run.server_handle.close(AppClose(7)),
                Ending::DriverDropped => return true,
                Ending::Panicked => {
                    let unwound = catch_unwind(AssertUnwindSafe(|| {
                        run.client
                            .borrow_mut()
                            .operate(&root, |_| panic_any(InjectedPanic))
                    }));
                    assert!(unwound.is_err_and(|payload| payload.is::<InjectedPanic>()));
                }
                Ending::Replaced => run
                    .client
                    .borrow_mut()
                    .test_lend::<_, StartInitialPath<ClientChoices, Parts>, _>(
                        &root,
                        |list_pat![requests, _]| {
                            requests.push(NodeRequest::new(
                                root.clone(),
                                ConnectionRequest::test_rebuild_established(),
                            ));
                        },
                    )
                    .expect("the client runs")
                    .expect("the client has its root"),
            }
        }
        let client = layer.as_ref().expect("taken above");
        if poll_now(client.ended()).is_pending() {
            return false;
        }
        let writer = taken_before.as_mut().expect("taken above");
        check_writer(writer, ending, "taken before, as the layer ended");
        check_writer(&mut client.datagram_writer(), ending, "taken then");
        true
    });
    // the drivers were dropped with the run
    let client = layer.expect("the handshake completes");
    let error = client
        .local_max_datagram_frame_size()
        .expect_err("layer ended");
    assert!(ending.is(error.end()), "{ending:?}");
    let mut writer = taken_before.expect("taken with the layer");
    check_writer(&mut writer, ending, "taken before, with the tree gone");
    check_writer(&mut client.datagram_writer(), ending, "with the tree gone");

    let mut receiving = receiving.expect("waits from the start");
    assert!(receiving.wakes() > 0, "the receive is woken, {ending:?}");
    assert!(
        matches!(receiving.poll(), Poll::Ready(Err(error)) if ending.is(error.end())),
        "{ending:?}"
    );
    if let Some(mut settling) = settling {
        assert!(settling.wakes() > 0, "the ticket is woken, {ending:?}");
        let Poll::Ready((settlement, ticket)) = settling.poll() else {
            panic!("the ticket settles, {ending:?}");
        };
        let withdrawn = DatagramWithdrawCause::LayerEnded;
        assert_eq!(settlement, DatagramSettlement::Withdrawn(withdrawn));
        assert_eq!(ticket.state(), DatagramState::Withdrawn(withdrawn));
        assert_eq!(ticket.withdraw(), WithdrawReport::Withdrawn);
    }
}

#[test]
fn the_handles_report_the_end_however_the_layer_ended() {
    for ending in Ending::ALL {
        end_as(ending, true);
    }
}

/// The end comes before what the peer takes: a send after the end of a layer
/// whose peer takes no DATAGRAM frames reports the end too.
#[test]
fn the_end_comes_before_what_the_peer_does_not_take() {
    for ending in Ending::ALL {
        end_as(ending, false);
    }
}
