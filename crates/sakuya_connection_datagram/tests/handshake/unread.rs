//! What the queues of a client's layer left is read in order by whoever
//! enters the connection while its tree is being dropped: with the driving
//! future, or by the first entry after a panic.

use crate::poll_datagram;
use nitori_io::prelude::*;
use std::{
    cell::RefCell,
    num::NonZeroUsize,
    panic::{AssertUnwindSafe, catch_unwind, panic_any},
    pin::Pin,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll, Wake, Waker},
};

use bytes::Bytes;
use nitori_driver::structure::KeyAddress;
use sakuya_connection::{kind::Connection, prelude::*};
use sakuya_connection_datagram::{
    DatagramConnectionArgs, DatagramOverflow, DatagramQueueBounds,
    application::{Datagrams, DroppedDatagrams},
    send::{DatagramSettlement, DatagramState, DatagramWithdrawCause},
};
use sakuya_var_int::VarInt;
use sakuya_wire_datagram::MaxDatagramFrameSize;
use sakuya_wire_v1::role::Role;

use crate::{
    BORROWS_FOR_AN_OPERATION, ClientChoices, Parts, QueueConfig,
    fixtures::poll_now,
    loopback::{InjectedPanic, handshake},
};

thread_local! {
    /// What the next wake of [`EntersOnce`] does.
    static ON_WAKE: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
}

struct EntersOnce;

impl Wake for EntersOnce {
    fn wake(self: Arc<Self>) {
        if let Some(enter) = ON_WAKE.take() {
            enter();
        }
    }
}

/// The client takes two datagrams at most, and refuses more.
fn two_for_the_client(role: Role) -> DatagramConnectionArgs<QueueConfig> {
    let receive = match role {
        Role::Client => DatagramQueueBounds {
            datagrams: NonZeroUsize::new(2).expect("not zero"),
            bytes: 1024,
            overflow: DatagramOverflow::RejectNew,
        },
        Role::Server => DatagramQueueBounds::default(),
    };
    DatagramConnectionArgs {
        transport_parameters: sakuya_wire::parts::list![Some(MaxDatagramFrameSize::new(
            VarInt::from_u32(65535)
        ))],
        queues: QueueConfig {
            receive,
            ..QueueConfig::default()
        },
        resumed_parameters_policy: Default::default(),
    }
}

/// What one entry saw: the datagram it read, or `None` for the layer's end,
/// the count of those dropped, where the acknowledged datagram stands, and
/// where the one that waited does.
type Seen = (Option<Bytes>, u64, DatagramState, DatagramState);

/// How the client's tree comes to be dropped.
#[derive(Clone, Copy, PartialEq)]
enum Ending {
    /// With the future that drives the connection.
    DriverDropped,
    /// By the first entry after an operation panicked.
    Panicked,
}

/// Leave the client two datagrams unread, one refused, one of its own
/// acknowledged and two waiting, then end it as `ending` says: what the
/// entries saw, in the order they left the connection, and whether each ran
/// from within the drop of the tree.
fn seen_as_the_tree_is_dropped(ending: Ending) -> Vec<(bool, Seen)> {
    let seen = Rc::new(RefCell::new(Vec::new()));
    let mut sent = false;
    let mut acknowledged = None;
    let mut settled = false;
    let mut look: Option<Rc<dyn Fn(bool)>> = None;
    let mut waiting: Option<Pin<Box<dyn Future<Output = DatagramSettlement>>>> = None;
    handshake(two_for_the_client, |run| {
        let (Poll::Ready(Ok(client)), Poll::Ready(Ok(server))) = (
            poll_now(run.client_handle.established()),
            poll_now(run.server_handle.established()),
        ) else {
            return false;
        };
        if !sent {
            for payload in [&b"one"[..], b"two", b"three"] {
                server
                    .datagram_writer()
                    .sync_send_unpin(Bytes::from_static(payload), ())
                    .expect("the client announced support");
            }
            acknowledged = Some(
                client
                    .datagram_writer()
                    .sync_send_unpin(Bytes::from_static(b"acknowledged"), ())
                    .expect("the server announced support"),
            );
            sent = true;
        }
        if !settled
            && let Some(ticket) = &mut acknowledged
            && let Poll::Ready(settlement) = poll_now(ticket.settled())
        {
            assert_eq!(settlement, DatagramSettlement::Acknowledged);
            settled = true;
        }
        if !settled || client.dropped_datagrams() != 1 {
            return false;
        }

        let acknowledged = acknowledged.take().expect("sent above");
        let [waits, mut wakes] = [&b"waits"[..], b"wakes"].map(|payload| {
            client
                .datagram_writer()
                .sync_send_unpin(Bytes::from_static(payload), ())
                .expect("the server announced support")
        });
        let entry: Rc<dyn Fn(bool)> = Rc::new({
            let seen = Rc::clone(&seen);
            // taken before the end, so that the first entry after it is the
            // one that reads
            let reader = client.datagram_reader();
            move |within| {
                let read = match poll_datagram(&mut reader.clone()) {
                    Poll::Ready(read) => read.ok().map(|read| read.value),
                    Poll::Pending => panic!("the layer ended"),
                };
                let entry = (
                    read,
                    client.dropped_datagrams(),
                    acknowledged.state(),
                    waits.state(),
                );
                seen.borrow_mut().push((within, entry));
            }
        });
        // The queues wake whoever waits for a datagram to settle as they
        // are dropped with the tree.
        let mut settling = Box::pin(async move { wakes.settled().await });
        let waker = Waker::from(Arc::new(EntersOnce));
        assert!(
            settling
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        waiting = Some(settling);
        ON_WAKE.set(Some(Box::new({
            let entry = Rc::clone(&entry);
            move || entry(true)
        })));
        if ending == Ending::Panicked {
            let unwound = catch_unwind(AssertUnwindSafe(|| {
                run.client.borrow_mut().operate(
                    &KeyAddress::<
                        Connection<ClientChoices, Parts>,
                        Connection<ClientChoices, Parts>,
                    >::here(),
                    |_| panic_any(InjectedPanic),
                )
            }));
            assert!(unwound.is_err_and(|payload| payload.is::<InjectedPanic>()));
            entry(false);
        }
        look = Some(entry);
        true
    });
    assert!(
        ON_WAKE.with_borrow(Option::is_none),
        "the drop of the tree woke the ticket's wait"
    );
    let look = look.expect("the datagrams were sent");
    look(false);
    look(false);
    drop(waiting);
    seen.take()
}

/// An entry that read `datagram`, with the rest as the layer left it.
fn read(datagram: Option<&'static [u8]>) -> Seen {
    (
        datagram.map(Bytes::from_static),
        1,
        DatagramState::Acknowledged,
        DatagramState::Withdrawn(DatagramWithdrawCause::LayerEnded),
    )
}

#[test]
fn what_was_left_unread_is_read_as_the_tree_of_a_dropped_driver_is_dropped() {
    assert_eq!(
        seen_as_the_tree_is_dropped(Ending::DriverDropped),
        [
            (true, read(Some(b"one"))),
            (false, read(Some(b"two"))),
            (false, read(None)),
        ]
    );
}

/// The entry that finds the panic drops the tree on its way out, from where the
/// second one enters. A reader of queues in the connection reads what they left
/// once its borrow is over, so the second entry comes before it; one of the
/// locked queues reads first, as its receive borrows nothing.
#[test]
fn what_was_left_unread_is_read_as_the_tree_is_dropped_after_a_panic() {
    let [within, finds]: [&[u8]; 2] = if BORROWS_FOR_AN_OPERATION == 0 {
        [b"two", b"one"]
    } else {
        [b"one", b"two"]
    };
    assert_eq!(
        seen_as_the_tree_is_dropped(Ending::Panicked),
        [
            (true, read(Some(within))),
            (false, read(Some(finds))),
            (false, read(None)),
            (false, read(None)),
        ]
    );
}
