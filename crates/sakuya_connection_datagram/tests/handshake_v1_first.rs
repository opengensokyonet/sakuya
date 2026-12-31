//! DATAGRAM and bidirectional streams over an in-memory connection pair.
#![recursion_limit = "1024"]

include!("handshake/pair.rs");

use datagram::owned::{OwnedDatagramQueuesConfig, OwnedDatagramQueuesFamily};
type QueueConfig = OwnedDatagramQueuesConfig;
type QueueFamily = OwnedDatagramQueuesFamily;
/// A handle of the queues in the connection borrows it for each operation.
const BORROWS_FOR_AN_OPERATION: usize = 1;
type ClientStrategy<I> = panic_planner::PanicStrategy<I>;

pair!([v1::Part, datagram::Part]; |v1, datagram| list![v1, datagram]; ordinary);

#[path = "handshake/after_end.rs"]
mod after_end;
#[path = "handshake/datagram.rs"]
mod cases;
#[path = "handshake/continued.rs"]
mod continued;
#[path = "handshake/hooked.rs"]
mod hooked;
#[path = "handshake/panic_planner.rs"]
mod panic_planner;
#[path = "handshake/payload_size.rs"]
mod payload_size;
#[path = "handshake/readers.rs"]
mod readers;
#[path = "handshake/send_and_release.rs"]
mod send_and_release;
#[path = "handshake/unread.rs"]
mod unread;

#[test]
fn dispatch_requires_the_datagram_error_slot() {
    use datagram::driver::ReceiveDatagram;
    use nitori_driver::capability::DispatchRun;
    use sakuya_connection::{
        clock::InstantOf,
        dispatch::{DispatchFacts, FrameReceivers},
        error::{ConnectionErrorOf, ConnectionErrorPosition},
        share::LinkPathIdentifierOf,
    };
    struct CanDispatch;
    use sakuya_wire_datagram::DatagramFrame;

    type Packet =
        DispatchFacts<InstantOf<ClientChoices>, LinkPathIdentifierOf<ClientChoices, Parts>>;
    type Receiver<I> = ReceiveDatagram<ClientChoices, Parts, I>;
    type DatagramSlot = <Parts as ConnectionErrorPosition<datagram::Part>>::Index;
    type BaseSlot = <Parts as ConnectionErrorPosition<v1::Part>>::Index;

    trait Probe<Marker> {
        fn check() {}
    }
    impl<R> Probe<()> for R {}
    impl<R> Probe<CanDispatch> for R where
        R: DispatchRun<
                FrameReceivers,
                DatagramFrame<&'static [u8]>,
                (&'static Packet, bool),
                Result<(), ConnectionErrorOf<Parts>>,
            >
    {
    }

    <Receiver<DatagramSlot> as Probe<CanDispatch>>::check();
    // If the same receiver could dispatch into the base part's error slot,
    // both implementations would match and the marker would be ambiguous.
    <Receiver<BaseSlot> as Probe<_>>::check();
}

/// The driver still sends the published payload if the connection lender
/// unwinds after notifying the planner, before returning the ticket.
#[test]
fn a_send_survives_a_panicking_post_borrow_hook() {
    use bytes::Bytes;
    use datagram::application::Datagrams;
    use fixtures::poll_now;
    use nitori_io::prelude::*;
    use sakuya_connection::{prelude::*, v1::application_handles::connection::ConnectionHandle};
    use std::{
        panic::{AssertUnwindSafe, catch_unwind},
        task::Poll,
    };

    let mut sent = false;
    loopback::handshake(
        |_| DatagramConnectionArgs::recommended(),
        |run| {
            if !sent {
                let connection = hooked::Hooked::new(run.client.clone());
                let handle = ConnectionHandle::new(connection.clone()).unwrap();
                let Poll::Ready(Ok(layer)) = poll_now(handle.established()) else {
                    return false;
                };
                let mut writer = layer.datagram_writer();
                connection.after_the_next_borrow(|| panic!("send loan released"));
                let panic = catch_unwind(AssertUnwindSafe(|| {
                    writer.sync_send_unpin(Bytes::from_static(b"published"), ())
                }))
                .unwrap_err();
                assert_eq!(panic.downcast_ref::<&str>(), Some(&"send loan released"));
                sent = true;
            }
            let Poll::Ready(Ok(server)) = poll_now(run.server_handle.established()) else {
                return false;
            };
            let Poll::Ready(received) = poll_datagram(&mut server.datagram_reader()) else {
                return false;
            };
            assert_eq!(received.unwrap().value, b"published".as_slice());
            true
        },
    );
}

/// If post-publication notification panics inside the layer loan, the host
/// lock is not poisoned and dropping the undelivered ticket cleans up without
/// triggering a second panic on a poison-refusing host wrapper.
#[test]
fn a_notification_panic_does_not_poison_a_refusing_host_when_dropping_the_ticket() {
    use bytes::Bytes;
    use datagram::application::Datagrams;
    use fixtures::poll_now;
    use nitori_io::prelude::*;
    use nitori_sync::SharedState;
    use sakuya_connection::{prelude::*, v1::application_handles::connection::ConnectionHandle};
    use std::{
        panic::{AssertUnwindSafe, catch_unwind},
        rc::Rc,
        sync::Mutex,
        task::Poll,
    };

    #[derive(Clone)]
    struct RefusedPoisoned<S> {
        inner: S,
        lock: Rc<Mutex<()>>,
    }

    impl<S: SharedState> nitori_sync::MutState for RefusedPoisoned<S> {
        type State = S::State;

        fn with_mut<R>(&mut self, op: impl FnOnce(&mut Self::State) -> R) -> R {
            nitori_sync::SharedState::with(self, op)
        }
    }

    impl<S: SharedState> SharedState for RefusedPoisoned<S> {
        fn with<R>(&self, op: impl FnOnce(&mut Self::State) -> R) -> R {
            let _held = self.lock.try_lock().expect("a lock no panic poisoned");
            self.inner.with(op)
        }
    }

    loopback::handshake(
        |_| DatagramConnectionArgs::recommended(),
        |run| {
            let host = RefusedPoisoned {
                inner: run.client.clone(),
                lock: Rc::new(Mutex::new(())),
            };
            let handle = ConnectionHandle::new(host.clone()).unwrap();
            let Poll::Ready(Ok(layer)) = poll_now(handle.established()) else {
                return false;
            };
            let mut writer = layer.datagram_writer();
            panic_planner::panic_on_intents_changed();
            let panic = catch_unwind(AssertUnwindSafe(|| {
                writer.sync_send_unpin(Bytes::from_static(b"published"), ())
            }))
            .unwrap_err();
            assert!(panic.is::<loopback::InjectedPanic>());
            // The host mutex stayed unpoisoned, and the layer ended cleanly.
            assert!(writer.datagram_limits().is_err());
            true
        },
    );
}
