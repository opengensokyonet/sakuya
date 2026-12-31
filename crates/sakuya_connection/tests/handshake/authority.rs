//! Responsibility for the handshake is independent of polling the transport.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    sync::Arc,
    task::{Context, Poll, Wake, Waker},
};

use bytes::Bytes;
use kasen_handshake::client::{ServerTarget, ticket::ClientTicketStore as _};
use sakuya_connection::{
    connection_driver::ConnectionDriver,
    prelude::*,
    v1::{
        application_handles::connection::ConnectionHandle,
        close::LocalCloseCause,
        handshake::{
            Handshake, HandshakeAccessError, Started,
            transport::{ReceiveQueueGrowthError, Transport as _},
        },
        handshake_done::ClientOnlyStart,
        new_token::ServerOnlyStart,
        retry::ContinueOnRetry,
    },
};
use sakuya_connection_handshake::connection_io::{HandshakeIo, SharedHandshakeIo};
use sakuya_stream_v1::connection::{AbortCause, CloseReason};
use sakuya_test_support::driving::TestHandshake as _;

use super::{
    AddressValidation, CLIENT_DCID, ClientChoices, ClientDriver, FirstFlight, Outer, Parts,
    Routing, SERVER_CID, ServerChoices, TestLink, advance_to, args, cid, common, first_local,
    fixtures::{
        CLIENT_CID, RECEIVE_AREA_BYTES, arrived, client_capacities,
        client_configuration_with_tickets, client_tickets, poll_now,
    },
    link,
    loopback::make_client,
    ms, new_client, new_server, server_capacities, server_configuration, tls_clock,
};

fn reset() {
    common::reset_links();
    common::reset_close_policy();
    common::events::reset();
    advance_to(ms(0));
}

struct Client {
    _routing: Routing,
    started: Started<ClientDriver>,
}

fn client() -> Client {
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let started = make_client(Bytes::new(), &routing, receiver, &link(), None);
    Client {
        _routing: routing,
        started,
    }
}

#[test]
fn transport_alone_leaves_tls_input_to_the_matching_owner() {
    reset();
    let first = client();
    let Started {
        connection,
        mut handshake,
    } = first.started;
    let mut driver =
        sakuya_connection::connection_driver::ConnectionDriver::exclusive(connection).unwrap();
    let other = client();
    let other_driver = Rc::new(RefCell::new(other.started.connection));
    let _other_claim = ConnectionDriver::new(other_driver.clone()).unwrap();
    let other_handle = ConnectionHandle::new(other_driver.clone()).unwrap();
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    assert!(common::take_sent().is_empty());
    let entered = Cell::new(false);
    assert_eq!(
        handshake.interact(&mut *other_driver.borrow_mut(), |_| entered.set(true)),
        Err(HandshakeAccessError::DifferentConnection)
    );
    assert_eq!(
        handshake.interact_shared(&other_handle, |_| entered.set(true)),
        Err(HandshakeAccessError::DifferentConnection)
    );
    assert!(!entered.get());
    assert!(!handshake.is_complete());
    assert!(poll_now(other_handle.closed()).is_pending());
}

#[test]
fn abandoning_before_the_first_poll_ends_the_unsent_client() {
    reset();
    let fixture = client();
    let Started {
        connection,
        handshake,
    } = fixture.started;
    let mut driver =
        sakuya_connection::connection_driver::ConnectionDriver::exclusive(connection).unwrap();
    drop(handshake);
    let Poll::Ready(CloseReason::Local(reason)) = Outer::new().poll(&mut driver) else {
        panic!("an unsent client needs no closing period");
    };
    assert!(matches!(&*reason, LocalCloseCause::HandshakeAbandoned));
    assert!(common::take_sent().is_empty());
}

#[test]
fn a_handshake_given_up_while_it_is_kept_ends_the_unsent_client() {
    reset();
    let fixture = client();
    let Started {
        connection,
        mut handshake,
    } = fixture.started;
    let mut driver =
        sakuya_connection::connection_driver::ConnectionDriver::exclusive(connection).unwrap();
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    let wakes = outer.wakes();
    handshake.abandon();
    assert!(outer.wakes() > wakes);
    // The driver writes the reason. Until then nothing else is done with it.
    assert!(handshake.close_reason().is_none());
    assert_eq!(
        handshake.interact(&mut driver, |_| ()),
        Err(HandshakeAccessError::Closed)
    );
    assert!(outer.poll(&mut driver).is_ready());
    assert!(poll_now(std::future::poll_fn(|cx| handshake.poll_stopped(cx))).is_ready());
    let Some(CloseReason::Local(reason)) = handshake.close_reason() else {
        panic!("this endpoint gave its handshake up");
    };
    assert!(matches!(&*reason, LocalCloseCause::HandshakeAbandoned));
    assert!(common::take_sent().is_empty());
}

thread_local! {
    static KEPT: RefCell<Option<Handshake<ClientDriver>>> = const { RefCell::new(None) };
    static FOUND: RefCell<Vec<bool>> = const { RefCell::new(Vec::new()) };
}

/// Looks for the close reason of the handshake kept as it is woken.
struct LooksForTheReason;

impl Wake for LooksForTheReason {
    fn wake(self: Arc<Self>) {
        let found = KEPT.with_borrow(|handshake| {
            handshake
                .as_ref()
                .is_some_and(|handshake| handshake.close_reason().is_some())
        });
        FOUND.with_borrow_mut(|all| all.push(found));
    }
}

#[test]
fn the_reason_of_a_handshake_given_up_is_there_as_its_task_wakes() {
    reset();
    let fixture = client();
    let Started {
        connection,
        mut handshake,
    } = fixture.started;
    let mut driver =
        sakuya_connection::connection_driver::ConnectionDriver::exclusive(connection).unwrap();
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    let waker = Waker::from(Arc::new(LooksForTheReason));
    assert!(
        handshake
            .poll_stopped(&mut Context::from_waker(&waker))
            .is_pending()
    );
    handshake.abandon();
    KEPT.set(Some(handshake));
    FOUND.take();
    assert!(outer.poll(&mut driver).is_ready());
    drop(KEPT.take());
    assert_eq!(FOUND.take(), [true]);
}

/// Keeps `handshake`, whose task looks for the close reason from here on.
fn keep(mut handshake: Handshake<ClientDriver>) {
    let waker = Waker::from(Arc::new(LooksForTheReason));
    assert!(
        handshake
            .poll_stopped(&mut Context::from_waker(&waker))
            .is_pending()
    );
    KEPT.set(Some(handshake));
    FOUND.take();
}

#[test]
fn the_reason_of_a_close_by_the_application_is_there_as_the_task_wakes() {
    reset();
    let fixture = client();
    let Started {
        connection: driver,
        handshake,
    } = fixture.started;
    let driver = Rc::new(RefCell::new(driver));
    let mut driving = ConnectionDriver::new(driver.clone()).unwrap();
    let handle = ConnectionHandle::new(driver.clone()).unwrap();
    let outer = Outer::new();
    assert!(outer.poll(&mut driving).is_pending());
    keep(handshake);
    handle.close(common::AppClose(3));
    let _ = outer.poll(&mut driving);
    drop(KEPT.take());
    assert_eq!(FOUND.take(), [true]);
}

#[test]
fn the_reason_of_a_dropped_driver_is_there_as_the_task_wakes() {
    for shared in [false, true] {
        reset();
        let fixture = client();
        let Started {
            connection: driver,
            handshake,
        } = fixture.started;
        let outer = Outer::new();
        if shared {
            let mut driver =
                Box::pin(ConnectionDriver::new(Rc::new(RefCell::new(driver))).unwrap());
            assert!(outer.poll(&mut driver).is_pending());
            keep(handshake);
            drop(driver);
        } else {
            let mut driver = ConnectionDriver::exclusive(driver).unwrap();
            assert!(outer.poll(&mut driver).is_pending());
            keep(handshake);
            drop(driver);
        }
        drop(KEPT.take());
        assert_eq!(FOUND.take(), [true], "shared: {shared}");
    }
}

#[test]
fn the_close_reason_is_that_of_the_own_connection_also_without_its_driver() {
    reset();
    let first = client();
    let other = client();
    let Started {
        connection,
        handshake,
    } = first.started;
    let driver =
        sakuya_connection::connection_driver::ConnectionDriver::exclusive(connection).unwrap();
    let other_state = Rc::new(RefCell::new(other.started.connection));
    let _other_claim = ConnectionDriver::new(other_state.clone()).unwrap();
    let other_handle = ConnectionHandle::new(other_state).unwrap();
    other_handle.close(common::AppClose(5));
    assert!(handshake.close_reason().is_none());
    let Some(CloseReason::Local(reason)) = other.started.handshake.close_reason() else {
        panic!("the application closed the other connection");
    };
    assert!(matches!(
        &*reason,
        LocalCloseCause::Application(common::AppClose(5))
    ));
    drop(driver);
    assert!(matches!(
        handshake.close_reason(),
        Some(CloseReason::Aborted(AbortCause::DriverDropped))
    ));
}

#[test]
fn dropping_inside_a_borrow_only_notifies_the_latest_driver_task() {
    reset();
    let fixture = client();
    let started = fixture.started;
    let driver = Rc::new(RefCell::new(started.connection));
    let mut driving = ConnectionDriver::new(driver.clone()).unwrap();
    let handle = ConnectionHandle::new(driver.clone()).unwrap();
    let first = Outer::new();
    let last = Outer::new();
    assert!(first.poll(&mut driving).is_pending());
    assert!(last.poll(&mut driving).is_pending());
    let previous = first.wakes();
    let current = last.wakes();
    {
        let _loan = driver.borrow_mut();
        drop(started.handshake);
    }
    assert_eq!(first.wakes(), previous);
    assert!(last.wakes() > current);
    assert!(poll_now(handle.closed()).is_pending());
    // The application can still win after notification but before poll.
    handle.close(common::AppClose(7));
    let Poll::Ready(CloseReason::Local(reason)) = last.poll(&mut driving) else {
        panic!("application close ends the unsent client");
    };
    assert!(matches!(
        &*reason,
        LocalCloseCause::Application(common::AppClose(7))
    ));
    assert!(common::take_sent().is_empty());
}

#[test]
fn an_already_recorded_close_stops_access_and_wins_over_abandonment() {
    reset();
    let fixture = client();
    let Started {
        connection: driver,
        mut handshake,
    } = fixture.started;
    let shared = Rc::new(RefCell::new(driver));
    let mut driving = ConnectionDriver::new(shared.clone()).unwrap();
    let handle = ConnectionHandle::new(shared.clone()).unwrap();
    handle.close(common::AppClose(17));
    assert_eq!(
        handshake.interact_shared(&handle, |_| ()),
        Err(HandshakeAccessError::Closed)
    );
    drop(handshake);
    let Poll::Ready(CloseReason::Local(reason)) = Outer::new().poll(&mut driving) else {
        panic!("an unsent client ends without sending a close packet");
    };
    assert!(matches!(
        &*reason,
        LocalCloseCause::Application(common::AppClose(17))
    ));
    assert!(common::take_sent().is_empty());
}

#[test]
fn a_stopped_wait_follows_the_driver_and_survives_task_replacement() {
    reset();
    let fixture = client();
    let Started {
        connection,
        mut handshake,
    } = fixture.started;
    let driver =
        sakuya_connection::connection_driver::ConnectionDriver::exclusive(connection).unwrap();
    let first = Outer::new();
    let last = Outer::new();
    assert!(
        handshake
            .poll_stopped(&mut Context::from_waker(first.waker()))
            .is_pending()
    );
    assert!(
        handshake
            .poll_stopped(&mut Context::from_waker(last.waker()))
            .is_pending()
    );
    let previous = first.wakes();
    let current = last.wakes();
    drop(driver);
    assert_eq!(first.wakes(), previous);
    assert!(last.wakes() > current);
    assert!(
        handshake
            .poll_stopped(&mut Context::from_waker(last.waker()))
            .is_ready()
    );
}

#[test]
fn the_initial_receiver_can_grow_but_never_shrinks() {
    reset();
    let fixture = client();
    let Started {
        connection,
        mut handshake,
    } = fixture.started;
    let mut driver =
        sakuya_connection::connection_driver::ConnectionDriver::exclusive(connection).unwrap();
    let larger = RECEIVE_AREA_BYTES * 2;
    let mut grow = |bytes| {
        handshake
            .interact(&mut driver, |transport| {
                transport.ensure_receive_queue_byte_capacity(bytes)
            })
            .unwrap()
    };
    assert!(!grow(RECEIVE_AREA_BYTES).unwrap());
    assert!(grow(larger).unwrap());
    assert!(!grow(RECEIVE_AREA_BYTES).unwrap());
    assert!(matches!(
        grow(usize::MAX),
        Err(ReceiveQueueGrowthError::Capacity { source }) if source.byte_capacity() == usize::MAX
    ));
    assert!(!grow(larger).unwrap());
    assert!(grow(larger + 1).unwrap());
}

#[test]
fn dropping_the_running_function_gives_the_handshake_up() {
    reset();
    let fixture = client();
    let started = fixture.started;
    let shared = Rc::new(RefCell::new(started.connection));
    let mut driving = ConnectionDriver::new(shared.clone()).unwrap();
    let handle = ConnectionHandle::new(shared.clone()).unwrap();
    let clock = tls_clock();
    let tickets = client_tickets(&clock);
    let mut function = client_configuration_with_tickets(&clock, 1, tickets).run_shared(
        SharedHandshakeIo::new(HandshakeIo::new(started.handshake), handle.clone()),
    );
    let outer = Outer::new();
    assert!(outer.poll(&mut driving).is_pending());
    assert!(Outer::new().poll(&mut function).is_pending());
    let before = outer.wakes();
    drop(function);
    assert!(outer.wakes() > before);
    assert!(poll_now(handle.closed()).is_pending());
    let _ = outer.poll(&mut driving);
    assert!(matches!(
        poll_now(handle.closed()),
        Poll::Ready(CloseReason::Local(reason)) if matches!(&*reason, LocalCloseCause::HandshakeAbandoned)
    ));
}

#[test]
fn only_the_client_keeps_reading_after_completion() {
    reset();
    let clock = tls_clock();
    let store = client_tickets(&clock);
    let target = ServerTarget::from_host_name("example.com").unwrap();
    let client_link = link();
    let (client_routing, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let Started {
        connection: driver,
        mut handshake,
    } = new_client(
        args::<ClientChoices, Parts>(
            ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
            AddressValidation::Validated,
            client_capacities(),
            FirstFlight::Datagrams(Vec::new()),
            receiver,
            &client_routing,
            first_local(&CLIENT_CID, 0xc1),
        ),
        TestLink(client_link.clone()),
    );
    let shared = Rc::new(RefCell::new(driver));
    let mut driver = ConnectionDriver::new(shared.clone()).unwrap();
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    assert!(common::take_sent().is_empty());
    let scope = handshake
        .interact(&mut driver, |transport| transport.resumption_scope())
        .unwrap();

    let handle = ConnectionHandle::new(shared.clone()).unwrap();
    let mut io = SharedHandshakeIo::new(HandshakeIo::new(handshake), handle.clone());
    // A host enlarges the receiver before it gives the connection away.
    assert!(
        io.io_mut()
            .with_handle(&handle)
            .interact(|transport| {
                transport.ensure_receive_queue_byte_capacity(RECEIVE_AREA_BYTES * 2)
            })
            .unwrap()
            .unwrap()
    );
    let mut client = client_configuration_with_tickets(&clock, 1, store.clone()).run_shared(io);
    let tls = Outer::new();
    assert!(tls.poll(&mut client).is_pending());
    assert!(poll_now(handle.closed()).is_pending());
    assert!(outer.poll(&mut driver).is_pending());
    let first = common::take_sent();
    assert!(!first.is_empty());

    let server_link = link();
    let (server_routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let started = new_server(
        args::<ServerChoices, Parts>(
            ServerOnlyStart::new(common::TestNewTokenIssuer),
            AddressValidation::NotValidated,
            server_capacities(),
            FirstFlight::Datagrams(
                first
                    .into_iter()
                    .map(|(_, bytes)| arrived(bytes, &server_link))
                    .collect(),
            ),
            receiver,
            &server_routing,
            first_local(&SERVER_CID, 0x5e),
        ),
        TestLink(server_link.clone()),
    );
    let server_state = Rc::new(RefCell::new(started.connection));
    let mut server = ConnectionDriver::new(server_state.clone()).unwrap();
    let mut issuing =
        Some(server_configuration(&clock).run_direct(HandshakeIo::new(started.handshake)));
    let mut cx = Context::from_waker(tls.waker());
    let mut received = false;
    for tick in 0..100 {
        advance_to(ms(tick));
        assert!(outer.poll(&mut server).is_pending());
        if let Some(function) = &mut issuing
            && function(&mut server, &mut cx).is_ready()
        {
            issuing = None;
        }
        assert!(outer.poll(&mut server).is_pending());
        for (_, bytes) in common::take_sent() {
            client_routing.deliver(bytes, &client_link);
        }
        assert!(outer.poll(&mut driver).is_pending());
        assert!(tls.poll(&mut client).is_pending());
        assert!(outer.poll(&mut driver).is_pending());
        for (_, bytes) in common::take_sent() {
            server_routing.deliver(bytes, &server_link);
        }
        if issuing.is_none() && store.take(&target, &scope).is_some() {
            received = true;
            break;
        }
    }
    assert!(received, "the client must receive a real ticket");
    assert!(matches!(
        poll_now(handle.handshake_completed()),
        Poll::Ready(Ok(_))
    ));

    let peer = ConnectionHandle::new(server_state).unwrap();
    assert!(outer.poll(&mut server).is_pending());
    assert!(poll_now(peer.closed()).is_pending());
    let before = outer.wakes();
    drop(client);
    assert!(outer.wakes() > before);
    assert!(poll_now(handle.closed()).is_pending());
    assert!(outer.poll(&mut driver).is_pending());
    assert!(matches!(
        poll_now(handle.closed()),
        Poll::Ready(CloseReason::Local(reason)) if matches!(&*reason, LocalCloseCause::HandshakeAbandoned)
    ));
    assert!(poll_now(peer.closed()).is_pending());
}

#[test]
fn a_drop_of_the_ended_tree_finds_the_connection_closed() {
    reset();
    let Started {
        connection: driver,
        handshake,
    } = client().started;
    let shared = Rc::new(RefCell::new(driver));
    let mut driving = ConnectionDriver::new(shared.clone()).unwrap();
    let handle = ConnectionHandle::new(shared.clone()).unwrap();

    let outer = Outer::new();
    assert!(outer.poll(&mut driving).is_pending());

    let found = Rc::new(RefCell::new(Vec::new()));
    common::on_link_wait_drop(Some(Rc::new({
        let (found, handle) = (Rc::clone(&found), handle.clone());
        let handshake = RefCell::new(handshake);
        move || {
            let access = handshake.borrow_mut().interact_shared(&handle, |_| ());
            found.borrow_mut().push(access);
        }
    })));
    handle.close(common::AppClose(7));
    assert!(outer.poll(&mut driving).is_ready());
    let found = found.take();
    common::on_link_wait_drop(None);

    assert!(!found.is_empty(), "the tree is dropped as the future ends");
    assert!(
        found
            .iter()
            .all(|access| *access == Err(HandshakeAccessError::Closed)),
        "{found:?}"
    );
}
