//! Change the client's component type with an actual borrowed send in progress.

use super::*;
use common::SendOutcome;
use nitori_driver::{driver::ViewField, need::ComponentWaker};
use nitori_driver_timer::TimerTable;
use sakuya_connection::{
    kind::{ConnectionPriority, LinkPath, LogicalPath, Open, Recovery},
    v1::{idle::IdleTimeout, pto::ProbeTimeout},
};
use sakuya_stream_v1::connection::CloseReason;
use std::time::Duration;

type Storage = nitori_sync::Exclusive<Connection<Client>>;
type Selected =
    Running<Storage, SelectedStreams<ClientChoices, Parts, OwnedStreamSetFamily>, InDriver>;
type Timers = TimerTable<TestClock, ConnectionPriority>;

fn first_probe(driver: &mut ConnectionEntry<'_, '_, '_, Client>, link: &TestLinkId) -> Duration {
    let at = LogicalPath::<ClientChoices, Parts>::below(
        PATH,
        KeyAddress::below::<LinkPath<ClientChoices, Parts>, _, _>(
            link.clone(),
            KeyAddress::child::<Recovery<ClientChoices, Parts>, _>(()),
        ),
    );
    driver
        .operate(&at, |view| {
            let key = ViewField::<ProbeTimeout<Duration>>::waker(&view);
            ViewField::<Timers>::field(&view)
                .get(&key)
                .expect("the ClientHello armed the PTO")
        })
        .unwrap()
        .unwrap()
}

#[derive(Debug, PartialEq, Eq)]
struct Idle {
    key: ComponentWaker,
    deadline: Duration,
}

fn idle(driver: &mut ConnectionEntry<'_, '_, '_, Client>) -> Idle {
    driver
        .operate(&Open::<ClientChoices, Parts>::at(), |view| {
            let key = ViewField::<IdleTimeout<Duration>>::waker(&view);
            let deadline = ViewField::<Timers>::field(&view)
                .get(&key)
                .expect("idle timer armed");
            assert_eq!(
                ViewField::<IdleTimeout<Duration>>::field(&view).deadline(Duration::checked_add),
                Some(deadline)
            );
            Idle { key, deadline }
        })
        .unwrap()
        .unwrap()
}

struct Flight {
    client: Selected,
    flow: Option<DirectFunction<Client>>,
    client_link: TestLinkId,
    client_routing: Routing,
    previous: Outer,
    server: Direct<ServerDriver>,
    server_link: TestLinkId,
    server_routing: Routing,
    server_outer: Outer,
    held: Vec<Bytes>,
    timer: Idle,
}

fn select_during_send() -> Flight {
    common::reset_links();
    events::reset();
    advance_to(ms(0));
    let clock = tls_clock();
    let (started, client_routing, client_link) = start_client();
    let mut flow =
        Some(client_configuration(&clock, 1).run_direct(HandshakeIo::new(started.handshake)));
    let mut client = Running::new(ConnectionDriver::exclusive(started.connection).unwrap());
    let previous = Outer::new();
    let mut cx = Context::from_waker(previous.waker());
    assert!(poll_client!(client, flow, cx).is_pending());
    let first = common::take_sent();
    assert!(!first.is_empty());
    common::take_batch_sizes();

    // Delay the accepted flight in the network. Only the subsequent PTO
    // batch is held by the link; the peer never sees unaccepted bytes.
    let probe = client.with_driver(|driver| first_probe(driver, &client_link));
    assert!(probe > common::now());
    common::watch_next_held_batch();
    common::plan_sends([SendOutcome::Hold(usize::MAX)]);
    let before = previous.wakes();
    advance_to(probe);
    assert!(
        previous.wakes() > before,
        "the client timer must wake the waiting driver"
    );
    assert!(client.poll_step(&mut cx).is_pending());
    let held = common::take_held_batch();
    assert!(
        !held.is_empty(),
        "the probe send must have returned Pending"
    );
    assert_eq!(common::take_batch_sizes(), [held.len()]);
    assert!(common::take_sent().is_empty());

    let server_link = link();
    let datagrams = first
        .into_iter()
        .map(|(_, bytes)| arrived(bytes, &server_link))
        .collect();
    let (mut server, server_routing) = start_server(&clock, datagrams, &server_link);
    let server_outer = Outer::new();
    for tick in 0..=100 {
        advance_to(probe + ms(tick));
        poll_and_deliver(&server_outer, &mut server, &client_routing, &client_link);
        common::take_batch_sizes(); // server only
        let result = poll_client!(client, flow, cx);
        assert!(
            common::take_batch_sizes().is_empty(),
            "the client started another send"
        );
        assert!(
            common::take_sent().is_empty(),
            "the link still holds the batch"
        );
        if let Poll::Ready(selection) = result {
            assert_eq!(selection.unwrap(), Selection::Established);
            break;
        }
        assert!(tick < 100, "the server flight must suffice for selection");
    }

    let timer = client.with_driver(idle);
    let wakes = previous.wakes();
    let mut client = client
        .select(
            UseStreams::<OwnedStreamSetFamily>::new(Default::default()),
            InDriver,
        )
        .unwrap();
    assert!(
        previous.wakes() > wakes,
        "selection must wake the previous owner"
    );
    assert_eq!(client.with_driver(idle), timer);
    assert!(common::take_sent().is_empty());
    assert!(common::take_batch_sizes().is_empty());
    Flight {
        client,
        flow,
        client_link,
        client_routing,
        previous,
        server,
        server_link,
        server_routing,
        server_outer,
        held,
        timer,
    }
}

#[test]
fn the_original_held_batch_finishes_once_and_the_receiver_wakes_for_the_peer() {
    let Flight {
        mut client,
        mut flow,
        client_link,
        client_routing,
        previous,
        mut server,
        server_link,
        server_routing,
        server_outer,
        held,
        ..
    } = select_during_send();

    // Give the new task a chance to replace the waker of the same link
    // future. Recreating that future would call TestLink::send again.
    let owner = Outer::new();
    let mut cx = Context::from_waker(owner.waker());
    assert!(client.poll_step(&mut cx).is_pending());
    assert!(common::take_batch_sizes().is_empty());
    assert!(common::take_sent().is_empty());
    let old = previous.wakes();
    let wakes = owner.wakes();
    common::release_held_send();
    assert_eq!(previous.wakes(), old);
    assert!(
        owner.wakes() > wakes,
        "release must wake the new task before it polls"
    );
    assert!(poll_client!(client, flow, cx).is_pending());
    let mut accepted = common::take_sent();
    assert!(accepted.len() >= held.len());
    for ((at, actual), expected) in accepted.iter().zip(&held) {
        assert_eq!(*at, common::now());
        assert_eq!(actual, expected);
    }
    assert!(common::take_given_up().is_empty());

    let mut seen = Vec::new();
    let mut received = false;
    let start = common::now();
    for tick in 0..=100 {
        for (_, bytes) in accepted.drain(..) {
            seen.push(bytes.clone());
            server_routing.deliver(bytes, &server_link);
        }
        advance_to(start + ms(tick));
        assert!(server_outer.poll(&mut server).is_pending());
        let replies = common::take_sent();
        if !replies.is_empty() {
            let before = owner.wakes();
            for (_, bytes) in replies {
                client_routing.deliver(bytes, &client_link);
            }
            if !received {
                assert!(
                    owner.wakes() > before,
                    "the registered receive must wake its task"
                );
                received = true;
            }
        }
        assert!(poll_client!(client, flow, cx).is_pending());
        accepted = common::take_sent();
        let client_done = client.with_driver(|driver| {
            handshake_complete!(*driver, ClientRoot, ClientChoices, Parts, Role::Client)
        });
        let server_done =
            handshake_complete!(*server, ServerRoot, ServerChoices, Parts, Role::Server);
        if client_done && server_done {
            break;
        }
        assert!(tick < 100, "both sides must confirm the handshake");
    }
    assert!(received);
    seen.extend(accepted.into_iter().map(|(_, bytes)| bytes));
    for original in held {
        assert_eq!(seen.iter().filter(|sent| **sent == original).count(), 1);
    }
}

#[test]
fn the_idle_deadline_set_before_selection_still_ends_the_connection() {
    let mut flight = select_during_send();
    let owner = Outer::new();
    let mut cx = Context::from_waker(owner.waker());
    // No further peer input or send receipt may restart the idle interval.
    assert!(flight.client.poll_step(&mut cx).is_pending());
    assert_eq!(flight.client.with_driver(idle), flight.timer);
    assert!(common::take_batch_sizes().is_empty());
    let wakes = owner.wakes();
    advance_to(flight.timer.deadline);
    assert!(
        owner.wakes() > wakes,
        "the deadline wakes the new owner without I/O"
    );
    assert!(matches!(
        flight.client.poll_step(&mut cx),
        Poll::Ready(Err(CloseReason::IdleTimeout))
    ));
    assert!(common::take_sent().is_empty());
}
