use std::{task::Poll, time::Duration};

use nitori_driver::{driver::ViewField, request::NodeRequest, structure::KeyAddress};
use nitori_driver_timer::TimerTable;
use nitori_hetero::{List, list_pat};
use sakuya_connection::{
    kind::{ConnectionPriority, ConnectionRequest, Established},
    role::LinkPathRole,
    v1::{
        amplification::AddressValidation::NotValidated,
        close::LocalCloseCause,
        events::{CloseTrigger, EventInitiator},
        idle::IdleTimeout,
    },
};
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind,
    pto::probe_timeout,
    rtt::{INITIAL_RTT, RttEstimate},
};
use sakuya_stream_v1::connection::{AbortCause, CloseReason};
use sakuya_test_support::connection_driver::ServerChoices;
use sakuya_wire_v1::role::Role;

use crate::{
    common::{self, AppClose, Outer, TestClock, advance_to, events, ms},
    fixtures::{Client, Parts, Server, ServerCause, ServerRoot},
    handshake::{link, poll_now},
};

fn assert_application_close(reason: &CloseReason<ServerCause>, code: u32) {
    assert!(
        matches!(
            reason,
            CloseReason::Local(cause)
                if matches!(**cause, LocalCloseCause::Application(AppClose(found)) if found == code)
        ),
        "{reason:?}"
    );
}

fn closed(server: &Server) -> CloseReason<ServerCause> {
    match poll_now(server.handle.closed()) {
        Poll::Ready(reason) => reason,
        Poll::Pending => panic!("the connection has not reported a close"),
    }
}

fn assert_link_ended(server: &Server) {
    let reason = closed(server);
    assert!(
        matches!(reason, CloseReason::Local(cause) if matches!(*cause, LocalCloseCause::LinkEnded(()))),
    );
}

#[test]
fn the_connection_handle_gives_the_idle_timeout_of_a_connection_that_ended_at_once() {
    let mut client = Client::new();
    assert_eq!(Outer::new().poll(&mut client.driver), Poll::Pending);
    let first_flight = common::take_sent();
    assert!(!first_flight.is_empty(), "the client sent a ClientHello");

    let mut server = Server::new(NotValidated, &[]);
    advance_to(ms(5));
    for (_, datagram) in first_flight {
        server.routing.deliver(datagram, &server.link);
    }
    assert_eq!(server.poll(), Poll::Pending);
    assert!(poll_now(server.handle.closed()).is_pending());
    assert!(poll_now(server.handle.handshake_completed()).is_pending());

    // The server learns the smaller peer timeout from the ClientHello.
    // The client's Finished stays absent, so the handshake is still pending.
    let deadline = server
        .connection
        .borrow_mut()
        .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
            let waker = ViewField::<IdleTimeout<Duration>>::waker(&view);
            let list_pat![idle, timers] =
                view.into_fields::<List![IdleTimeout<Duration>, TimerTable<TestClock, ConnectionPriority>]>();
            assert_eq!(idle.local(), Some(ms(30_000)));
            assert_eq!(idle.peer(), Some(ms(10_000)));
            assert_eq!(idle.deadline(Duration::checked_add), Some(ms(10_005)));
            timers.get(&waker).expect("the Initial armed the idle timer")
        })
        .unwrap()
        .unwrap();
    assert_eq!(deadline, ms(10_005));
    common::take_sent();
    advance_to(deadline - ms(1));
    assert_eq!(server.poll(), Poll::Pending);
    assert!(common::take_sent().iter().all(|(at, _)| *at < deadline));
    advance_to(deadline);
    assert_eq!(server.poll(), Poll::Ready(()));
    assert!(matches!(closed(&server), CloseReason::IdleTimeout));
    assert!(matches!(
        poll_now(server.handle.handshake_completed()),
        Poll::Ready(Err(error)) if matches!(error.reason(), CloseReason::IdleTimeout)
    ));
    assert!(common::take_sent().is_empty());
}

#[test]
fn the_end_of_the_last_link_ends_the_connection_at_once_with_nothing_sent() {
    let mut server = Server::new(NotValidated, &[]);
    assert_eq!(server.poll(), Poll::Pending);
    assert!(server.has_recovery(&server.link));
    assert!(server.has_entry(&server.link));

    advance_to(ms(10));
    common::end_link(&server.link);
    assert_eq!(server.poll(), Poll::Ready(()));
    assert_link_ended(&server);
    assert!(common::take_sent().is_empty());
    assert!(common::take_adjusted_levels().is_empty());
}

#[test]
fn the_end_of_one_link_ends_its_link_paths_and_the_connection_goes_on() {
    let mut server = Server::new(NotValidated, &[]);
    assert_eq!(server.poll(), Poll::Pending);
    advance_to(ms(10));
    let candidate = link();
    server.add_link(&candidate, LinkPathRole::Candidate);
    assert_eq!(server.role(&candidate), Some(LinkPathRole::Candidate));
    assert!(server.has_entry(&candidate));

    advance_to(ms(20));
    common::end_link(&candidate);
    assert_eq!(server.poll(), Poll::Pending);
    assert_eq!(server.role(&candidate), None);
    assert!(!server.has_entry(&candidate));
    assert_eq!(server.role(&server.link), Some(LinkPathRole::Active));
    assert!(server.has_recovery(&server.link));
    assert!(poll_now(server.handle.closed()).is_pending());

    advance_to(ms(30));
    common::end_link(&server.link);
    assert_eq!(server.poll(), Poll::Ready(()));
    assert_link_ended(&server);
}

#[test]
fn the_end_of_the_active_link_leaves_the_candidate_and_the_connection_open() {
    let mut server = Server::new(NotValidated, &[]);
    assert_eq!(server.poll(), Poll::Pending);
    advance_to(ms(10));
    let candidate = link();
    server.add_link(&candidate, LinkPathRole::Candidate);
    assert!(server.has_recovery(&server.link));

    advance_to(ms(20));
    common::end_link(&server.link);
    assert_eq!(server.poll(), Poll::Pending);
    assert_eq!(server.role(&server.link), None);
    assert!(!server.has_recovery(&server.link));
    assert!(!server.has_entry(&server.link));
    assert_eq!(server.role(&candidate), Some(LinkPathRole::Candidate));
    assert!(server.has_entry(&candidate));
    assert!(poll_now(server.handle.closed()).is_pending());
}

#[test]
fn a_link_that_ends_while_the_connection_closes_keeps_the_first_reason() {
    let mut server = Server::new(NotValidated, &[]);
    assert_eq!(server.poll(), Poll::Pending);
    advance_to(ms(20));
    server.handle.close(AppClose(7));
    assert_eq!(server.poll(), Poll::Pending);
    assert!(matches!(
        server.role(&server.link),
        Some(LinkPathRole::Closing(_))
    ));

    advance_to(ms(21));
    common::end_link(&server.link);
    assert_eq!(server.poll(), Poll::Ready(()));
    assert_application_close(&closed(&server), 7);
    assert!(common::take_sent().is_empty());
}

#[test]
fn the_connection_handle_gives_the_close_of_a_client_that_ended_at_once() {
    let mut client = Client::new();
    client.handle.close(AppClose(9));
    assert_eq!(Outer::new().poll(&mut client.driver), Poll::Ready(()));
    let application_close = |reason: &CloseReason<_>| {
        matches!(
            reason,
            CloseReason::Local(cause)
                if matches!(**cause, LocalCloseCause::Application(AppClose(9)))
        )
    };
    let closed = poll_now(client.handle.closed());
    assert!(
        matches!(&closed, Poll::Ready(reason) if application_close(reason)),
        "{closed:?}"
    );
    assert!(matches!(
        poll_now(client.handle.handshake_completed()),
        Poll::Ready(Err(error)) if application_close(error.reason())
    ));
    assert!(common::take_sent().is_empty());
}

fn initial_closing_period() -> Duration {
    probe_timeout(
        &RttEstimate::initial(INITIAL_RTT),
        ms(1),
        PacketNumberSpaceKind::ApplicationData,
        ms(25),
        0,
    ) * 3
}

#[test]
fn a_close_of_this_side_closes_the_link_paths_and_ends_the_connection_after_them() {
    let mut server = Server::new(NotValidated, &[]);
    assert_eq!(server.poll(), Poll::Pending);
    advance_to(ms(10));
    let candidate = link();
    server.add_link(&candidate, LinkPathRole::Candidate);

    // Supply an established layer and a second path to observe both lifetimes.
    let root = KeyAddress::<ServerRoot, ServerRoot>::here();
    let layer =
        KeyAddress::<ServerRoot, ServerRoot>::child::<Established<ServerChoices, Parts>, _>(());
    server
        .connection
        .borrow_mut()
        .operate(&root, |view| {
            view.requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddEstablished,
            ));
        })
        .unwrap()
        .unwrap();
    assert_eq!(
        server.connection.borrow_mut().operate(&layer, |_| ()),
        Ok(Some(()))
    );

    advance_to(ms(20));
    server.handle.close(AppClose(7));
    assert_eq!(server.poll(), Poll::Pending);
    let end = ms(20) + initial_closing_period();
    assert_eq!(server.role(&server.link), Some(LinkPathRole::Closing(end)));
    assert!(!server.has_recovery(&server.link));
    assert_eq!(server.role(&candidate), None);
    assert!(!server.has_entry(&candidate));
    assert_eq!(
        server.connection.borrow_mut().operate(&layer, |_| ()),
        Ok(None)
    );
    assert_application_close(&closed(&server), 7);

    advance_to(end - ms(1));
    assert_eq!(server.poll(), Poll::Pending);
    advance_to(end);
    assert_eq!(server.poll(), Poll::Ready(()));
    assert_application_close(&closed(&server), 7);
}

#[test]
fn a_close_the_application_asks_for_wakes_the_connection_and_closes_it() {
    let mut server = Server::new(NotValidated, &[]);
    assert_eq!(server.poll(), Poll::Pending);
    let request = server.close_requests();
    advance_to(ms(20));
    let wakes = server.outer.wakes();
    std::thread::spawn(move || {
        request.request(AppClose(9));
        request.request(AppClose(10));
    })
    .join()
    .expect("the thread requesting a close");
    assert_eq!(server.outer.wakes(), wakes + 1);

    assert_eq!(server.poll(), Poll::Pending);
    let end = ms(20) + initial_closing_period();
    assert_eq!(server.role(&server.link), Some(LinkPathRole::Closing(end)));
    assert!(!server.has_recovery(&server.link));
    advance_to(end);
    assert_eq!(server.poll(), Poll::Ready(()));
    assert_application_close(&closed(&server), 9);
}

#[test]
fn a_close_asked_for_once_another_reason_is_written_is_dropped() {
    let mut server = Server::new(NotValidated, &[]);
    assert_eq!(server.poll(), Poll::Pending);
    advance_to(ms(20));
    server.handle.close(AppClose(7));
    assert_eq!(server.poll(), Poll::Pending);
    let recorded = events::recorded(Role::Server);

    server.close_requests().request(AppClose(9));
    assert_eq!(server.poll(), Poll::Pending);
    assert_eq!(events::recorded(Role::Server), recorded);
    drop(server.driver);
    let Poll::Ready(reason) = poll_now(server.handle.closed()) else {
        panic!("the first close reason remains after the driver ends");
    };
    assert_application_close(&reason, 7);
}

#[test]
fn a_connection_dropped_with_no_reason_recorded_ends_aborted() {
    let mut server = Server::new(NotValidated, &[]);
    assert_eq!(server.poll(), Poll::Pending);
    server.close_requests().request(AppClose(9));
    drop(server.driver);
    assert!(matches!(
        poll_now(server.handle.closed()),
        Poll::Ready(CloseReason::Aborted(AbortCause::DriverDropped))
    ));
    assert!(
        events::recorded(Role::Server).contains(&events::Recorded::Closed {
            initiator: EventInitiator::Local,
            trigger: CloseTrigger::Aborted,
        })
    );
}

#[test]
fn a_connection_dropped_before_its_first_poll_ends_aborted() {
    let server = Server::new(NotValidated, &[]);
    drop(server.driver);
    assert!(matches!(
        poll_now(server.handle.closed()),
        Poll::Ready(CloseReason::Aborted(AbortCause::DriverDropped))
    ));
    assert!(events::recorded(Role::Server).is_empty());
}
