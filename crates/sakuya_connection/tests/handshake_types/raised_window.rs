//! A window the connection opened too small is raised by the function that runs
//! the handshake, and then holds what the peer sends ahead of a lost packet.

use std::{cell::RefCell, pin::pin, rc::Rc, task::Poll};

use bytes::Bytes;
use kasen_handshake::{
    client::{self, handshake::ClientHandshakeConfigurationError},
    crypto_stream::CryptoLevel,
    handshake::RunHandshakeError,
    message::MessageLimits,
};
use nitori_hetero::list;
use sakuya_connection::{
    connection_driver::ConnectionComposition,
    connection_driver::ConnectionDriver,
    prelude::*,
    v1::{
        self,
        amplification::AddressValidation,
        application_handles::connection::ConnectionHandle,
        crypto::{
            CryptoReceiveCapacities, CryptoWindowError, HandshakeWindow, InitialWindow,
            OneRttWindow,
        },
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        new_token::ServerOnlyStart,
        retry::ContinueOnRetry,
    },
};
use sakuya_connection_handshake::connection_io::{
    HandshakeIo, ReceiveWindowError, ReceiveWindowOperationError, SharedHandshakeIo,
};
use sakuya_test_support::{
    common::{Outer, TestClock, TestLink, advance_to, ms},
    connection_driver::{ClientChoices, ClientDriver, ServerChoices, ServerDriver},
    driving::Direct,
};

use crate::{
    common,
    fixtures::{
        CLIENT_CID, CLIENT_DCID, PATH, Routing, SERVER_CID, args, arrived, cid,
        client_configuration, first_local, link, poll_now, server_capacities,
        server_configuration_with_chain, server_tickets, tls_clock,
    },
};

type Parts = sakuya_wire::parts::List![v1::Part];

/// QUIC's minimum, which the connection opens the client's windows with.
const MINIMUM: usize = 4096;

#[test]
fn a_raised_handshake_window_holds_a_certificate_chain_sent_past_a_gap() {
    common::reset_links();
    common::reset_close_policy();
    common::events::reset();
    advance_to(ms(0));
    let clock = tls_clock();
    let limits = MessageLimits::default();
    let initial = InitialWindow::client_message_requirement(&limits);
    let initial = InitialWindow::check(initial, initial).unwrap();
    let (client_link, server_link) = (link(), link());

    let (client_route, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let client_args = args::<ClientChoices, Parts>(
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        CryptoReceiveCapacities::client_windows(
            initial,
            HandshakeWindow::check(MINIMUM, 0).unwrap(),
            OneRttWindow::check(MINIMUM, 0).unwrap(),
        ),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &client_route,
        first_local(&CLIENT_CID, 0xc1),
    );
    let started = ClientDriver::connection(
        TestClock,
        list![client_args],
        PATH,
        TestLink(client_link.clone()),
    );
    let shared = Rc::new(RefCell::new(started.connection));
    let mut driver = ConnectionDriver::new(shared.clone()).unwrap();
    let handle = ConnectionHandle::new(shared).unwrap();
    let client_task = Outer::new();
    let io = SharedHandshakeIo::new(HandshakeIo::new(started.handshake), handle.clone());
    assert!(client_task.poll(&mut driver).is_pending());

    let Poll::Ready(Err(RunHandshakeError::Configuration {
        source: mut returned,
    })) = poll_now(client::handshake(io, client_configuration(&clock, 1).0))
    else {
        panic!("the open window holds less than the handshake reads");
    };
    let ClientHandshakeConfigurationError::HandshakeWindow {
        source:
            ReceiveWindowOperationError::Window {
                source:
                    ReceiveWindowError::Window {
                        source: CryptoWindowError::Insufficient { source },
                    },
            },
    } = returned.source
    else {
        panic!("the Handshake window is too small");
    };
    assert_eq!(
        (source.level(), source.capacity()),
        (CryptoLevel::Handshake, MINIMUM)
    );
    let handshake = HandshakeWindow::client_message_requirement(&limits);
    let tickets = OneRttWindow::client_message_requirement(&limits);
    let windows = returned.io.io_mut();
    windows.set_handshake_window(HandshakeWindow::check(handshake, handshake).unwrap());
    windows.set_one_rtt_window(OneRttWindow::check(tickets, tickets).unwrap());
    let mut function = pin!(client::handshake(returned.io, returned.config));
    let mut poll_client = || {
        assert!(client_task.poll(&mut driver).is_pending());
        assert!(client_task.poll(&mut function).is_pending());
        assert!(client_task.poll(&mut driver).is_pending());
    };
    poll_client();

    let (server_route, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let server_args = args::<ServerChoices, Parts>(
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        FirstFlight::Datagrams(
            common::take_sent()
                .into_iter()
                .map(|(_, bytes)| arrived(bytes, &server_link))
                .collect(),
        ),
        receiver,
        &server_route,
        first_local(&SERVER_CID, 0x5e),
    );
    let started = ServerDriver::connection(
        TestClock,
        list![server_args],
        PATH,
        TestLink(server_link.clone()),
    );
    // Sent whole within the initial congestion window, but for the gap.
    let chain = vec![Bytes::from(vec![0; 2000]); 4];
    let configuration = server_configuration_with_chain(&clock, server_tickets(&clock), chain);
    let mut server = Direct::new(started, configuration);
    let server_task = Outer::new();

    // Lose the first datagram that holds nothing but Handshake packets: the
    // ServerHello arrives, so the client can answer. Its answer validates the
    // address, and the server sends the rest of its flight before it can take
    // the datagram for lost.
    let mut lost = false;
    let mut past_gap = 0;
    for _ in 0..4 {
        assert!(server_task.poll(&mut server).is_pending());
        for (_, bytes) in common::take_sent() {
            // The type of a long header packet: 2 is Handshake.
            if !lost && bytes[0] & 0x30 == 0x20 {
                lost = true;
                continue;
            }
            if lost {
                past_gap += bytes.len();
            }
            client_route.deliver(bytes, &client_link);
        }
        poll_client();
        for (_, bytes) in common::take_sent() {
            server_route.deliver(bytes, &server_link);
        }
        if past_gap > MINIMUM + 1200 {
            break;
        }
    }
    // More than the minimum, even if one of the datagrams repeats data.
    assert!(
        past_gap > MINIMUM + 1200,
        "only {past_gap} bytes came past the gap"
    );
    assert!(poll_now(handle.closed()).is_pending());
    assert!(poll_now(handle.handshake_completed()).is_pending());

    for tick in 1..=1000 {
        advance_to(ms(tick));
        assert!(server_task.poll(&mut server).is_pending());
        for (_, bytes) in common::take_sent() {
            client_route.deliver(bytes, &client_link);
        }
        poll_client();
        for (_, bytes) in common::take_sent() {
            server_route.deliver(bytes, &server_link);
        }
        if let Poll::Ready(result) = poll_now(handle.handshake_completed()) {
            result.unwrap();
            return;
        }
    }
    panic!("the client did not complete the handshake");
}
