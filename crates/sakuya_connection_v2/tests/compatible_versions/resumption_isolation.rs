use std::{cell::RefCell, num::NonZeroUsize, rc::Rc, task::Poll};

use bytes::Bytes;
use kasen_handshake::client::ServerTarget;
use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
use sakuya_connection::{
    connection_driver::ConnectionComposition,
    prelude::*,
    share::SoleLogicalPath,
    v1::{advancing::version_resumption_scope, confirmation::HandshakeConfirmation},
};
use sakuya_connection_v2::{CompatibleV1V2ClientArgs, CompatibleV1V2ServerArgs};
use sakuya_connection_version_negotiation::{FullyDeployedVersions, VnConnectionArgs};
use sakuya_packet_protection_v2::{V1OrV2, V1OrV2Recognizer};
use sakuya_stream_v1::connection::LayerEnd;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    header::{LongHeaderVersion as _, VERSION as V1_VERSION},
    role::Role,
};
use sakuya_wire_v2::VERSION as V2_VERSION;

use crate::common::{
    CLIENT_CID, CLIENT_DCID, ClientChoices, ClientTickets, DEADLINE_MILLIS, Endpoint, Routing,
    SERVER_CID, ServerChoices, ServerTickets, TicketOp, TlsClock, WirePacketKind, cid,
    client_base_args, client_configuration_with_tickets, client_tickets, handle_for,
    inspect_datagram, link, poll_now, reset_test_env, server_base_args,
    server_configuration_with_tickets, server_tickets, step_pair, step_rc_pair, test_common,
    tls_clock,
};
use crate::{
    CompatibleClientHost, CompatibleProtocol, CompatibleServerHost, complete_pair_with,
    handshake_complete,
};

type ClientDriverQ = CompatibleClientHost;
type ServerDriverQ = CompatibleServerHost;

fn start_compatible_client(
    clock: &TlsClock,
    tickets: ClientTickets,
    client_args: CompatibleV1V2ClientArgs,
) -> Endpoint<ClientDriverQ> {
    let client_link = link();
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let c_base = client_base_args::<ClientChoices, CompatibleProtocol, V1OrV2>(
        client_receiver,
        &client_routing,
    );
    let driver = <CompatibleClientHost as ConnectionComposition>::connection(
        test_common::TestClock,
        nitori_hetero::list![VnConnectionArgs::client(c_base, client_args)],
        SoleLogicalPath,
        test_common::TestLink(client_link.clone()),
    );
    Endpoint::new(
        driver,
        client_configuration_with_tickets(clock, tickets),
        client_routing,
        client_link,
    )
}

fn start_compatible_server(
    clock: &TlsClock,
    tickets: ServerTickets,
    first_flight: Vec<Bytes>,
    original: V1OrV2,
    server_args: CompatibleV1V2ServerArgs,
) -> Endpoint<ServerDriverQ> {
    let server_link = link();
    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let deployed = FullyDeployedVersions::new(
        server_args
            .acceptable()
            .iter()
            .map(|version| version.version())
            .collect(),
    )
    .unwrap();
    let s_base = server_base_args::<ServerChoices, CompatibleProtocol, V1OrV2>(
        first_flight,
        server_receiver,
        &server_routing,
        &server_link,
        cid(&CLIENT_DCID),
        None,
    );
    let driver = <CompatibleServerHost as ConnectionComposition>::connection(
        test_common::TestClock,
        nitori_hetero::list![VnConnectionArgs::server(
            s_base,
            original,
            server_args,
            deployed
        )],
        SoleLogicalPath,
        test_common::TestLink(server_link.clone()),
    );
    Endpoint::new(
        driver,
        server_configuration_with_tickets(clock, tickets),
        server_routing,
        server_link,
    )
}

fn wait_for_stored_ticket(
    client: &mut Endpoint<ClientDriverQ>,
    server: &mut Endpoint<ServerDriverQ>,
    tickets: &ClientTickets,
) {
    let mut c2s = Vec::new();
    let mut s2c = Vec::new();
    for _ in 0..DEADLINE_MILLIS {
        if tickets.events().iter().any(|ev| ev.op == TicketOp::Store) {
            return;
        }
        step_pair(client, server, &mut c2s, &mut s2c);
    }
    panic!("ticket was not stored within {DEADLINE_MILLIS} ms");
}

fn bootstrap_ticket(
    clock: &TlsClock,
    c_tickets: &ClientTickets,
    s_tickets: &ServerTickets,
    c_args: CompatibleV1V2ClientArgs,
    s_original: V1OrV2,
    s_args: CompatibleV1V2ServerArgs,
) {
    reset_test_env();
    c_tickets.clear_events();
    let mut client = start_compatible_client(clock, c_tickets.clone(), c_args);
    let first = client.poll_outbound();
    let mut server =
        start_compatible_server(clock, s_tickets.clone(), first.clone(), s_original, s_args);
    let mut c2s = first;
    let mut s2c = Vec::new();
    complete_pair_with!(
        &mut client,
        &mut server,
        &mut c2s,
        &mut s2c,
        ClientChoices,
        ServerChoices,
        CompatibleProtocol,
        CompatibleProtocol
    );
    wait_for_stored_ticket(&mut client, &mut server, c_tickets);
}

#[test]
fn v1_ticket_is_isolated_from_v2_and_server_rejects_mismatched_scope_gracefully() {
    let clock = tls_clock();
    let c_tickets = client_tickets(&clock);
    let s_tickets = server_tickets(&clock);
    let target = ServerTarget::from_host_name("example.com").unwrap();
    let scope_v1 = version_resumption_scope(V1_VERSION);
    let scope_v2 = version_resumption_scope(V2_VERSION);

    // 1) Pure V1 handshake -> ticket stored under V1 scope.
    bootstrap_ticket(
        &clock,
        &c_tickets,
        &s_tickets,
        CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V1]).unwrap(),
        V1OrV2::V1,
        CompatibleV1V2ServerArgs::new(vec![V1OrV2::V1]).unwrap(),
    );
    let stores: Vec<_> = c_tickets
        .events()
        .into_iter()
        .filter(|ev| ev.op == TicketOp::Store)
        .collect();
    assert!(!stores.is_empty());
    assert!(stores.iter().all(|ev| ev.scope == scope_v1));

    // 2) Reconnect with original=V2 using the same store: V1 ticket is not used (miss on V2 scope).
    reset_test_env();
    c_tickets.clear_events();
    let mut client = start_compatible_client(
        &clock,
        c_tickets.clone(),
        CompatibleV1V2ClientArgs::new(V1OrV2::V2, vec![V1OrV2::V2]).unwrap(),
    );
    let first = client.poll_outbound();
    let mut server = start_compatible_server(
        &clock,
        s_tickets.clone(),
        first.clone(),
        V1OrV2::V2,
        CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2]).unwrap(),
    );
    let mut c2s = first;
    let mut s2c = Vec::new();
    complete_pair_with!(
        &mut client,
        &mut server,
        &mut c2s,
        &mut s2c,
        ClientChoices,
        ServerChoices,
        CompatibleProtocol,
        CompatibleProtocol
    );
    assert!(
        c_tickets
            .events()
            .iter()
            .any(|ev| ev.op == TicketOp::Take && ev.scope == scope_v2 && !ev.hit)
    );
    assert!(
        !test_common::events::recorded(Role::Client)
            .iter()
            .any(|ev| matches!(
                ev,
                test_common::events::Recorded::Sent {
                    level: EncryptionLevel::ZeroRtt,
                    ..
                }
            ))
    );

    // 3) Force-inject the V1 ticket into V2 scope; server detects ResumptionScope mismatch and falls
    // back to full TLS handshake without 0-RTT (connection still succeeds).
    let v1_ticket = c_tickets
        .take_raw(&target, &scope_v1)
        .expect("V1 ticket remained untouched during V2 attempt");
    c_tickets.store_raw(&target, &scope_v2, v1_ticket);

    reset_test_env();
    c_tickets.clear_events();
    let client = Rc::new(RefCell::new(start_compatible_client(
        &clock,
        c_tickets.clone(),
        CompatibleV1V2ClientArgs::new(V1OrV2::V2, vec![V1OrV2::V2]).unwrap(),
    )));
    let c_handle = handle_for(&client);
    let mut first = client.borrow_mut().poll_outbound();
    let Poll::Ready(Ok(Some(early))) = poll_now(c_handle.early()) else {
        panic!("client offered early layer from mismatched ticket");
    };
    let (mut ew, _er) = early.try_open_bi().unwrap();
    assert!(matches!(
        poll_now(ew.write_all_unpin(Bytes::from_static(b"rejected-early"), ())),
        Poll::Ready(Ok(()))
    ));
    ew.close().unwrap();

    for _ in 0..20 {
        test_common::advance_to(test_common::now() + test_common::ms(1));
        first.extend(client.borrow_mut().poll_outbound());
        if test_common::events::recorded(Role::Client)
            .iter()
            .any(|ev| {
                matches!(
                    ev,
                    test_common::events::Recorded::Sent {
                        level: EncryptionLevel::ZeroRtt,
                        ..
                    }
                )
            })
        {
            break;
        }
    }
    assert!(!first.is_empty());

    let server = Rc::new(RefCell::new(start_compatible_server(
        &clock,
        s_tickets,
        first.clone(),
        V1OrV2::V2,
        CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2]).unwrap(),
    )));
    let s_handle = handle_for(&server);

    let mut c2s = first;
    let mut s2c = Vec::new();
    for _ in 0..DEADLINE_MILLIS {
        step_rc_pair(&client, &server, &mut c2s, &mut s2c);
        if handshake_complete!(client.borrow_mut(), ClientChoices, CompatibleProtocol)
            && handshake_complete!(server.borrow_mut(), ServerChoices, CompatibleProtocol)
        {
            break;
        }
    }
    assert!(handshake_complete!(
        client.borrow_mut(),
        ClientChoices,
        CompatibleProtocol
    ));
    assert!(handshake_complete!(
        server.borrow_mut(),
        ServerChoices,
        CompatibleProtocol
    ));

    // Client's 0-RTT layer was rejected; server has no accepted 0-RTT stream, while 1-RTT works.
    assert!(matches!(
        poll_now(early.ended()),
        Poll::Ready(LayerEnd::ZeroRttRejected)
    ));
    let Poll::Ready(Ok(s_layer)) = poll_now(s_handle.established()) else {
        panic!("server established");
    };
    assert!(matches!(poll_now(s_layer.accept_bi()), Poll::Pending));
}

#[test]
fn v1_to_v2_issues_v2_scoped_ticket_usable_only_by_v2_zero_rtt() {
    let clock = tls_clock();
    let c_tickets = client_tickets(&clock);
    let s_tickets = server_tickets(&clock);
    let scope_v1 = version_resumption_scope(V1_VERSION);
    let scope_v2 = version_resumption_scope(V2_VERSION);

    // 1) v1 -> v2 compatible handshake stores new ticket under V2 scope (not V1 scope).
    bootstrap_ticket(
        &clock,
        &c_tickets,
        &s_tickets,
        CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V1, V1OrV2::V2]).unwrap(),
        V1OrV2::V1,
        CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2, V1OrV2::V1]).unwrap(),
    );
    let stores: Vec<_> = c_tickets
        .events()
        .into_iter()
        .filter(|ev| ev.op == TicketOp::Store)
        .collect();
    assert!(!stores.is_empty());
    assert!(stores.iter().all(|ev| ev.scope == scope_v2));
    assert!(!stores.iter().any(|ev| ev.scope == scope_v1));

    // 2) Reconnect with original=V1: does NOT hit the V2 ticket (looks up V1 scope, miss).
    reset_test_env();
    c_tickets.clear_events();
    let mut client = start_compatible_client(
        &clock,
        c_tickets.clone(),
        CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V1, V1OrV2::V2]).unwrap(),
    );
    let first = client.poll_outbound();
    let mut server = start_compatible_server(
        &clock,
        s_tickets.clone(),
        first.clone(),
        V1OrV2::V1,
        CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2, V1OrV2::V1]).unwrap(),
    );
    let mut c2s = first;
    let mut s2c = Vec::new();
    complete_pair_with!(
        &mut client,
        &mut server,
        &mut c2s,
        &mut s2c,
        ClientChoices,
        ServerChoices,
        CompatibleProtocol,
        CompatibleProtocol
    );
    assert!(
        c_tickets
            .events()
            .iter()
            .any(|ev| ev.op == TicketOp::Take && ev.scope == scope_v1 && !ev.hit)
    );

    // 3) Reconnect with original=V2: hits the V2 ticket and sends 0-RTT with V2 wire version.
    reset_test_env();
    c_tickets.clear_events();
    let client = Rc::new(RefCell::new(start_compatible_client(
        &clock,
        c_tickets.clone(),
        CompatibleV1V2ClientArgs::new(V1OrV2::V2, vec![V1OrV2::V2, V1OrV2::V1]).unwrap(),
    )));
    let c_handle = handle_for(&client);
    let mut first = client.borrow_mut().poll_outbound();
    let Poll::Ready(Ok(Some(early))) = poll_now(c_handle.early()) else {
        panic!("expected 0-RTT layer on V2 resumption");
    };
    let (mut ew, _er) = early.try_open_bi().unwrap();
    assert!(matches!(
        poll_now(ew.write_all_unpin(Bytes::from_static(b"v2-zero-rtt-stream"), ())),
        Poll::Ready(Ok(()))
    ));
    ew.close().unwrap();

    for _ in 0..20 {
        test_common::advance_to(test_common::now() + test_common::ms(1));
        first.extend(client.borrow_mut().poll_outbound());
        if test_common::events::recorded(Role::Client)
            .iter()
            .any(|ev| {
                matches!(
                    ev,
                    test_common::events::Recorded::Sent {
                        level: EncryptionLevel::ZeroRtt,
                        ..
                    }
                )
            })
        {
            break;
        }
    }
    let wire_packets: Vec<_> = first
        .iter()
        .flat_map(|d| inspect_datagram(d, V1OrV2Recognizer))
        .collect();
    assert!(
        wire_packets
            .iter()
            .any(|p| p.kind == WirePacketKind::ZeroRtt && p.version == Some(V2_VERSION)),
        "expected V2 0-RTT packet on wire: {wire_packets:?}"
    );

    let server = Rc::new(RefCell::new(start_compatible_server(
        &clock,
        s_tickets,
        first,
        V1OrV2::V2,
        CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2, V1OrV2::V1]).unwrap(),
    )));
    let s_handle = handle_for(&server);

    // Poll server alone once before delivering client Finished -> 0-RTT data arrives before handshake confirms!
    let server_first_reply = server.borrow_mut().poll_outbound();
    assert!(!server_first_reply.is_empty());
    let Poll::Ready(Ok(Some(s_layer))) = poll_now(s_handle.early()) else {
        panic!("server early layer must be available for 0-RTT");
    };
    let Poll::Ready(Ok((_sw, mut sr))) = poll_now(s_layer.accept_bi()) else {
        panic!("server must receive 0-RTT stream before handshake confirmation");
    };
    let mut early_received = Vec::new();
    while let Poll::Ready(Ok(Some(segment))) =
        poll_now(sr.read_chunk_unpin(NonZeroUsize::new(64).unwrap()))
    {
        early_received.extend_from_slice(segment.chunk.as_ref());
    }
    assert_eq!(early_received, b"v2-zero-rtt-stream");

    let mut c2s = Vec::new();
    let mut s2c = server_first_reply.clone();
    for d in server_first_reply {
        client.borrow().deliver(d);
    }
    for _ in 0..DEADLINE_MILLIS {
        step_rc_pair(&client, &server, &mut c2s, &mut s2c);
        if handshake_complete!(client.borrow_mut(), ClientChoices, CompatibleProtocol)
            && handshake_complete!(server.borrow_mut(), ServerChoices, CompatibleProtocol)
        {
            break;
        }
    }
    assert!(handshake_complete!(
        client.borrow_mut(),
        ClientChoices,
        CompatibleProtocol
    ));
    assert!(handshake_complete!(
        server.borrow_mut(),
        ServerChoices,
        CompatibleProtocol
    ));
}

#[test]
fn v1_to_v2_compatible_negotiation_carries_v1_zero_rtt_and_rekeys_tickets_to_v2() {
    let clock = tls_clock();
    let c_tickets = client_tickets(&clock);
    let s_tickets = server_tickets(&clock);
    let scope_v1 = version_resumption_scope(V1_VERSION);
    let scope_v2 = version_resumption_scope(V2_VERSION);

    // 1) Pure V1 handshake -> obtain V1 ticket.
    bootstrap_ticket(
        &clock,
        &c_tickets,
        &s_tickets,
        CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V1]).unwrap(),
        V1OrV2::V1,
        CompatibleV1V2ServerArgs::new(vec![V1OrV2::V1]).unwrap(),
    );

    // 2) Reconnect with original=V1, acceptable=[V1, V2] carrying 0-RTT to V2-preferring server.
    reset_test_env();
    c_tickets.clear_events();
    let client = Rc::new(RefCell::new(start_compatible_client(
        &clock,
        c_tickets.clone(),
        CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V1, V1OrV2::V2]).unwrap(),
    )));
    let c_handle = handle_for(&client);
    let mut first = client.borrow_mut().poll_outbound();
    let Poll::Ready(Ok(Some(early))) = poll_now(c_handle.early()) else {
        panic!("expected 0-RTT layer using V1 ticket");
    };
    let (mut ew, _er) = early.try_open_bi().unwrap();
    assert!(matches!(
        poll_now(ew.write_all_unpin(Bytes::from_static(b"v1-0rtt-upgraded-v2"), ())),
        Poll::Ready(Ok(()))
    ));
    ew.close().unwrap();

    for _ in 0..20 {
        test_common::advance_to(test_common::now() + test_common::ms(1));
        first.extend(client.borrow_mut().poll_outbound());
        if test_common::events::recorded(Role::Client)
            .iter()
            .any(|ev| {
                matches!(
                    ev,
                    test_common::events::Recorded::Sent {
                        level: EncryptionLevel::ZeroRtt,
                        ..
                    }
                )
            })
        {
            break;
        }
    }
    let wire_packets: Vec<_> = first
        .iter()
        .flat_map(|d| inspect_datagram(d, V1OrV2Recognizer))
        .collect();
    assert!(
        wire_packets
            .iter()
            .any(|p| p.kind == WirePacketKind::Initial && p.version == Some(V1_VERSION))
    );
    assert!(
        wire_packets
            .iter()
            .any(|p| p.kind == WirePacketKind::ZeroRtt && p.version == Some(V1_VERSION))
    );

    let server = Rc::new(RefCell::new(start_compatible_server(
        &clock,
        s_tickets,
        first,
        V1OrV2::V1,
        CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2, V1OrV2::V1]).unwrap(),
    )));
    let s_handle = handle_for(&server);

    let mut c2s = Vec::new();
    let mut s2c = Vec::new();
    // Server decrypts V1 0-RTT and negotiates V2 in its first flight.
    step_rc_pair(&client, &server, &mut c2s, &mut s2c);
    let s_headers: Vec<_> = s2c
        .iter()
        .flat_map(|d| inspect_datagram(d, V1OrV2Recognizer))
        .collect();
    assert!(
        s_headers
            .iter()
            .any(|h| h.kind == WirePacketKind::Initial && h.version == Some(V2_VERSION))
    );

    // Server receives the V1 0-RTT stream and completes handshake in V2.
    for _ in 0..DEADLINE_MILLIS {
        step_rc_pair(&client, &server, &mut c2s, &mut s2c);
        if handshake_complete!(client.borrow_mut(), ClientChoices, CompatibleProtocol)
            && handshake_complete!(server.borrow_mut(), ServerChoices, CompatibleProtocol)
            && c_tickets.events().iter().any(|ev| ev.op == TicketOp::Store)
        {
            break;
        }
    }
    let Poll::Ready(Ok(s_layer)) = poll_now(s_handle.established()) else {
        panic!("server established");
    };
    let Poll::Ready(Ok((_sw, mut sr))) = poll_now(s_layer.accept_bi()) else {
        panic!("server accepted 0-RTT stream");
    };
    let mut got = Vec::new();
    while let Poll::Ready(Ok(Some(segment))) =
        poll_now(sr.read_chunk_unpin(NonZeroUsize::new(64).unwrap()))
    {
        got.extend_from_slice(segment.chunk.as_ref());
    }
    assert_eq!(got, b"v1-0rtt-upgraded-v2");

    let stores: Vec<_> = c_tickets
        .events()
        .into_iter()
        .filter(|ev| ev.op == TicketOp::Store)
        .collect();
    assert!(!stores.is_empty());
    assert!(
        stores.iter().all(|ev| ev.scope == scope_v2),
        "new tickets after v1->v2 upgrade must be stored in V2 scope, got {stores:?}"
    );
    assert!(
        c_tickets
            .events()
            .iter()
            .any(|ev| ev.op == TicketOp::Take && ev.scope == scope_v1 && ev.hit)
    );
    let _ = HandshakeConfirmation::Confirmed;
}
