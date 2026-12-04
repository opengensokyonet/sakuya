//! Resume with a real ticket, including when an accepting server's parameters
//! fall below the client's remembered DATAGRAM limit.

use std::marker::PhantomData;

use kasen_handshake::{
    client::{
        ServerTarget,
        ticket::{ClientTicketStore, StoredTicket},
    },
    engine::HandshakeError,
};
use nitori_driver::driver::ViewField;
use sakuya_connection::{
    kind::Connection,
    v1::close::{CloseReasonRecord, LocalCloseCause},
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire::parts::ErrorSum;
use sakuya_wire_datagram::MaxDatagramFrameSize;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    role::Role,
    transport_parameters::codec::{read_transport_parameters, write_transport_parameters},
};

use super::{
    link::{DEADLINE_MILLIS, Pair},
    *,
};

fn resume(edit_ticket: impl FnOnce(&mut StoredTicket)) -> Pair {
    let clock = tls_clock();
    let client = client_tickets(&clock);
    let server = server_tickets(&clock);
    let mut original = Pair::start(
        client_engine_with_tickets(&clock, 1, client.clone()),
        server_engine_with_tickets(&clock, server.clone()),
    );
    original.complete();

    let target = ServerTarget::from_host_name("example.com").unwrap();
    // Ticket delivery can lag the Handshake confirmation on the routed link.
    let mut ticket = client.take(&target);
    for _ in 0..DEADLINE_MILLIS {
        if ticket.is_some() {
            break;
        }
        original.step();
        ticket = client.take(&target);
    }
    let mut ticket = ticket.expect("the client received a ticket from the first handshake");
    assert!(ticket.early_data, "the server permits 0-RTT on this ticket");
    edit_ticket(&mut ticket);
    client.store(&target, ticket);
    drop(original);

    Pair::start(
        client_engine_with_tickets(&clock, 1, client),
        server_engine_with_tickets(&clock, server),
    )
}

#[test]
fn the_client_accepts_early_data_when_the_peer_keeps_extension_parameters() {
    let mut pair = resume(|_| ());
    let payload = b"DATAGRAM on the early established layer";
    pair.send_from_client(payload);
    // Deliver the packet before the client can see a server Handshake packet.
    for tick in 1..=DEADLINE_MILLIS {
        common::advance_to(ms(tick));
        pair.poll_client();
        if common::events::recorded(Role::Client).iter().any(|event| {
            matches!(
                event,
                common::events::Recorded::Sent {
                    level: EncryptionLevel::ZeroRtt,
                    ..
                },
            )
        }) {
            break;
        }
    }

    pair.complete();
    let received = pair
        .receive_at_server()
        .expect("the server received the early DATAGRAM");
    assert!(received.received_zero_rtt());
    assert_eq!(received.into_bytes().as_ref(), payload);
}

#[test]
fn the_client_closes_when_the_peer_accepts_early_data_with_a_lower_datagram_limit() {
    let advertised = VarInt::from(datagram::RECOMMENDED_MAX_DATAGRAM_FRAME_SIZE);
    let remembered = VarInt::from_u32(u32::from(datagram::RECOMMENDED_MAX_DATAGRAM_FRAME_SIZE) + 1);
    let mut pair = resume(|ticket| {
        // The server's copy of the ticket still remembers its real limit, so it
        // accepts early data. Alter only the client's remembered limit to test
        // its response to an accepting peer that sends a lower value.
        let mut parameters = read_transport_parameters(
            &mut ticket.transport_parameters.clone(),
            Role::Server,
            PhantomData::<Protocol>,
        )
        .unwrap();
        assert_eq!(
            parameters.set(MaxDatagramFrameSize::new(remembered)),
            Some(MaxDatagramFrameSize::new(advertised)),
        );
        let mut encoded = Vec::new();
        write_transport_parameters(&mut encoded, parameters, Role::Server).unwrap();
        ticket.transport_parameters = Bytes::from(encoded);
    });

    type Root = Connection<ClientChoices, Protocol>;
    type Close = CloseReasonRecord<v1::CloseCauseOf<ClientChoices, Protocol>>;
    let root = KeyAddress::<Root, Root>::here();
    for _ in 0..DEADLINE_MILLIS {
        pair.step();
        let closed = pair
            .client
            .operate(&root, |view| {
                let record = ViewField::<Close>::into_field(view);
                let Some(reason) = record.reason() else {
                    return false;
                };
                let CloseReason::Local(cause) = reason else {
                    panic!("client did not close locally: {reason:?}");
                };
                let LocalCloseCause::Handshake(HandshakeError::Transport { source }) = &**cause
                else {
                    panic!("client did not close with a handshake transport error: {cause:?}");
                };
                assert!(
                    matches!(
                        source.0.as_error().downcast_ref::<datagram::ConnectionError>(),
                        Some(datagram::ConnectionError::ZeroRttFrameSizeLowered {
                            remembered: actual_remembered,
                            received: actual_received,
                        }) if *actual_remembered == remembered && *actual_received == advertised
                    ),
                    "{source:?}"
                );
                true
            })
            .unwrap()
            .expect("the client root exists");
        if closed {
            return;
        }
    }
    panic!(
        "client did not close within {DEADLINE_MILLIS} ms after receiving a lower DATAGRAM limit"
    );
}
