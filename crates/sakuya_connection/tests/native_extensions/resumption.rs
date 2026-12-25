//! Resume with a real ticket, including when an accepting server's parameters
//! fall below the client's remembered DATAGRAM limit.

use std::{cell::RefCell, marker::PhantomData, rc::Rc, task::Poll};

use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
use nitori_sync::{IntoShared, LocalShare};
use sakuya_connection::connection_driver::ConnectionDriver;
use sakuya_connection::shared::SharedConnection;
use sakuya_connection::v1::application_handles::{
    capabilities::{CloseConnection as _, EstablishedLayerEnded as _, TakeEstablishedLayers as _},
    connection::ConnectionHandle,
    established_layer::{AcceptStreams, OpenStreams},
    stream::CloseStream,
};

use kasen_handshake::{
    client::{
        ServerTarget,
        ticket::{ClientTicketStore, StoredTicket},
    },
    handshake::HandshakeError,
};
use nitori_driver::driver::ViewField;
use sakuya_connection::{
    feedback::InjectSummary,
    kind::{Connection, LogicalPath},
    v1::{
        aead_usage::AeadLimitReachedError,
        close::{CloseReasonRecord, LocalCloseCause},
        driver_declarations::PathSendJournalsOf,
        error::ConnectionError,
        feedback::ProbePingSummary,
    },
};
use sakuya_link::{EcnMarking, MIN_DATAGRAM_SIZE};
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind,
    send_journals::{PacketSendAttempt as _, SendJournals as _},
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire::parts::{ErrorSum, In, get};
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
use fixtures::{
    client_configuration_with_tickets, client_tickets, server_configuration_with_tickets,
    server_tickets,
};

fn resume(edit_ticket: impl FnOnce(&mut StoredTicket)) -> Pair {
    let clock = tls_clock();
    let client = client_tickets(&clock);
    let server = server_tickets(&clock);
    let mut original = Pair::start(
        client_configuration_with_tickets(&clock, 1, client.clone()),
        server_configuration_with_tickets(&clock, server.clone()),
    );
    original.complete();

    let target = ServerTarget::from_host_name("example.com").unwrap();
    let scope =
        sakuya_connection::v1::advancing::version_resumption_scope(sakuya_wire_v1::header::VERSION);
    // Ticket delivery can lag the Handshake confirmation on the routed link.
    let mut ticket = client.take(&target, &scope);
    for _ in 0..DEADLINE_MILLIS {
        if ticket.is_some() {
            break;
        }
        original.step();
        ticket = client.take(&target, &scope);
    }
    let mut ticket = ticket.expect("the client received a ticket from the first handshake");
    assert!(ticket.early_data, "the server permits 0-RTT on this ticket");
    edit_ticket(&mut ticket);
    client.store(&target, &scope, ticket);
    drop(original);

    Pair::start(
        client_configuration_with_tickets(&clock, 1, client),
        server_configuration_with_tickets(&clock, server),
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
    assert!(received.metadata.received_zero_rtt());
    assert_eq!(received.value.as_ref(), payload);
}

/// The 0-RTT keys are never updated. Without an answer of the server, the
/// packets of a batch end before those kept for closing, and the connection
/// closes.
#[test]
fn early_data_ends_before_the_packets_kept_for_closing() {
    const KEPT_FROM: u64 = (1 << 23) - (1 << 10);
    type Path = LogicalPath<ClientChoices, ClientParts>;

    let mut pair = resume(|_| ());
    let link = pair.client_link.clone();
    // use the numbers below, as if the packets had been acknowledged
    pair.client
        .operate(&Path::at(SoleLogicalPath), |view| {
            let journal =
                ViewField::<PathSendJournalsOf<ClientChoices, ClientParts>>::into_field(view)
                    .journals_mut()
                    .get_mut(PacketNumberSpaceKind::ApplicationData)
                    .expect("the space is live");
            while journal.next_packet_number().get() < KEPT_FROM - 2 {
                let mut attempt = journal.start_attempt(link.clone());
                let number = attempt.packet_number();
                attempt.record_frame(InjectSummary::inject_summary(ProbePingSummary), true, true);
                let sealed = attempt
                    .seal(MIN_DATAGRAM_SIZE, false, EcnMarking::NotEct)
                    .unwrap();
                journal.sent(sealed, ms(0));
                drop(journal.take_acknowledged(&(number..=number)));
            }
        })
        .unwrap()
        .expect("the client has its path");
    for _ in 0..5 {
        pair.send_from_client(&[0; 1000]);
    }
    for tick in 1..=DEADLINE_MILLIS {
        common::advance_to(ms(tick));
        pair.poll_client();
    }

    let events = common::events::recorded(Role::Client);
    let sent: Vec<u64> = events
        .iter()
        .filter_map(|event| match event {
            common::events::Recorded::Sent {
                level: EncryptionLevel::ZeroRtt,
                number,
                ..
            } => Some(*number),
            _ => None,
        })
        .collect();
    assert!(
        sent.starts_with(&[KEPT_FROM - 2, KEPT_FROM - 1]),
        "{sent:?}"
    );
    // a close packet at most
    assert!(sent.len() <= 3, "{sent:?}");
    pair.client
        .operate(
            &KeyAddress::<Connection<ClientChoices, ClientParts>, _>::here(),
            |view| {
                type Close = CloseReasonRecord<v1::CloseCauseOf<ClientChoices, ClientParts>>;
                let Some(CloseReason::Local(cause)) = ViewField::<Close>::into_field(view).reason()
                else {
                    panic!("the client closes locally");
                };
                let LocalCloseCause::Connection(error) = &**cause else {
                    panic!("the client closes with a connection error: {cause:?}");
                };
                assert!(
                    matches!(
                        get::<_, In<0>, _>(&error.0),
                        Some(ConnectionError::AeadLimitReached {
                            source: AeadLimitReachedError::ConfidentialityLimitReached
                        })
                    ),
                    "{error:?}"
                );
            },
        )
        .unwrap()
        .expect("the client root exists");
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
            PhantomData::<ClientParts>,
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

    type Root = Connection<ClientChoices, ClientParts>;
    type Close = CloseReasonRecord<v1::CloseCauseOf<ClientChoices, ClientParts>>;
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

#[derive(Clone)]
struct SharedPairClient(Rc<RefCell<Pair>>);

impl SharedConnection for SharedPairClient {
    type Composition = client::Q;

    fn with<R>(&self, op: impl FnOnce(&mut ConnectionDriver<client::Q>) -> R) -> R {
        op(&mut self.0.borrow_mut().client)
    }
}

#[derive(Clone)]
struct SharedPairServer(Rc<RefCell<Pair>>);

impl SharedConnection for SharedPairServer {
    type Composition = server::Q;

    fn with<R>(&self, op: impl FnOnce(&mut ConnectionDriver<server::Q>) -> R) -> R {
        op(&mut self.0.borrow_mut().server)
    }
}

#[test]
fn shared_zero_rtt_reader_clones_agree_after_the_layer_ends() {
    let pair = Rc::new(RefCell::new(resume(|_| ())));
    let client_handle = ConnectionHandle::new(SharedPairClient(Rc::clone(&pair)));
    let server_handle = ConnectionHandle::new(SharedPairServer(Rc::clone(&pair)));

    let Poll::Ready(Ok(Some(client_early))) = fixtures::poll_now(client_handle.early()) else {
        panic!("the client resumed with an early layer");
    };
    let (mut client_writer, _client_reader) = client_early
        .try_open_bi()
        .expect("the remembered parameters grant bidirectional streams");
    assert!(matches!(
        fixtures::poll_now(client_writer.write_all_unpin(Bytes::from_static(b"early stream"), ())),
        Poll::Ready(Ok(()))
    ));
    client_writer.close().expect("the request closes");

    for tick in 1..=DEADLINE_MILLIS {
        common::advance_to(ms(tick));
        pair.borrow_mut().poll_client();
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

    pair.borrow_mut().complete();

    let Poll::Ready(Ok(server_layer)) = fixtures::poll_now(server_handle.established()) else {
        panic!("the server handshake completed");
    };
    let Poll::Ready(Ok((_server_writer, reader))) = fixtures::poll_now(server_layer.accept_bi())
    else {
        panic!("the server accepted the client's 0-RTT stream");
    };

    let mut observed_reader = IntoShared::<LocalShare>::into_shared(reader);
    let untouched_clone = observed_reader.clone();

    let mut received = Vec::new();
    loop {
        match fixtures::poll_now(
            observed_reader.read_chunk_unpin(std::num::NonZeroUsize::new(64).unwrap()),
        ) {
            Poll::Ready(Ok(Some(segment))) => {
                received.extend_from_slice(segment.chunk.as_ref());
            }
            Poll::Ready(Ok(None)) => break,
            Poll::Ready(Err(error)) => panic!("reading the 0-RTT stream failed: {error:?}"),
            Poll::Pending => pair.borrow_mut().step(),
        }
    }
    assert_eq!(received, b"early stream");
    assert!(observed_reader.received_zero_rtt());

    server_handle.close(common::AppClose(3));
    let mut ended = false;
    for _ in 0..100 {
        common::advance_to(common::now() + ms(10));
        let ready = {
            let mut pair = pair.borrow_mut();
            common::Outer::new().poll(&mut pair.server).is_ready()
        };
        if ready {
            ended = true;
            break;
        }
    }
    assert!(ended, "the server closing period ended");
    assert!(matches!(
        fixtures::poll_now(server_layer.ended()),
        Poll::Ready(_)
    ));

    assert!(observed_reader.received_zero_rtt());
    assert!(
        untouched_clone.received_zero_rtt(),
        "an untouched shared clone must report the same 0-RTT status after layer end"
    );
}
