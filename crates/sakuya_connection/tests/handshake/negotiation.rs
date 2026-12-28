use std::task::Poll;

use bytes::Bytes;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{driver::ViewField, structure::KeyAddress};
use nitori_hetero::{List, list_pat};
use sakuya_connection::{
    kind::{Established, LogicalPath},
    prelude::*,
    share::SoleLogicalPath,
    v1::{
        application_handles::established_layer::{AcceptStreams, OpenStreams, TryOpenStreamError},
        connection_ids::InitialDestinationRegistration,
        driver_declarations::PacketNumbers,
        events::{CloseTrigger, ConnectionState, EventInitiator, KeyChange},
        handshake_done::HandshakeDoneSource,
        keys::{HandshakeKeys, InitialKeySlot, InitialKeys},
        streams::native_set::DriverStreamSetOf,
    },
};
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_stream_v1::connection::{AbortCause, CloseReason, ImmediateClose, LayerEnd};
use sakuya_wire_v1::{
    connection_id::{NonEmptyCid, StatelessResetToken},
    encryption_level::EncryptionLevel,
    header::VERSION,
    role::Role,
    transport_error::TransportErrorCode,
    transport_parameters::preferred_address::{PreferredAddress, PreferredAddressFamilies},
};

use super::{
    ClientChoices, Parts, ServerChoices,
    common::{self, events::Recorded},
    fixtures::{CLIENT_CID, Routing, cid, link, poll_now, ready, starts_with_initial},
    loopback::{ClientRoot, Options, Run, ServerRoot, handshake, make_client},
};

macro_rules! assert_live_side {
    ($shared:expr, $root:ty, $choices:ty) => {{
        let root = KeyAddress::<$root, $root>::here();
        let path = LogicalPath::<$choices, Parts>::at(SoleLogicalPath);
        let layer = Established::<$choices, Parts>::at();
        let mut driver = $shared.borrow_mut();
        driver
            .operate(&root, |view| {
                let list_pat![initial, handshake] = view.into_fields::<List![
                    InitialKeySlot<InitialKeys<AwsLcBackend>>,
                    HandshakeKeys<AwsLcBackend>
                ]>();
                assert!(matches!(initial.keys(), InitialKeys::Discarded));
                assert!(matches!(handshake, HandshakeKeys::Discarded));
            })
            .unwrap()
            .unwrap();
        driver
            .operate(&path, |view| {
                let numbers = ViewField::<PacketNumbers>::into_field(view);
                let kept: Vec<_> = PacketNumberSpaceKind::ALL
                    .into_iter()
                    .filter(|space| numbers.0.get(*space).is_some())
                    .collect();
                assert_eq!(kept, [PacketNumberSpaceKind::ApplicationData]);
            })
            .unwrap()
            .unwrap();
        assert_eq!(
            driver.operate(&layer, |view| {
                let _ = ViewField::<DriverStreamSetOf<$choices, Parts>>::into_field(view);
            }),
            Ok(Some(()))
        );
    }};
}

#[test]
fn a_client_and_a_server_complete_and_confirm_the_handshake() {
    let run = handshake(Options::default(), |run| {
        if !run.confirmed() {
            return false;
        }
        let server = run.server().expect("the server started");
        let delivered = server
            .borrow_mut()
            .operate(&KeyAddress::<ServerRoot, _>::here(), |view| {
                *ViewField::<HandshakeDoneSource>::into_field(view)
                    == HandshakeDoneSource::Delivered
            })
            .unwrap()
            .unwrap();
        if !delivered {
            return false;
        }
        assert_live_side!(run.client, ClientRoot, ClientChoices);
        assert_live_side!(server, ServerRoot, ServerChoices);
        assert!(poll_now(run.client_handle.closed()).is_pending());
        let server_handle = run.server_handle().expect("the server started");
        assert!(poll_now(server_handle.closed()).is_pending());
        assert!(ready(run.client_handle.exporter()).is_ok());
        assert!(ready(server_handle.exporter()).is_ok());
        true
    });
    let server_handle = run.server_handle().expect("the server started");
    // each side's events: the connection starts first, packets of every
    // level arrive whole, the recovery state is reported, nothing is lost,
    // and only packets of a level whose keys are gone are dropped
    for role in [Role::Server, Role::Client] {
        let events = common::events::recorded(role);
        assert_eq!(events.first(), Some(&Recorded::Started), "{role:?}");
        for level in [
            EncryptionLevel::Initial,
            EncryptionLevel::Handshake,
            EncryptionLevel::OneRtt,
        ] {
            assert!(
                events.iter().any(|event| matches!(
                    event,
                    Recorded::Received { level: received, whole: true, .. } if *received == level
                )),
                "{role:?} received a packet of {level:?}: {events:#?}"
            );
        }
        assert!(
            events
                .iter()
                .any(|event| matches!(event, Recorded::Metrics { .. })),
            "{role:?}"
        );
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, Recorded::Lost { .. })
                    || matches!(event, Recorded::Dropped { reason, .. } if reason != "NoReceiveKeys")),
            "{role:?}: {events:#?}"
        );
        let count = |wanted: &Recorded| events.iter().filter(|event| *event == wanted).count();
        // this side's parameters and the peer's, once each
        assert_eq!(
            count(&Recorded::Parameters(EventInitiator::Local)),
            1,
            "{role:?}"
        );
        assert_eq!(
            count(&Recorded::Parameters(EventInitiator::Remote)),
            1,
            "{role:?}"
        );
        assert_eq!(count(&Recorded::Version(VERSION)), 1, "{role:?}");
        assert_eq!(
            count(&Recorded::State(ConnectionState::HandshakeComplete)),
            1,
            "{role:?}"
        );
        assert_eq!(
            count(&Recorded::State(ConnectionState::HandshakeConfirmed)),
            1,
            "{role:?}"
        );
        for level in [EncryptionLevel::Initial, EncryptionLevel::Handshake] {
            for sender in [Role::Client, Role::Server] {
                let key = KeyChange {
                    level,
                    sender,
                    key_phase: None,
                    trigger: None,
                };
                assert_eq!(count(&Recorded::KeyUpdated(key)), 1, "{role:?} {key:?}");
                assert_eq!(count(&Recorded::KeyDiscarded(key)), 1, "{role:?} {key:?}");
            }
        }
        for sender in [Role::Client, Role::Server] {
            let key = KeyChange {
                level: EncryptionLevel::OneRtt,
                sender,
                key_phase: None,
                trigger: None,
            };
            assert_eq!(count(&Recorded::KeyUpdated(key)), 1, "{role:?} {key:?}");
        }
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event, Recorded::Alpn(_)))
                .count(),
            1,
            "{role:?}"
        );
    }
    // every packet a side sealed is the one the other side opened: the
    // same level and packet number, both whole
    let sent_and_received = |sender: Role, receiver: Role| {
        let sent: Vec<_> = common::events::recorded(sender)
            .into_iter()
            .filter_map(|event| match event {
                Recorded::Sent {
                    level,
                    number,
                    whole,
                } => Some((level, number, whole)),
                _ => None,
            })
            .collect();
        let received: Vec<_> = common::events::recorded(receiver)
            .into_iter()
            .filter_map(|event| match event {
                Recorded::Received {
                    level,
                    number,
                    whole,
                } => Some((level, number, whole)),
                _ => None,
            })
            .collect();
        (sent, received)
    };
    for (sender, receiver) in [(Role::Client, Role::Server), (Role::Server, Role::Client)] {
        let (sent, received) = sent_and_received(sender, receiver);
        assert!(!sent.is_empty() && sent.iter().all(|(_, _, whole)| *whole));
        for packet in &received {
            assert!(
                sent.contains(packet),
                "{receiver:?} opened {packet:?}, which {sender:?} sealed"
            );
        }
    }
    // both connections were open when the run dropped them: each records
    // its close last, an abort of this side
    for role in [Role::Server, Role::Client] {
        let events = common::events::recorded(role);
        assert_eq!(
            events[events.len() - 2..],
            [
                Recorded::Closed {
                    initiator: EventInitiator::Local,
                    trigger: CloseTrigger::Aborted,
                },
                Recorded::State(ConnectionState::Closed),
            ],
            "{role:?}"
        );
    }
    // the connection handles give the handshake's results and the layers
    let client_facts =
        ready(run.client_handle.handshake_completed()).expect("the client's handshake completed");
    let server_facts =
        ready(server_handle.handshake_completed()).expect("the server's handshake completed");
    assert_eq!(
        client_facts.application_protocol, server_facts.selected.application_protocol,
        "both sides name the protocol selected"
    );
    assert!(!server_facts.resumed);
    assert!(
        ready(run.client_handle.early()).expect("settled").is_none(),
        "a client without 0-RTT has no early layer"
    );
    let server_early = ready(server_handle.early())
        .expect("settled")
        .expect("a server's layer comes before its handshake completes");
    let server_layer = ready(server_handle.established()).expect("established");
    assert_eq!(server_layer.selected(), &server_facts.selected);
    assert_eq!(
        server_early.application_protocol(),
        server_layer.application_protocol()
    );
    let client_layer = ready(run.client_handle.established()).expect("established");
    assert_eq!(
        client_layer.application_protocol(),
        client_facts.application_protocol.as_ref()
    );
    // the drivers were dropped when the run returned: the connections
    // ended without a close, the exporter is let go, and the layers ended
    // with the same reason; the handshakes still completed
    assert!(matches!(
        ready(run.client_handle.closed()),
        CloseReason::Aborted(AbortCause::DriverDropped)
    ));
    assert!(matches!(
        ready(server_handle.closed()),
        CloseReason::Aborted(AbortCause::DriverDropped)
    ));
    assert!(
        matches!(
            ready(run.client_handle.exporter()),
            Err(error) if matches!(
                error.reason(),
                CloseReason::Aborted(AbortCause::DriverDropped)
            )
        ),
        "the exporter is let go once the connection closed"
    );
    assert!(matches!(
        ready(server_layer.ended()),
        LayerEnd::ConnectionClosed(CloseReason::Aborted(AbortCause::DriverDropped))
    ));
    assert!(matches!(
        client_layer.try_open_bi(),
        Err(TryOpenStreamError::LayerEnded { .. })
    ));
    assert!(matches!(
        ready(server_early.accept_uni()),
        Err(error) if matches!(error.end(), LayerEnd::ConnectionClosed(_))
    ));
    // the server sent HANDSHAKE_DONE, and the client acknowledged it
    assert!(!run.server_ended && !run.client_ended());
    let initials: Vec<_> = run
        .client_sent
        .iter()
        .filter(|datagram| starts_with_initial(datagram))
        .collect();
    assert!(!initials.is_empty(), "the client sent Initial packets");
    for datagram in initials {
        assert!(
            datagram.len() >= MIN_DATAGRAM_SIZE,
            "a client's Initial datagram of {} bytes",
            datagram.len()
        );
    }
}

#[test]
fn a_server_without_early_data_revokes_its_first_registration_with_its_initial_keys() {
    let mut observed = Vec::new();
    // the link loses the server's first flight: the client answers only what
    // is sent again, and the server reads Initial packets until then
    let options = Options {
        server_loss: 2,
        ..Options::default()
    };
    handshake(options, |run| {
        let Some(server) = run.server() else {
            return false;
        };
        let (reads_initial, registered) = server
            .borrow_mut()
            .operate(&KeyAddress::<ServerRoot, _>::here(), |view| {
                let list_pat![initial, registration] = view.into_fields::<List![
                    InitialKeySlot<InitialKeys<AwsLcBackend>>,
                    InitialDestinationRegistration<()>
                ]>();
                (initial.has_receive_keys(), registration.is_registered())
            })
            .unwrap()
            .unwrap();
        assert_eq!(registered, reads_initial);
        observed.push(registered);
        run.confirmed()
    });
    assert_eq!(observed.first(), Some(&true));
    assert_eq!(observed.last(), Some(&false));
}

#[test]
fn a_connection_dropped_before_its_first_poll_records_nothing() {
    common::events::reset();
    common::reset_links();
    common::advance_to(common::ms(0));
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let client = make_client(Bytes::new(), &routing, receiver, &link(), None);

    drop(client);

    assert!(common::events::recorded(Role::Client).is_empty());
}

#[test]
fn a_server_that_read_its_first_flight_first_records_the_packets_it_read() {
    handshake(
        Options {
            preread: super::loopback::Preread::Whole,
            ..Options::default()
        },
        Run::confirmed,
    );
    let events = common::events::recorded(Role::Server);
    assert_eq!(events.first(), Some(&Recorded::Started));
    // the client's first Initial packet, read before the connection was
    // made, once, and every packet opened is one the client sealed
    let received: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            Recorded::Received {
                level,
                number,
                whole,
            } => Some((*level, *number, *whole)),
            _ => None,
        })
        .collect();
    assert_eq!(
        received
            .iter()
            .filter(|packet| **packet == (EncryptionLevel::Initial, 0, true))
            .count(),
        1,
        "{events:#?}"
    );
    let sent: Vec<_> = common::events::recorded(Role::Client)
        .into_iter()
        .filter_map(|event| match event {
            Recorded::Sent {
                level,
                number,
                whole,
            } => Some((level, number, whole)),
            _ => None,
        })
        .collect();
    for packet in &received {
        assert!(sent.contains(packet), "the server opened {packet:?}");
    }
}

#[test]
fn once_confirmed_a_server_gives_one_token_and_its_client_keeps_it() {
    handshake(Options::default(), |run| {
        run.server_confirmed() && !common::tokens_kept().is_empty()
    });
    let issued = common::new_tokens_issued();
    assert_eq!(
        issued,
        [Bytes::from_static(b"token-1")],
        "one token, once confirmed"
    );
    assert_eq!(
        common::tokens_kept(),
        issued,
        "the client keeps what the server gave"
    );
}

#[test]
fn a_server_whose_issuer_gives_no_token_sends_none() {
    common::set_new_token_issuing(false);
    handshake(Options::default(), Run::confirmed);
    common::set_new_token_issuing(true);
    assert_eq!(common::new_tokens_issued(), Vec::<Bytes>::new());
    assert_eq!(common::tokens_kept(), Vec::<Bytes>::new());
}

/// A server that chose a zero-length connection ID must not state a preferred
/// address, and its client closes with TRANSPORT_PARAMETER_ERROR (RFC 9000
/// §18.2).
#[test]
fn a_client_refuses_a_preferred_address_of_a_server_without_a_connection_id() {
    let mut reason = None;
    handshake(
        Options {
            server_preferred_address_without_id: Some(PreferredAddress {
                addresses: PreferredAddressFamilies::Ipv4("192.0.2.1:4433".parse().unwrap()),
                connection_id: NonEmptyCid::new(cid(&[0xaa; 8])).unwrap(),
                stateless_reset_token: StatelessResetToken::new([0xbb; 16]),
            }),
            ..Options::default()
        },
        |run| {
            if let Poll::Ready(closed) = poll_now(run.client_handle.closed()) {
                reason = Some(closed);
            }
            reason.is_some()
        },
    );
    let Some(CloseReason::Local(cause)) = &reason else {
        panic!("the client closes by itself: {reason:?}");
    };
    let Some(ImmediateClose::Transport(close)) = cause.immediate_close() else {
        panic!("a transport close: {cause:?}");
    };
    assert_eq!(close.code, TransportErrorCode::TRANSPORT_PARAMETER_ERROR);
    // not one of the connection ID parameters, which close with the same code
    let cause = format!("{cause:?}");
    assert!(
        cause.contains("PreferredAddressWithZeroLengthSourceConnectionId"),
        "{cause}"
    );
}
