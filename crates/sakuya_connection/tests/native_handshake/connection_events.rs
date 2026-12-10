use sakuya_connection::{
    shared::DrivenFromOutside,
    v1::events::{CloseTrigger, ConnectionState, EventInitiator, KeyChange},
};
use sakuya_wire_v1::header::VERSION;

use super::*;
use common::events::Recorded;

#[test]
fn first_poll_reports_start_before_any_packet_events() {
    with_native_drivers(
        ServerFirstFlight::Read,
        1,
        |_, _, _, _, server, _, _, outer| {
            assert!(events::recorded(Role::Server).is_empty());
            assert!(outer.poll(server).is_pending());

            let start = [
                Recorded::Started,
                Recorded::State(ConnectionState::Attempted),
                Recorded::Version(VERSION),
                Recorded::KeyUpdated(KeyChange {
                    level: EncryptionLevel::Initial,
                    sender: Role::Client,
                    key_phase: None,
                    trigger: None,
                }),
                Recorded::KeyUpdated(KeyChange {
                    level: EncryptionLevel::Initial,
                    sender: Role::Server,
                    key_phase: None,
                    trigger: None,
                }),
            ];
            let recorded = events::recorded(Role::Server);
            assert!(
                recorded.starts_with(&start),
                "start events must precede the preread and outgoing packets: {recorded:?}"
            );
            assert!(
                recorded[start.len()..]
                    .iter()
                    .any(|event| matches!(event, Recorded::Received { .. })),
                "the first poll reported the preread packet: {recorded:?}"
            );

            assert!(outer.poll(server).is_pending());
            assert_eq!(
                events::recorded(Role::Server)
                    .iter()
                    .filter(|event| **event == Recorded::Started)
                    .count(),
                1
            );
        },
    );
}

#[test]
fn dropping_before_first_poll_reports_no_connection_events() {
    with_native_drivers(
        ServerFirstFlight::Read,
        1,
        |_, _, _, _, server, _, _, outer| {
            assert!(events::recorded(Role::Server).is_empty());

            server.driving_dropped();

            assert!(events::recorded(Role::Server).is_empty());
            assert_eq!(outer.poll(server), Poll::Ready(()));
            assert!(events::recorded(Role::Server).is_empty());
        },
    );
}

#[test]
fn dropping_after_first_poll_reports_the_abort_once() {
    with_native_drivers(
        ServerFirstFlight::Read,
        1,
        |_, _, _, _, server, _, _, outer| {
            assert!(outer.poll(server).is_pending());
            let before_drop = events::recorded(Role::Server).len();

            server.driving_dropped();

            let recorded = events::recorded(Role::Server);
            assert_eq!(
                &recorded[before_drop..],
                &[
                    Recorded::Closed {
                        initiator: EventInitiator::Local,
                        trigger: CloseTrigger::Aborted,
                    },
                    Recorded::State(ConnectionState::Closed),
                ]
            );
            assert_eq!(outer.poll(server), Poll::Ready(()));
            assert_eq!(events::recorded(Role::Server), recorded);
        },
    );
}

#[test]
fn a_sealed_close_keeps_receiving_keys_and_draining_releases_both_halves() {
    use std::time::Duration;

    use v1::send_planning::{SendStrategyCore, SendStrategyOf};

    with_native_handshake_drivers(|client, co, _, _, server, sr, sl, so| {
        let close = client
            .operate(&KeyAddress::<ClientRoot, ClientRoot>::here(), |view| {
                ViewField::<CloseRequestCell<common::AppClose>>::into_field(view).clone()
            })
            .unwrap()
            .expect("the connected client has a live root");
        close.request(common::AppClose(5));
        poll_and_deliver(co, client, sr, sl);

        let (sends, receives) = client
            .operate(&KeyAddress::<ClientRoot, ClientRoot>::here(), |view| {
                let keys = ViewField::<OneRttKeys<AwsLcBackend, Duration>>::into_field(view);
                (keys.send().is_some(), keys.receive().is_some())
            })
            .unwrap()
            .expect("the client remains in the closing period");
        assert_eq!((sends, receives), (false, true));

        assert!(so.poll(server).is_pending());
        let (sends, receives, has_strategy) = server
            .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
                let list_pat![keys, core] = view.into_fields::<List![
                    OneRttKeys<AwsLcBackend, Duration>,
                    SendStrategyCore<SendStrategyOf<ServerChoices, Parts>>,
                ]>();
                (
                    keys.send().is_some(),
                    keys.receive().is_some(),
                    core.strategy().is_some(),
                )
            })
            .unwrap()
            .expect("the server remains in the draining period");
        assert_eq!((sends, receives, has_strategy), (false, false, false));
        let recorded = events::recorded(Role::Server);
        for sender in [Role::Client, Role::Server] {
            assert!(recorded.iter().any(|event| matches!(event,
                Recorded::KeyDiscarded(key) if key.level == EncryptionLevel::OneRtt && key.sender == sender
            )));
        }
    });
}

#[test]
fn a_probe_timeout_reports_recovery_metrics_without_an_ack() {
    use std::time::Duration;

    use nitori_driver_timer::TimerTable;
    use sakuya_connection::kind::Recovery;
    use v1::pto::ProbeTimeout;

    with_native_drivers(
        ServerFirstFlight::Datagrams,
        1,
        |client, outer, _, link, _, _, _, _| {
            let recovery = KeyAddress::<ClientRoot, ClientRoot>::below::<
                LogicalPath<ClientChoices, Parts>,
                _,
                _,
            >(
                SoleLogicalPath,
                KeyAddress::below::<LinkPath<ClientChoices, Parts>, _, _>(
                    link.clone(),
                    KeyAddress::child::<Recovery<ClientChoices, Parts>, _>(()),
                ),
            );
            let deadline = client
                .operate(&recovery, |view| {
                    let waker = ViewField::<ProbeTimeout<Duration>>::waker(&view);
                    ViewField::<TimerTable<TestClock, ConnectionPriority>>::field(&view)
                        .get(&waker)
                        .expect("the first flight armed a PTO")
                })
                .unwrap()
                .expect("the client has a recovery layer");
            let before = events::recorded(Role::Client).len();
            // Leave the server unpolled, so no ACK can reach the client.
            advance_to(deadline);
            assert!(outer.poll(client).is_pending());
            assert!(
                events::recorded(Role::Client)[before..]
                    .iter()
                    .any(|event| matches!(event, Recorded::Metrics { .. }))
            );
        },
    );
}

#[test]
fn server_ticket_issue_failure_reports_event_and_keeps_connection_open() {
    use std::{cell::RefCell, rc::Rc, sync::Arc};

    use kasen_handshake::{
        message::new_session_ticket::TicketLifetime, server::ticket::ZeroRttOnceTicketTable,
    };
    use nitori_io::{ChunkSegment, ReadChunkHostExt as _, calls::WriteAllHostExt as _};
    use sakuya_connection::{
        shared::SharedConnection,
        v1::{
            application_handles::{
                connection::ConnectionHandle,
                established_layer::{AcceptStreams, OpenStreams},
                stream::StreamWrite,
            },
            close::CloseReasonRecord,
        },
    };

    struct LocalShared<'a, D>(Rc<RefCell<&'a mut D>>);

    impl<D> Clone for LocalShared<'_, D> {
        fn clone(&self) -> Self {
            Self(Rc::clone(&self.0))
        }
    }

    impl<D> SharedConnection for LocalShared<'_, D> {
        type Driver = D;
        fn with<R>(&self, op: impl FnOnce(&mut D) -> R) -> R {
            op(&mut self.0.borrow_mut())
        }
    }

    let clock = tls_clock();
    let full_tickets = ZeroRttOnceTicketTable::new(
        AwsLcBackend,
        Arc::clone(&clock),
        1,
        TicketLifetime::new(3600).unwrap(),
        true,
        0,
    );
    with_native_drivers_with_engines(
        ServerFirstFlight::Datagrams,
        client_engine(&clock, 1),
        server_engine_with_tickets(&clock, full_tickets),
        None,
        |client, co, cr, cl, server, sr, sl, so| {
            run_native_handshake(client, co, cr, cl, server, sr, sl, so);
            poll_and_deliver(so, server, cr, cl);

            let recorded = events::recorded(Role::Server);
            assert!(
                recorded.iter().any(|event| matches!(
                    event,
                    Recorded::SessionTicketIssueFailed { reason }
                        if reason.contains("ticket sealing failed")
                            && reason.contains("ticket table full")
                )),
                "expected SessionTicketIssueFailed with root cause: {recorded:?}"
            );
            assert!(
                !recorded
                    .iter()
                    .any(|event| matches!(event, Recorded::Closed { .. })),
                "server must stay open after non-fatal ticket failure: {recorded:?}"
            );
            let server_closed = server
                .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
                    ViewField::<CloseReasonRecord<v1::CloseCauseOf<ServerChoices, Parts>>>::into_field(view)
                        .is_written()
                })
                .unwrap()
                .expect("server root lives");
            assert!(!server_closed);

            let client_shared = LocalShared(Rc::new(RefCell::new(client)));
            let server_shared = LocalShared(Rc::new(RefCell::new(server)));
            let client_handle = ConnectionHandle::new(client_shared.clone());
            let server_handle = ConnectionHandle::new(server_shared.clone());
            let Poll::Ready(Ok(client_layer)) = poll_now(client_handle.established()) else {
                panic!("client established");
            };
            let Poll::Ready(Ok(server_layer)) = poll_now(server_handle.established()) else {
                panic!("server established");
            };

            let (mut c_writer, mut c_reader) = client_layer.try_open_bi().expect("open bi stream");
            ready(c_writer.write_all_unpin(Bytes::from_static(b"ping"), ())).expect("write ping");
            c_writer.close().expect("close client send");

            let mut accepted = None;
            let mut server_rx = Vec::new();
            let mut client_rx = Vec::new();
            let mut server_replied = false;
            for tick in 0..50 {
                advance_to(common::now() + ms(1 + tick));
                client_shared.with(|c| poll_and_deliver(co, c, sr, sl));
                server_shared.with(|s| poll_and_deliver(so, s, cr, cl));
                if accepted.is_none()
                    && let Poll::Ready(Ok(stream)) = poll_now(server_layer.accept_bi())
                {
                    accepted = Some(stream);
                }
                if let Some((s_writer, s_reader)) = &mut accepted
                    && !server_replied
                {
                    while let Poll::Ready(Ok(Some(ChunkSegment { chunk, .. }))) =
                        poll_now(s_reader.read_chunk_unpin(NonZeroUsize::new(16).unwrap()))
                    {
                        server_rx.extend_from_slice(&chunk);
                    }
                    if server_rx == b"ping" {
                        ready(s_writer.write_all_unpin(Bytes::from_static(b"pong"), ()))
                            .expect("write pong");
                        s_writer.close().expect("close server send");
                        server_replied = true;
                    }
                }
                while let Poll::Ready(Ok(Some(ChunkSegment { chunk, .. }))) =
                    poll_now(c_reader.read_chunk_unpin(NonZeroUsize::new(16).unwrap()))
                {
                    client_rx.extend_from_slice(&chunk);
                }
                if server_replied && client_rx == b"pong" {
                    return;
                }
            }
            panic!(
                "application data exchange did not complete: server_rx={server_rx:?} client_rx={client_rx:?}"
            );
        },
    );
}

#[test]
fn client_discards_zero_rtt_keys_on_hello_retry_request_before_server_finished() {
    use std::sync::Arc;

    use kasen_handshake::{
        cipher_suite::CipherSuite,
        client::{ServerTarget, engine::EarlyDataOutcome, ticket::ClientTicketStore as _},
        server::{
            choice::{GroupPreference, PreferenceTable},
            engine::{ServerHandshake, ServerHandshakeSettings},
            identity::CertifiedKey,
            layers::PassThroughLayers,
            peer::NoCertificateRequest,
            targets::SniTargets,
        },
    };
    use nitori_crypto::NamedGroup;
    use sakuya_connection::v1::keys::ZeroRttSending;

    let clock = tls_clock();
    let client_store = client_tickets(&clock);
    let server_store = server_tickets(&clock);

    // First handshake: populate a 0-RTT ticket in `client_store`.
    with_native_drivers_with_engines(
        ServerFirstFlight::Datagrams,
        client_engine_with_tickets(&clock, 1, Arc::clone(&client_store)),
        server_engine_with_tickets(&clock, server_store.clone()),
        None,
        |client, co, cr, cl, server, sr, sl, so| {
            run_native_handshake(client, co, cr, cl, server, sr, sl, so);
            let target = ServerTarget::from_host_name("example.com").unwrap();
            for tick in 0..50 {
                if let Some(ticket) = client_store.take(&target) {
                    client_store.store(&target, ticket);
                    break;
                }
                advance_to(common::now() + ms(1 + tick));
                poll_and_deliver(so, server, cr, cl);
                poll_and_deliver(co, client, sr, sl);
            }
        },
    );

    // Second handshake: server requires SECP256R1 while client's first flight offers X25519 -> HRR.
    let mut targets = SniTargets::new();
    targets.insert("example.com", "web", vec![h3()]);
    let hrr_server = ServerHandshake::new(
        AwsLcBackend,
        PreferenceTable::new(
            vec![
                CipherSuite::TLS_AES_128_GCM_SHA256,
                CipherSuite::TLS_AES_256_GCM_SHA384,
            ],
            vec![NamedGroup::SECP256R1],
            GroupPreference::KeyShareFirst,
        ),
        server_store,
        PassThroughLayers,
        targets,
        CertifiedKey::new(vec![Bytes::from(pki::leaf())], pki::key(2)).unwrap(),
        NoCertificateRequest,
        Arc::clone(&clock),
        (),
        ServerHandshakeSettings::default(),
    );

    with_native_drivers_with_engines(
        ServerFirstFlight::Datagrams,
        client_engine_with_tickets(&clock, 1, client_store),
        hrr_server,
        None,
        |client, co, cr, cl, server, sr, sl, so| {
            // Client already wrote ClientHello and opened 0-RTT sending keys.
            let open_before_hrr = client
                .operate(&KeyAddress::<ClientRoot, ClientRoot>::here(), |view| {
                    matches!(
                        ViewField::<ZeroRttSending<AwsLcBackend>>::into_field(view),
                        ZeroRttSending::Open(_)
                    )
                })
                .unwrap()
                .expect("client root lives");
            assert!(open_before_hrr, "client should have opened 0-RTT keys");

            // Server sends HelloRetryRequest only.
            poll_and_deliver(so, server, cr, cl);
            // Client reads HRR (before ServerHello/EncryptedExtensions/ServerFinished exist).
            assert!(co.poll(client).is_pending());

            let closed_on_hrr = client
                .operate(&KeyAddress::<ClientRoot, ClientRoot>::here(), |view| {
                    matches!(
                        ViewField::<ZeroRttSending<AwsLcBackend>>::into_field(view),
                        ZeroRttSending::Closed
                    )
                })
                .unwrap()
                .expect("client root lives");
            assert!(
                closed_on_hrr,
                "0-RTT sending keys must close immediately on HelloRetryRequest"
            );
            let client_events = events::recorded(Role::Client);
            assert!(
                client_events.contains(&Recorded::KeyDiscarded(KeyChange {
                    level: EncryptionLevel::ZeroRtt,
                    sender: Role::Client,
                    key_phase: None,
                    trigger: None,
                })),
                "expected ZeroRtt key_discarded on HRR: {client_events:?}"
            );
            assert!(
                !client_events.contains(&Recorded::State(ConnectionState::HandshakeComplete)),
                "handshake must not be complete on HRR: {client_events:?}"
            );

            // Finish the retried handshake cleanly and confirm 0-RTT was rejected.
            let _ = common::take_sent();
            poll_and_deliver(co, client, sr, sl);
            run_native_handshake(client, co, cr, cl, server, sr, sl, so);

            use sakuya_connection::{
                shared::SharedConnection, v1::application_handles::connection::ConnectionHandle,
            };
            use std::{cell::RefCell, rc::Rc};

            struct ClientShared<'a>(&'a Rc<RefCell<&'a mut ConnectionDriver<ClientDriver>>>);

            impl Clone for ClientShared<'_> {
                fn clone(&self) -> Self {
                    Self(self.0)
                }
            }

            impl<'a> SharedConnection for ClientShared<'a> {
                type Driver = ConnectionDriver<ClientDriver>;
                fn with<R>(&self, op: impl FnOnce(&mut Self::Driver) -> R) -> R {
                    op(&mut self.0.borrow_mut())
                }
            }

            let cell = Rc::new(RefCell::new(client));
            let handle = ConnectionHandle::new(ClientShared(&cell));
            let Poll::Ready(Ok(facts)) = poll_now(handle.handshake_completed()) else {
                panic!("client handshake facts");
            };
            assert_eq!(facts.early_data, EarlyDataOutcome::Rejected);
        },
    );
}
