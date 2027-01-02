//! Protected v1 packets over in-memory links, including real TLS ticket resumption.
#![recursion_limit = "1024"]
#[path = "../../sakuya_connection/tests/common/mod.rs"]
mod common;
#[path = "../../sakuya_connection/tests/common/first_byte.rs"]
mod first_byte;
#[path = "../../sakuya_connection/tests/common/handshake_native.rs"]
mod fixtures;
include!("../../sakuya_connection/tests/common/choices.rs");
use bytes::Bytes;
use common::{
    Outer, TestClock, TestLink, TestReceiver, advance_to,
    events::{self, Recorded},
    ms,
};
use fixtures::*;
use kasen_handshake::client::{
    ServerTarget, checks::encrypted_extensions::EarlyDataOutcome, ticket::ClientTicketStore as _,
};
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_io::calls::WriteAllHostExt as _;
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::ConnectionComposition,
    prelude::*,
    share::SoleLogicalPath,
    v1::{
        self, advancing::version_resumption_scope, amplification::AddressValidation,
        application_handles::connection::ConnectionHandle, events::EventInitiator,
        first_flight::FirstFlight, handshake_done::ClientOnlyStart, new_token::ServerOnlyStart,
        retry::ContinueOnRetry,
    },
};
use sakuya_connection_grease_quic_bit::{self as grease, GreaseQuicBitConnectionArgs as Args};
use sakuya_datagram_routing_v1::claim::queue::DatagramDeliveryQueue;
use sakuya_datagram_routing_v1::route::{
    association::{MatchAssociation, PacketForms, RouteMatcher},
    index::RouteIndex,
};
use sakuya_test_support::driving::{self, SharedStart};
use sakuya_wire::parts::{List, list};
use sakuya_wire_v1::{
    connection_id::{ConnectionId, NonEmptyCid},
    header::VERSION,
    role::Role,
};
use std::{cell::RefCell, rc::Rc, sync::Arc, task::Poll};

choices!(pub Client,v1::Client<ClientConfiguration,common::TestTokenSink,ContinueOnRetry>,common::events::RecordingEvents);
choices!(pub Server,v1::Server<ServerConfiguration,common::TestNewTokenIssuer>,common::events::RecordingEvents);
/// Selects a cleared QUIC bit when greasing is permitted.
#[derive(Default)]
pub struct Clear;
thread_local! {
    static ON_REJECTION: RefCell<Option<ReleaseProbe>> = const {RefCell::new(None)};
    static CLOSE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static SEQUENCE: RefCell<Option<Vec<sakuya_connection::send_strategy::PlannedPacketKind>>> = const {RefCell::new(None)};
}
struct ReleaseProbe {
    id: common::TestLinkId,
    reenter: Box<dyn FnOnce()>,
}
impl Drop for TestLink {
    fn drop(&mut self) {
        let probe =
            ON_REJECTION.with_borrow_mut(|pending| pending.take_if(|probe| probe.id == self.0));
        if let Some(probe) = probe {
            (probe.reenter)();
        }
    }
}
impl grease::QuicBitPolicy for Clear {
    fn select_quic_bit<K: sakuya_connection::layer::LogicalPathKey>(
        &mut self,
        ctx: &grease::QuicBitContext<'_, K>,
        _: &impl nitori_crypto::Random,
    ) -> Result<bool, nitori_crypto::RandomError> {
        assert_eq!(ctx.version, VERSION);
        if ctx.closing {
            CLOSE_CALLS.set(CLOSE_CALLS.get() + 1);
        }
        Ok(SEQUENCE.with_borrow_mut(|seq| {
            let Some(log) = seq else { return false };
            log.push(ctx.kind);
            log.len().is_multiple_of(2)
        }))
    }
}
impl grease::GreaseQuicBitChoices for Client {
    type QuicBitPolicy = Clear;
}
impl grease::GreaseQuicBitChoices for Server {
    type QuicBitPolicy = Clear;
}
struct ClientDriver;
struct ServerDriver;
impl ServerDriver {
    fn try_connection(&self) {}
}

#[test]
fn composition_allows_an_inherent_try_connection() {
    ServerDriver.try_connection();
}
sakuya_connection::composition!(impl for ClientDriver:client Client,[v1::Part,grease::Part<Client>]);
sakuya_connection::composition!(impl for ServerDriver:server Server,[v1::Part,grease::Part<Server>]);

fn config(advertise: bool) -> Args {
    if advertise {
        Args::enabled()
    } else {
        Args::default()
    }
}

#[allow(
    clippy::arc_with_non_send_sync,
    reason = "the fixture runs on a single test thread"
)]
fn routes(ids: &[ConnectionId], advertise: bool) -> (Routing, TestReceiver) {
    let (mut routing, receiver) = Routing::new(&[]);
    for id in ids {
        let matcher = RouteMatcher::new(
            MatchAssociation::LocalCid(NonEmptyCid::new(*id).unwrap()),
            PacketForms::ALL,
            VERSION,
        )
        .with_clear_quic_bit(advertise);
        routing._registrations.push(
            routing
                .router
                .index()
                .register(matcher, Arc::new(Posting(receiver.poster()))),
        );
    }
    (routing, receiver)
}
fn verify_headers(role: Role, permitted: bool) {
    let mut heard = false;
    let mut headers = events::sent_headers(role).into_iter();
    let mut after = 0;
    for event in events::recorded(role) {
        match event {
            Recorded::Parameters(EventInitiator::Remote) => heard = true,
            Recorded::Sent { level, .. } => {
                let header = headers.next().unwrap();
                assert_eq!(
                    header[0] & 0x40 != 0,
                    !(heard && permitted),
                    "{role:?} {level:?}"
                );
                after += usize::from(heard);
            }
            _ => {}
        }
    }
    assert!(after > 0 && headers.next().is_none());
}
fn run(
    client_tls: ClientConfiguration,
    server_tls: ServerConfiguration,
    client_advertise: bool,
    server_advertise: bool,
    early_outcome: EarlyDataOutcome,
    exercise_paths: bool,
    mut done: impl FnMut() -> bool,
) {
    common::reset_links();
    events::reset();
    advance_to(ms(0));
    let (cl, sl) = (compatible_link(), compatible_link());
    let (cr, rx) = routes(&[cid(&CLIENT_CID)], client_advertise);
    // Cross the split deliberately: the driver contribution of the
    // opposite configuration must never change the wire promise.
    use sakuya_connection::start::PartStarts;
    type Parts = List![v1::Part, grease::Part<Client>];
    let inputs = |receiver, advertise| {
        list![
            args(
                ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
                AddressValidation::Validated,
                client_capacities(),
                FirstFlight::Datagrams(Vec::new()),
                receiver,
                &cr,
                first_local(&CLIENT_CID, 0xc1)
            ),
            config(advertise)
        ]
    };
    let (starts, _) =
        <Parts as PartStarts<Client, Parts>>::split_inputs(inputs(rx, client_advertise));
    let (_, driver_args) = <Parts as PartStarts<Client, Parts>>::split_inputs(inputs(
        routes(&[], false).1,
        !client_advertise,
    ));
    use nitori_driver::nitori_hetero::list::Append as _;
    let client_start = sakuya_connection::connection_driver::Connection::<ClientDriver>::start(
        TestClock,
        starts,
        driver_args.append(()),
        SoleLogicalPath,
        TestLink(cl.clone()),
    );
    let SharedStart {
        connection,
        driver: mut client_driver,
    } = driving::share(client_start, client_tls, |d| Rc::new(RefCell::new(d)));
    let client = ConnectionHandle::new(connection).unwrap();
    let co = Outer::new();
    assert!(co.poll(&mut client_driver).is_pending());
    let resuming = early_outcome != EarlyDataOutcome::NotOffered;
    let _early = if resuming {
        let layer = ready(client.early()).unwrap().unwrap();
        let (mut writer, reader) = layer.try_open_bi().unwrap();
        ready(writer.write_all_unpin(Bytes::from_static(b"early"), ())).unwrap();
        Some((layer, writer, reader))
    } else {
        None
    };
    assert!(co.poll(&mut client_driver).is_pending());
    let mut zero_rtt = false;
    let first = common::take_sent()
        .into_iter()
        .map(|(_, bytes)| {
            for packet in sakuya_wire_v1::protected_packet::into_packets(
                bytes.as_ref(),
                cid(&CLIENT_CID).length(),
            ) {
                let packet = packet.expect(
                    "all pre-parameter packets have the bit set, including resumed packets",
                );
                zero_rtt |= matches!(
                    packet,
                    sakuya_wire_v1::protected_packet::Packet::Protected(
                        sakuya_wire_v1::protected_packet::ProtectedPacket::ZeroRtt(..)
                    )
                );
            }
            arrived(bytes, &sl)
        })
        .collect();
    assert_eq!(zero_rtt, resuming);
    use sakuya_connection::v1::stateless_reset::StatelessResetSignal;
    use sakuya_datagram_routing_v1::route::reset::StatelessResetTokens as _;
    use sakuya_wire_v1::connection_id::StatelessResetToken;
    let reset_signal = Arc::new(StatelessResetSignal::new());
    let _token = exercise_paths.then(|| {
        // Queue a clear short header before the 1-RTT keys. Only the
        // second check, on authentication failure, can find this token.
        let packet = [&[0x01][..], &CLIENT_CID, &[0; 8], &[0x34; 16]].concat();
        cr.deliver(Bytes::from(packet), &cl);
        assert!(co.poll(&mut client_driver).is_pending());
        cr.reset_tokens.register(
            cl.peer,
            StatelessResetToken::new([0x34; 16]),
            reset_signal.clone(),
        )
    });
    let (sr, rx) = routes(&[cid(&CLIENT_DCID), cid(&SERVER_CID)], server_advertise);
    let server_start = ServerDriver::connection(
        TestClock,
        list![
            args(
                ServerOnlyStart::new(common::TestNewTokenIssuer),
                AddressValidation::NotValidated,
                server_capacities(),
                FirstFlight::Datagrams(first),
                rx,
                &sr,
                first_local(&SERVER_CID, 0x5e)
            ),
            config(server_advertise)
        ],
        SoleLogicalPath,
        TestLink(sl.clone()),
    );
    let SharedStart {
        connection,
        driver: mut server_driver,
    } = driving::share(server_start, server_tls, |d| Rc::new(RefCell::new(d)));
    let server = ConnectionHandle::new(connection).unwrap();
    let so = Outer::new();
    for tick in 0..3000 {
        advance_to(ms(tick));
        assert!(so.poll(&mut server_driver).is_pending());
        for (_, bytes) in common::take_sent() {
            cr.deliver(bytes, &cl);
        }
        assert!(co.poll(&mut client_driver).is_pending());
        for (_, bytes) in common::take_sent() {
            sr.deliver(bytes, &sl);
        }
        if matches!(poll_now(client.established()), Poll::Ready(Ok(_)))
            && matches!(poll_now(server.established()), Poll::Ready(Ok(_)))
            && (!exercise_paths || tick >= 50)
            && done()
        {
            assert_eq!(
                ready(client.handshake_completed()).unwrap().early_data,
                early_outcome
            );
            if client_advertise {
                use nitori_driver::need::Cap;
                use v1::application_handles::{
                    atomic_caps::{ProbeLinkPathCap, ProbeLinkPathError},
                    entry::ConnectionLoan,
                };
                type ClientParts = List![v1::Part, grease::Part<Client>];
                let rejected = TestLink(link());
                let reenter = client.clone();
                ON_REJECTION.set(Some(ReleaseProbe {
                    id: rejected.0.clone(),
                    reenter: Box::new(move || assert!(poll_now(reenter.established()).is_ready())),
                }));
                let result = client
                    .lend_connection::<Cap<ProbeLinkPathCap<Client, ClientParts>>, (), _>(|loan| {
                        match loan {
                            ConnectionLoan::Live(guard) => {
                                guard.probe_and_switch(SoleLogicalPath, rejected)
                            }
                            ConnectionLoan::Ended(_) => panic!("connection still live"),
                        }
                    });
                assert!(ON_REJECTION.take().is_none(), "rejected link was released");
                assert!(matches!(
                    result,
                    Err(ProbeLinkPathError::IncompatibleQuicBit { .. })
                ));
            }
            verify_headers(Role::Client, server_advertise);
            verify_headers(Role::Server, client_advertise);
            if exercise_paths {
                assert!(
                    reset_signal.received(),
                    "held short header rechecked after key installation"
                );
                use nitori_driver::need::Cap;
                use sakuya_connection::send_strategy::PlannedPacketKind;
                use v1::application_handles::{
                    atomic_caps::ProbeLinkPathCap, entry::ConnectionLoan,
                };
                type ClientParts = List![v1::Part, grease::Part<Client>];
                let target = TestLink(compatible_link());
                common::ON_CAPABILITY.set(Some(Box::new(|| {})));
                client
                    .lend_connection::<Cap<ProbeLinkPathCap<Client, ClientParts>>, (), _>(|loan| {
                        let ConnectionLoan::Live(guard) = loan else {
                            panic!("live")
                        };
                        guard.probe_and_switch(SoleLogicalPath, target.clone())
                    })
                    .unwrap();
                assert!(
                    common::ON_CAPABILITY.take().is_none(),
                    "guard must query the supplied link"
                );
                let _ = common::take_sent_markings();
                let base = events::sent_headers(Role::Client).len();
                SEQUENCE.set(Some(Vec::new()));
                assert!(co.poll(&mut client_driver).is_pending());
                let packets = common::take_sent();
                let sent = common::take_sent_markings();
                let log = SEQUENCE.take().unwrap();
                assert!(log.contains(&PlannedPacketKind::OneRttProbe), "{log:?}");
                let headers = events::sent_headers(Role::Client);
                assert_eq!(log.len(), headers.len() - base);
                let mut probe = false;
                for (i, ((_, bytes), (over, _))) in packets.iter().zip(sent).enumerate() {
                    assert_eq!(bytes[0] & 0x40 != 0, i % 2 == 1);
                    if over == target.0 {
                        assert_eq!(log[i], PlannedPacketKind::OneRttProbe);
                        probe = true;
                    }
                }
                assert!(probe);
            }
            CLOSE_CALLS.set(0);
            client.close(common::AppClose(1));
            assert!(co.poll(&mut client_driver).is_pending());
            let packets = common::take_sent();
            assert!(!packets.is_empty());
            if server_advertise && !exercise_paths {
                let calls = CLOSE_CALLS.get();
                assert_eq!(calls, 1);
                assert_eq!(packets.len(), 1);
                let mut short = vec![0x40];
                short.extend_from_slice(&CLIENT_CID);
                short.resize(32, 0);
                advance_to(ms(tick + 1));
                cr.deliver(Bytes::from(short), &cl);
                assert!(co.poll(&mut client_driver).is_pending());
                let copies = common::take_sent();
                assert_eq!(copies.len(), 1);
                assert_eq!(copies[0].1, packets[0].1);
                assert_eq!(CLOSE_CALLS.get(), calls);
            }
            for (_, bytes) in packets {
                assert_eq!(bytes[0] & 0x40 == 0, server_advertise);
                sr.deliver(bytes, &sl);
            }
            assert!(so.poll(&mut server_driver).is_pending());
            assert!(poll_now(server.closed()).is_ready());
            return;
        }
    }
    panic!(
        "handshake stalled: {:?} {:?}",
        events::recorded(Role::Client),
        events::recorded(Role::Server)
    );
}
#[test]
fn crossed_driver_inputs_preserve_independent_directions_and_closing() {
    for c in [false, true] {
        for s in [false, true] {
            let clock = tls_clock();
            run(
                client_configuration(&clock, 1),
                server_configuration(&clock),
                c,
                s,
                EarlyDataOutcome::NotOffered,
                false,
                || true,
            );
        }
    }
}
#[test]
fn resumption_requires_fresh_permission() {
    for old in [false, true] {
        for new in [false, true] {
            for outcome in [EarlyDataOutcome::Accepted, EarlyDataOutcome::Rejected] {
                let clock = tls_clock();
                let clients = client_tickets(&clock);
                let servers = server_tickets(&clock);
                let target = ServerTarget::from_host_name("example.com").unwrap();
                let scope = version_resumption_scope(VERSION);
                let connect = |advertise, early: bool| {
                    run(
                        client_configuration_with_tickets(&clock, 1, clients.clone()),
                        if early && outcome == EarlyDataOutcome::Rejected {
                            server_configuration(&clock)
                        } else {
                            server_configuration_with_tickets(&clock, servers.clone())
                        },
                        true,
                        advertise,
                        if early {
                            outcome
                        } else {
                            EarlyDataOutcome::NotOffered
                        },
                        false,
                        || {
                            if early {
                                return true;
                            }
                            let Some(ticket) = clients.take(&target, &scope) else {
                                return false;
                            };
                            assert!(ticket.early_data);
                            clients.store(&target, &scope, ticket);
                            true
                        },
                    )
                };
                connect(old, false);
                connect(new, true);
            }
        }
    }
}
#[test]
fn decorators_preserve_the_bit_in_both_orders() {
    use sakuya_connection::protocol::{Protocol, ProtocolList, ProtocolOf};
    use sakuya_connection_multipath::Part as Mp;
    use sakuya_connection_reset_stream_at::Part as Reset;
    type Bit = <ProtocolOf<List![v1::Part, grease::Part<Client>]> as Protocol>::QuicBit;
    fn preserved<P: ProtocolList>()
    where
        ProtocolOf<P>: Protocol<QuicBit = Bit>,
    {
    }
    preserved::<List![v1::Part, grease::Part<Client>, Mp, Reset]>();
    type Other = List![v1::Part, Mp, Reset, grease::Part<Client>];
    fn has_policy<P: ProtocolList>()
    where
        <ProtocolOf<P> as Protocol>::QuicBit: sakuya_connection::protocol::PeerQuicBit<
                P,
                sakuya_wire_v1::transport_parameters::TransportParameterSlots<Other>,
            >,
    {
    }
    has_policy::<Other>();
}

#[test]
fn incompatible_initial_link_is_rejected_before_driver_construction() {
    use nitori_driver::nitori_hetero::list::Append as _;
    use sakuya_connection::{protocol::IncompatibleQuicBitError, start::PartStarts};
    type Parts = List![v1::Part, grease::Part<Client>];
    let configured = |client_advertise| {
        let (cr, rx) = routes(&[cid(&CLIENT_CID)], true);
        list![
            args(
                ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
                AddressValidation::Validated,
                client_capacities(),
                FirstFlight::Datagrams(Vec::new()),
                rx,
                &cr,
                first_local(&CLIENT_CID, 0xc1)
            ),
            config(client_advertise)
        ]
    };
    let inputs = || configured(true);
    let attempt = || TestLink(link());
    for advertise in [false, true] {
        let (starts, _) = <Parts as PartStarts<Client, Parts>>::split_inputs(configured(advertise));
        let (_, args) = <Parts as PartStarts<Client, Parts>>::split_inputs(configured(!advertise));
        let result = sakuya_connection::connection_driver::Connection::<ClientDriver>::try_start(
            TestClock,
            starts,
            args.append(()),
            SoleLogicalPath,
            attempt(),
        );
        assert_eq!(result.is_err(), advertise);
    }
    assert!(matches!(
        ClientDriver::try_connection(TestClock, inputs(), SoleLogicalPath, attempt()),
        Err(IncompatibleQuicBitError)
    ));
    let split = || <Parts as PartStarts<Client, Parts>>::split_inputs(inputs());
    let (starts, args) = split();
    assert!(matches!(
        sakuya_connection::connection_driver::Connection::<ClientDriver>::try_start(
            TestClock,
            starts,
            args.append(()),
            SoleLogicalPath,
            attempt()
        ),
        Err(IncompatibleQuicBitError)
    ));
    assert!(
        std::panic::catch_unwind(|| ClientDriver::connection(
            TestClock,
            inputs(),
            SoleLogicalPath,
            attempt()
        ))
        .is_err()
    );
    assert!(
        std::panic::catch_unwind(|| {
            let (starts, args) = split();
            sakuya_connection::connection_driver::Connection::<ClientDriver>::start(
                TestClock,
                starts,
                args.append(()),
                SoleLogicalPath,
                attempt(),
            )
        })
        .is_err()
    );
    let _started = ClientDriver::try_connection(
        TestClock,
        inputs(),
        SoleLogicalPath,
        TestLink(compatible_link()),
    )
    .unwrap();
}

// A peer Initial establishes the server CID before EncryptedExtensions.
fn server_ping() -> Bytes {
    use sakuya_connection::v1::{driver_declarations::VersionProtection as _, keys::DirectionKeys};
    use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
    use sakuya_wire_v1::{
        header::{LongPacketHeader, V1, codec::write_long_packet_header},
        packet_number::{PacketNumber, PacketNumberLength},
    };
    let secrets = V1
        .initial_secrets(&AwsLcBackend, &cid(&CLIENT_DCID))
        .unwrap();
    let keys = DirectionKeys::derive(
        &AwsLcBackend,
        nitori_crypto::AeadAlgorithm::Aes128Gcm,
        &secrets.server,
    );
    let header = LongPacketHeader::initial(
        cid(&CLIENT_CID),
        cid(&SERVER_CID),
        VarIntWidth::One,
        Bytes::new(),
        PacketNumberLength::One,
        VarIntField::shortest(VarInt::from_u32(21)),
    )
    .unwrap();
    let mut wire = Vec::new();
    write_long_packet_header(&mut wire, header);
    let offset = wire.len();
    wire.extend([0, 1, 0, 0, 0]);
    wire.extend([0; 16]);
    keys.packet()
        .seal(PacketNumber::new(0).unwrap(), &mut wire, offset + 1)
        .unwrap();
    keys.header().apply(&mut wire, offset).unwrap();
    Bytes::from(wire)
}

#[test]
fn received_parameters_control_handshake_packets_and_pto_retransmissions() {
    use kasen_handshake::{
        client::checks::client_hello::EarlyDataOffered,
        crypto_stream::CryptoLevel,
        message::MessageLimits,
        schedule::{HandshakeTrafficSecrets, TrafficSecret, ZeroRttSendTrafficSecret},
    };
    use nitori_crypto::{AeadAlgorithm, HashAlgorithm};
    use nitori_driver::driver::ViewField;
    use sakuya_connection::{
        kind::Open,
        v1::{
            crypto::HandshakeWindow,
            handshake::{
                Started,
                transport::{ClientTransport as _, Transport as _},
            },
            parameters::PeerTransportParameters,
        },
    };
    use sakuya_wire_v1::{
        encryption_level::EncryptionLevel, transport_parameters::TransportParameterSlots,
    };
    type Parts = List![v1::Part, grease::Part<Client>];
    common::reset_links();
    events::reset();
    advance_to(ms(0));
    let cl = compatible_link();
    let (routing, rx) = routes(&[cid(&CLIENT_CID)], true);
    let Started {
        connection,
        mut handshake,
    } = ClientDriver::connection(
        TestClock,
        list![
            args(
                ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
                AddressValidation::Validated,
                client_capacities(),
                FirstFlight::Datagrams(Vec::new()),
                rx,
                &routing,
                first_local(&CLIENT_CID, 0xc1)
            ),
            config(true)
        ],
        SoleLogicalPath,
        TestLink(cl.clone()),
    );
    let mut driver =
        sakuya_connection::connection_driver::ConnectionDriver::exclusive(connection).unwrap();
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    let secret = || TrafficSecret::zeroed(HashAlgorithm::Sha256);
    handshake
        .interact(&mut driver, |t| {
            t.client_parameters()?;
            t.early_data(Some(EarlyDataOffered {
                aead: AeadAlgorithm::Aes128Gcm,
                secret: ZeroRttSendTrafficSecret(secret()),
                transport_parameters: Bytes::new(),
                application_protocol: None,
            }))
        })
        .unwrap()
        .unwrap();
    routing.deliver(server_ping(), &cl);
    assert!(outer.poll(&mut driver).is_pending());
    let _ = common::take_sent();
    let window = HandshakeWindow::check(
        64 * 1024 + 4,
        HandshakeWindow::client_message_requirement(&MessageLimits::default()),
    )
    .unwrap();
    let current = [
        &[0x00, 8][..],
        &CLIENT_DCID,
        &[0x0f, 8],
        &SERVER_CID,
        &[0x6a, 0xb2, 0],
    ]
    .concat();
    handshake
        .interact(&mut driver, |t| {
            t.enable_handshake(
                window,
                AeadAlgorithm::Aes128Gcm,
                &HandshakeTrafficSecrets {
                    send: secret(),
                    receive: secret(),
                },
            )?;
            t.server_parameters(&current)
        })
        .unwrap()
        .unwrap();
    SEQUENCE.set(Some(Vec::new()));
    let base = events::sent_headers(Role::Client).len();
    handshake
        .interact(&mut driver, |t| {
            t.move_output_to(CryptoLevel::Handshake);
            t.write(&mut &b"pending handshake data"[..])
        })
        .unwrap()
        .unwrap();
    assert!(outer.poll(&mut driver).is_pending());
    let first = common::take_sent();
    assert!(!first.is_empty());
    // Drop the flight. The PTO sends another packet with the same CRYPTO.
    advance_to(ms(2000));
    assert!(outer.poll(&mut driver).is_pending());
    let retransmission = common::take_sent();
    assert!(!retransmission.is_empty());
    let in_window = driver
        .operate(&Open::<Client, Parts>::at(), |view| {
            ViewField::<PeerTransportParameters<TransportParameterSlots<Parts>>>::field(&view)
                .remembered_and_received()
                .is_some()
        })
        .unwrap()
        .unwrap();
    assert!(in_window);
    let sequence = SEQUENCE.take().unwrap();
    let headers = events::sent_headers(Role::Client);
    let details = events::sent_details(Role::Client);
    assert_eq!(sequence.len(), headers.len() - base);
    for (i, header) in headers[base..].iter().enumerate() {
        assert_eq!(header[0] & 0x40 != 0, i % 2 == 1);
    }
    let copies = details[base..]
        .iter()
        .filter(|(level, _, _, data)| {
            *level == EncryptionLevel::Handshake && data.windows(7).any(|w| w == b"pending")
        })
        .count();
    assert!(copies >= 2, "{details:?}");
}

#[test]
fn clear_short_header_held_for_keys_and_per_packet_probe_selection() {
    let clock = tls_clock();
    run(
        client_configuration(&clock, 1),
        server_configuration(&clock),
        true,
        true,
        EarlyDataOutcome::NotOffered,
        true,
        || true,
    );
}

mod shared_probes {
    use super::*;
    use nitori_driver::{driver::ViewField, need::Cap, structure::KeyAddress};
    use sakuya_connection::{
        connection_driver::ConnectionDriver,
        kind::Connection,
        protocol::{QuicBitLink, QuicBitState},
        v1::{
            application_handles::atomic_caps::{ProbeLinkPathCap, ProbeLinkPathError},
            continuation::Running,
        },
    };
    use sakuya_link::{ArrivalFacts, Link};
    type Parts = List![v1::Part, grease::Part<Client>];
    type Root = Connection<Client, Parts>;

    fn client() -> v1::handshake::Started<ClientDriver> {
        let (routing, rx) = routes(&[cid(&CLIENT_CID)], true);
        ClientDriver::connection(
            TestClock,
            list![
                args(
                    ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
                    AddressValidation::Validated,
                    client_capacities(),
                    FirstFlight::Datagrams(Vec::new()),
                    rx,
                    &routing,
                    first_local(&CLIENT_CID, 0xc1)
                ),
                config(true)
            ],
            SoleLogicalPath,
            TestLink(compatible_link()),
        )
    }

    #[test]
    fn shared_running_allows_reentry_and_survives_a_panicking_release() {
        let started = client();
        let connection = Rc::new(RefCell::new(started.connection));
        let mut driver = ConnectionDriver::new(connection.clone()).unwrap();
        assert!(Outer::new().poll(&mut driver).is_pending());
        let mut running = Running::new(driver);
        for unwind in [false, true] {
            let rejected = TestLink(link());
            let reenter = connection.clone();
            ON_REJECTION.set(Some(ReleaseProbe {
                id: rejected.0.clone(),
                reenter: Box::new(move || {
                    let _loan = reenter.try_borrow_mut().expect("connection unlocked");
                    if unwind {
                        std::panic::panic_any(71_u8);
                    }
                }),
            }));
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                running.with_driver(|driver| {
                    let result = driver
                        .lend::<Root, Cap<ProbeLinkPathCap<Client, Parts>>, _>(
                            &KeyAddress::here(),
                            |guard| guard.probe_and_switch(SoleLogicalPath, rejected),
                        )
                        .unwrap()
                        .unwrap();
                    assert!(matches!(
                        result,
                        Err(ProbeLinkPathError::IncompatibleQuicBit { .. })
                    ));
                    assert!(ON_REJECTION.with_borrow(Option::is_some));
                });
            }));
            if unwind {
                assert_eq!(result.unwrap_err().downcast_ref::<u8>(), Some(&71));
            } else {
                result.unwrap();
            }
            assert!(ON_REJECTION.take().is_none());
            running.with_driver(|driver| {
                driver
                    .operate::<Root, _>(&KeyAddress::here(), |_| ())
                    .unwrap()
                    .unwrap()
            });
        }
    }

    #[test]
    fn wrappers_must_opt_in_for_start_active_passive_and_guard_admission() {
        fn check<L: Link<Instant = std::time::Duration> + 'static>(link: L, allowed: bool) {
            let mut started = client();
            let arrival = ArrivalFacts::new(link.clone(), common::now(), None);
            let active = QuicBitLink::new(link.clone());
            assert_eq!(
                QuicBitState::<Parts>::check_initial(true, &link).is_ok(),
                allowed
            );
            started
                .connection
                .operate::<Root, _>(&KeyAddress::here(), |view| {
                    let bit = ViewField::<QuicBitState<Parts>>::field(&view);
                    assert_eq!(bit.check_capability(&active).is_ok(), allowed);
                    assert_eq!(bit.check_arrival(&arrival).is_ok(), allowed);
                    assert_eq!(
                        bit.check_capability(&QuicBitLink::admitted(link)).is_ok(),
                        allowed
                    );
                })
                .unwrap()
                .unwrap();
        }
        let link = TestLink(compatible_link());
        check(link.clone(), true);
        check(first_byte::Multiplexed(link.clone()), false);
        check(first_byte::Explicit(link), false);
    }
}
