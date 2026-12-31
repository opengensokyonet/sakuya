use std::{cell::RefCell, num::NonZeroUsize, rc::Rc, task::Poll, time::Duration};

use bytes::Bytes;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{driver::ViewField, need::Cap, structure::KeyAddress};
use nitori_hetero::{List, list, list_pat};
use nitori_io::{ChunkSegment, ReadChunkHostExt, calls::WriteAllHostExt};
use sakuya_connection::{
    clock::ConnectionChoices,
    kind::{Connection, LinkPath, LogicalPath, Open, SendSide},
    prelude::*,
    role::{ActiveLinkPath, derive_link_path_role, driver::LinkPathExpiry},
    send_strategy::LinkPathRoleKind,
    share::SoleLogicalPath,
    v1::{
        self,
        advancing::ConnectionExporter,
        amplification::AddressValidation,
        application_handles::{
            atomic_caps::{ProbeLinkPathCap, ProbeLinkPathError},
            connection::{ConnectionHandle, ExporterOf},
            entry::ConnectionLoan,
        },
        close::CloseReasonRecord,
        common_choices::{CommonHostChoices, V1Choices},
        confirmation::HandshakeConfirmation,
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        keys::{OneRttKeys, OneRttProtection as _},
        new_token::ServerOnlyStart,
        path_availability::{
            NoViablePathContext, NoViablePathDecision, NoViablePathPolicy, RemainingLinkPath,
            driver::PathAvailabilityOf,
        },
        retry::ContinueOnRetry,
        state_choices::{StateHostChoices, StateMakerChoices},
    },
};
use sakuya_test_support::connection_driver::{ServerChoices, ServerDriver};
use sakuya_wire_v1::{
    frame::{Frame, FrameTypeValue, codec::read_fields},
    packet_number::PacketNumber,
    role::Role,
    transport_parameters::{TransportParameters, disable_active_migration::DisableActiveMigration},
};

use super::{
    connection::{ObservedLinkPathRole, Parts},
    failing_random::FailingRandom,
};
use crate::{
    common::{self, Outer, TestClock, TestLink, TestLinkId, TestReceiver, advance_to, ms},
    fixtures::{
        CLIENT_CID, CLIENT_DCID, ClientConfiguration, Routing, SERVER_CID, args, arrived, cid,
        client_capacities, client_configuration, first_local, link, poll_now, ready,
        server_capacities, server_configuration, tls_clock,
    },
};

#[derive(Default)]
pub(super) struct WaitUntilWindowPolicy;

impl<K: sakuya_connection::layer::LogicalPathKey> NoViablePathPolicy<K, TestLinkId, Duration>
    for WaitUntilWindowPolicy
{
    fn on_no_viable_path<'a>(
        &mut self,
        context: NoViablePathContext<
            'a,
            K,
            TestLinkId,
            Duration,
            impl Iterator<Item = RemainingLinkPath<'a, K, TestLinkId, Duration>>,
        >,
    ) -> NoViablePathDecision<Duration> {
        NoViablePathDecision::WaitUntil(context.now + ms(500))
    }
}

pub(super) struct WaitClientChoices;

impl ConnectionChoices for WaitClientChoices {
    type Clock = TestClock;
    type Link = TestLink;
}

impl V1Choices for WaitClientChoices {
    type Side = v1::Client<ClientConfiguration, common::TestTokenSink, ContinueOnRetry>;
    type Host = Self;
}

impl StateMakerChoices for WaitClientChoices {
    type Crypto = FailingRandom;
    type ResetTokenRegistry = common::TestResetTokenRegistry;
    type ConnectionIdIssuer = common::TestConnectionIdIssuer;
}

impl v1::MakerChoices for WaitClientChoices {
    type Receiver = TestReceiver;
}

impl CommonHostChoices<WaitClientChoices> for WaitClientChoices {
    type ApplicationError = common::AppClose;
    type SendStrategy<I: sakuya_connection::send_strategy::SendStrategyTypes> =
        sakuya_connection::send_strategy::ranked::RankedSendStrategy<I>;
    type ImmediateClosePolicy = common::TestImmediateClosePolicy;
    type Events<L> = common::events::RecordingEvents;
    type Streams = sakuya_connection::v1::streams::owned::OwnedStreamSetFamily;
}

impl StateHostChoices<WaitClientChoices> for WaitClientChoices {
    type CryptoSendBuffer = sakuya_connection::v1::crypto::send::OffsetMapCryptoSendBuffer;
    type NoViablePathPolicy<K: sakuya_connection::layer::LogicalPathKey> = WaitUntilWindowPolicy;
    type ConnectionIdFactory = common::TestConnectionIdFactory;
    type MigrationPolicy = common::TestMigrationPolicy;
}

pub(super) type WaitClientDriver = sakuya_v1_test_client::Composition<WaitClientChoices>;
pub(super) type WaitClientRoot = Connection<WaitClientChoices, Parts>;
pub(super) type ServerRoot = Connection<ServerChoices, Parts>;

fn client_availability_deadline(
    client: &mut sakuya_connection::connection_driver::Connection<WaitClientDriver>,
) -> Option<Duration> {
    client
        .operate(&Open::<WaitClientChoices, Parts>::at(), |view| {
            ViewField::<PathAvailabilityOf<WaitClientChoices, Parts>>::field(&view).deadline()
        })
        .unwrap()
        .expect("client open node is live")
}

pub(super) fn client_active_link(
    client: &mut sakuya_connection::connection_driver::Connection<WaitClientDriver>,
) -> Option<TestLinkId> {
    client
        .operate(
            &SendSide::<WaitClientChoices, Parts>::at(SoleLogicalPath),
            |view| {
                ViewField::<ActiveLinkPath<TestLinkId>>::field(&view)
                    .link()
                    .cloned()
            },
        )
        .unwrap()
        .flatten()
}

pub(super) fn client_link_role(
    client: &mut sakuya_connection::connection_driver::Connection<WaitClientDriver>,
    link_id: &TestLinkId,
) -> Option<ObservedLinkPathRole> {
    let link_at = LogicalPath::<WaitClientChoices, Parts>::below(
        SoleLogicalPath,
        KeyAddress::child::<LinkPath<WaitClientChoices, Parts>, _>(link_id.clone()),
    );
    let (end_time, is_settling) = client
        .operate(&link_at, |view| {
            let expiry = ViewField::<LinkPathExpiry<Duration>>::field(&view);
            (expiry.end_time(), expiry.is_settling())
        })
        .unwrap()?;
    let recovery_at = LogicalPath::<WaitClientChoices, Parts>::below(
        SoleLogicalPath,
        KeyAddress::below::<LinkPath<WaitClientChoices, Parts>, _, _>(
            link_id.clone(),
            KeyAddress::<
                LinkPath<WaitClientChoices, Parts>,
                LinkPath<WaitClientChoices, Parts>,
            >::child::<sakuya_connection::kind::Recovery<WaitClientChoices, Parts>, _>(()),
        ),
    );
    let has_recovery = client.operate(&recovery_at, |_| ()).unwrap().is_some();
    let active_link = client
        .operate(
            &SendSide::<WaitClientChoices, Parts>::at(SoleLogicalPath),
            |view| {
                ViewField::<ActiveLinkPath<TestLinkId>>::field(&view)
                    .link()
                    .cloned()
            },
        )
        .unwrap();
    let has_send_side = active_link.is_some();
    let active_link = active_link.flatten();
    let open_alive = client
        .operate(&Open::<WaitClientChoices, Parts>::at(), |_| ())
        .unwrap()
        .is_some();
    let before_draining_alive = client
        .operate(
            &KeyAddress::<WaitClientRoot, WaitClientRoot>::child::<
                sakuya_connection::kind::BeforeDraining<WaitClientChoices, Parts>,
                _,
            >(()),
            |_| (),
        )
        .unwrap()
        .is_some();
    let kind = derive_link_path_role(
        link_id,
        active_link.as_ref(),
        has_send_side,
        has_recovery,
        is_settling,
        open_alive,
        before_draining_alive,
    );
    Some(match kind {
        LinkPathRoleKind::Active => ObservedLinkPathRole::Active,
        LinkPathRoleKind::Candidate => ObservedLinkPathRole::Candidate,
        LinkPathRoleKind::Settling => {
            ObservedLinkPathRole::Settling(end_time.expect("settling has a deadline"))
        }
        LinkPathRoleKind::Closing => {
            ObservedLinkPathRole::Closing(end_time.expect("closing has a deadline"))
        }
        LinkPathRoleKind::Draining => {
            ObservedLinkPathRole::Draining(end_time.expect("draining has a deadline"))
        }
    })
}

pub(super) struct WaitPair {
    pub(super) client:
        Rc<RefCell<sakuya_connection::connection_driver::Connection<WaitClientDriver>>>,
    pub(super) client_driver: RefCell<
        sakuya_test_support::driving::Shared<
            Rc<RefCell<sakuya_connection::connection_driver::Connection<WaitClientDriver>>>,
        >,
    >,
    pub(super) client_outer: Outer,
    pub(super) client_link: TestLinkId,
    pub(super) client_routing: Routing,
    pub(super) server: Rc<RefCell<sakuya_connection::connection_driver::Connection<ServerDriver>>>,
    pub(super) server_driver: RefCell<
        sakuya_test_support::driving::Shared<
            Rc<RefCell<sakuya_connection::connection_driver::Connection<ServerDriver>>>,
        >,
    >,
    pub(super) server_outer: Outer,
    pub(super) server_link: TestLinkId,
    pub(super) server_routing: Routing,
}

/// The address the client connects to when the server offers a preferred one.
const HANDSHAKE_ADDRESS: &str = "192.0.2.100:4433";

pub(super) fn setup_wait_client_and_server(disable_active_migration_on_server: bool) -> WaitPair {
    setup_wait_pair(disable_active_migration_on_server, None)
}

pub(super) fn setup_wait_pair(
    disable_active_migration_on_server: bool,
    preferred: Option<std::net::SocketAddrV4>,
) -> WaitPair {
    common::reset_links();
    common::reset_migration();
    common::set_new_token_issuing(true);
    common::events::reset();
    advance_to(Duration::ZERO);

    let clock = tls_clock();
    let client_link = if preferred.is_some() {
        crate::fixtures::link_to(HANDSHAKE_ADDRESS.parse().unwrap())
    } else {
        link()
    };
    let extra_cids = [
        cid(&CLIENT_CID),
        cid(&[0xc1; 8]),
        cid(&[0xc2; 8]),
        cid(&[0xc3; 8]),
        cid(&[0xc4; 8]),
        cid(&[0xc5; 8]),
        cid(&[0xc6; 8]),
    ];
    let (client_routing, client_receiver) = Routing::new(&extra_cids);
    let (client_start, client_args) = args::<WaitClientChoices, Parts>(
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        client_receiver,
        &client_routing,
        first_local(&CLIENT_CID, 0xc1),
    )
    .into_driver_inputs();
    let started = sakuya_connection::connection_driver::Connection::<WaitClientDriver>::start(
        TestClock,
        list![client_start],
        list![client_args, (), ()],
        SoleLogicalPath,
        TestLink(client_link.clone()),
    );
    let sakuya_test_support::driving::SharedStart {
        connection: client,
        driver: mut client_driver,
    } = sakuya_test_support::driving::share(started, client_configuration(&clock, 1), |driver| {
        Rc::new(RefCell::new(driver))
    });
    let client_outer = Outer::new();
    assert!(client_outer.poll(&mut client_driver).is_pending());

    let server_link = link();
    let server_cids = [
        cid(&CLIENT_DCID),
        cid(&SERVER_CID),
        cid(&[0xc1; 8]),
        cid(&[0xc2; 8]),
        cid(&[0xc3; 8]),
        cid(&[0xc4; 8]),
        cid(&[0xc5; 8]),
        cid(&[0xc6; 8]),
    ];
    let (server_routing, server_receiver) = Routing::new(&server_cids);
    let datagrams = common::take_sent()
        .into_iter()
        .map(|(_, payload)| arrived(payload, &server_link))
        .collect();
    let mut server_raw_args = args::<ServerChoices, Parts>(
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        FirstFlight::Datagrams(datagrams),
        server_receiver,
        &server_routing,
        first_local(&SERVER_CID, 0x5e),
    );
    if let Some(address) = preferred {
        use sakuya_wire_v1::transport_parameters::preferred_address::PreferredAddressFamilies;
        server_raw_args
            .state
            .local_connection_id_issuer
            .prepare_preferred_address(PreferredAddressFamilies::Ipv4(address))
            .unwrap();
    }
    if disable_active_migration_on_server {
        let mut tp = TransportParameters::<Vec<u8>>::new();
        tp.known = server_raw_args.common.transport_parameters;
        tp.set(DisableActiveMigration);
        server_raw_args.common.transport_parameters = tp.known;
    }
    let (server_start, server_args) = server_raw_args.into_driver_inputs();
    let started = sakuya_connection::connection_driver::Connection::<ServerDriver>::start(
        TestClock,
        list![server_start],
        list![server_args, false, ()],
        SoleLogicalPath,
        TestLink(server_link.clone()),
    );
    let sakuya_test_support::driving::SharedStart {
        connection: server,
        driver: server_driver,
    } = sakuya_test_support::driving::share(started, server_configuration(&clock), |driver| {
        Rc::new(RefCell::new(driver))
    });
    let server_outer = Outer::new();

    WaitPair {
        client,
        client_driver: RefCell::new(client_driver),
        client_outer,
        client_link,
        client_routing,
        server,
        server_driver: RefCell::new(server_driver),
        server_outer,
        server_link,
        server_routing,
    }
}

impl WaitPair {
    pub(super) fn drive_until_confirmed_with_spares(&self) {
        let probe_link = link();
        let client_side = SendSide::<WaitClientChoices, Parts>::at(SoleLogicalPath);
        for tick in 0..=100 {
            advance_to(ms(tick));
            {
                assert!(
                    self.server_outer
                        .poll(&mut *self.server_driver.borrow_mut())
                        .is_pending()
                );
                for (_, datagram) in common::take_sent() {
                    self.client_routing.deliver(datagram, &self.client_link);
                }
                common::take_sent_markings();
            }
            {
                assert!(
                    self.client_outer
                        .poll(&mut *self.client_driver.borrow_mut())
                        .is_pending()
                );
                for (_, datagram) in common::take_sent() {
                    self.server_routing.deliver(datagram, &self.server_link);
                }
                common::take_sent_markings();
            }
            let client_done = {
                let mut c = self.client.borrow_mut();
                handshake_complete!(*c, WaitClientRoot, WaitClientChoices, Parts, Role::Client)
            };
            let server_done = {
                let mut s = self.server.borrow_mut();
                handshake_complete!(*s, ServerRoot, ServerChoices, Parts, Role::Server)
            };
            if !client_done || !server_done {
                continue;
            }
            let has_spare = self
                .client
                .borrow_mut()
                .operate(&client_side, |view| {
                    let ids = ViewField::<
                        sakuya_connection::v1::connection_ids::PathDestinationConnectionIdsOf<
                            WaitClientChoices,
                        >,
                    >::field(&view);
                    <common::TestDestinationConnectionIds as sakuya_connection::connection_id::DestinationConnectionIdStrategy<
                        TestLinkId,
                        Duration,
                        common::TestResetTokenRegistrar,
                    >>::offer(ids.destination(), &probe_link)
                        .any(|id| id.sequence != 0)
                })
                .unwrap()
                .expect("client send side exists");
            if has_spare {
                return;
            }
        }
        panic!("handshake did not confirm with spare CIDs by 100 ms");
    }
}

pub(super) fn decrypt_server_1rtt_frames(
    server: &mut sakuya_connection::connection_driver::Connection<ServerDriver>,
    datagram: &[u8],
    largest: &mut Option<PacketNumber>,
) -> Vec<Frame<Bytes>> {
    if datagram[0] & 0x80 != 0 {
        return Vec::new();
    }
    server
        .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
            let keys =
                ViewField::<sakuya_connection::v1::keys::OneRttKeys<AwsLcBackend, Duration>>::field(
                    &view,
                );
            let keys = keys.receive().expect("server has 1-RTT receive keys");
            let offset = 1 + SERVER_CID.len();
            let mut wire = datagram.to_vec();
            let truncated = keys.header().remove(&mut wire, offset).unwrap();
            let number = truncated.decode(*largest);
            *largest = Some(largest.map_or(number, |last| last.max(number)));
            let mut payload = Bytes::copy_from_slice(
                keys.current()
                    .packet()
                    .open(
                        &SoleLogicalPath,
                        number,
                        &mut wire,
                        offset + truncated.encoded_len().get(),
                    )
                    .unwrap(),
            );
            let mut frames = Vec::new();
            while !payload.is_empty() {
                let kind =
                    FrameTypeValue::of(sakuya_var_int::codec::read_var_int(&mut payload).unwrap())
                        .unwrap();
                frames.push(read_fields(&mut payload, kind).unwrap());
            }
            frames
        })
        .unwrap()
        .unwrap()
}

pub(super) fn decrypt_client_1rtt_frames(
    client: &mut sakuya_connection::connection_driver::Connection<WaitClientDriver>,
    datagram: &[u8],
    largest: &mut Option<PacketNumber>,
) -> Vec<Frame<Bytes>> {
    if datagram[0] & 0x80 != 0 {
        return Vec::new();
    }
    client
        .operate(
            &KeyAddress::<WaitClientRoot, WaitClientRoot>::here(),
            |view| {
                let keys = ViewField::<
                    sakuya_connection::v1::keys::OneRttKeys<FailingRandom, Duration>,
                >::field(&view);
                let keys = keys.receive().expect("client has 1-RTT receive keys");
                let offset = 1 + CLIENT_CID.len();
                let mut wire = datagram.to_vec();
                let truncated = keys.header().remove(&mut wire, offset).unwrap();
                let number = truncated.decode(*largest);
                *largest = Some(largest.map_or(number, |last| last.max(number)));
                let mut payload = Bytes::copy_from_slice(
                    keys.current()
                        .packet()
                        .open(
                            &SoleLogicalPath,
                            number,
                            &mut wire,
                            offset + truncated.encoded_len().get(),
                        )
                        .unwrap(),
                );
                let mut frames = Vec::new();
                while !payload.is_empty() {
                    let kind = FrameTypeValue::of(
                        sakuya_var_int::codec::read_var_int(&mut payload).unwrap(),
                    )
                    .unwrap();
                    frames.push(read_fields(&mut payload, kind).unwrap());
                }
                frames
            },
        )
        .unwrap()
        .unwrap()
}

#[test]
fn wait_until_window_recovers_via_external_probe_and_switch_and_transfers_data() {
    let WaitPair {
        client,
        client_driver,
        client_outer,
        client_link,
        client_routing,
        server,
        server_driver,
        server_outer,
        server_link: _,
        server_routing,
    } = {
        let pair = setup_wait_client_and_server(false);
        pair.drive_until_confirmed_with_spares();
        pair
    };

    let client_handle = ConnectionHandle::new(Rc::clone(&client)).unwrap();
    let server_handle = ConnectionHandle::new(Rc::clone(&server)).unwrap();
    let client_layer = ready(client_handle.established()).expect("client layer ready");
    let server_layer = ready(server_handle.established()).expect("server layer ready");

    // End the client's sole active link to trigger NoViablePathPolicy::WaitUntil.
    let loss_at = common::now() + ms(1);
    advance_to(loss_at);
    common::end_link(&client_link);
    {
        assert!(
            client_outer
                .poll(&mut *client_driver.borrow_mut())
                .is_pending()
        );
        let mut c = client.borrow_mut();
        assert_eq!(client_active_link(&mut c), None);
        assert_eq!(client_link_role(&mut c, &client_link), None);
        assert_eq!(
            client_availability_deadline(&mut c),
            Some(loss_at + ms(500))
        );
    }
    let wait_deadline = loss_at + ms(500);

    // Remediate externally via ProbeLinkPathCap inside the WaitUntil window.
    let new_client_link = link();
    let new_server_link = link();
    advance_to(loss_at + ms(20));
    let probe_result = client_handle
        .lend_connection::<Cap<ProbeLinkPathCap<WaitClientChoices, Parts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.probe_and_switch(SoleLogicalPath, TestLink(new_client_link.clone()))
                }
                ConnectionLoan::Ended(_) => panic!("client must remain live in WaitUntil window"),
            },
        );
    assert_eq!(probe_result, Ok(()));

    let mut saw_challenge = false;
    let mut saw_response = false;
    let mut server_largest = None;
    let mut client_largest = None;
    let mut recovered = false;

    for tick in 1..=50 {
        advance_to(loss_at + ms(20 + tick));
        {
            assert!(
                client_outer
                    .poll(&mut *client_driver.borrow_mut())
                    .is_pending()
            );
            let sent = common::take_sent();
            let markings = common::take_sent_markings();
            let mut s = server.borrow_mut();
            for ((_, datagram), (tx_link, _)) in sent.into_iter().zip(markings) {
                if tx_link == new_client_link {
                    let frames = decrypt_server_1rtt_frames(&mut s, &datagram, &mut server_largest);
                    if frames.iter().any(|f| matches!(f, Frame::PathChallenge(_))) {
                        saw_challenge = true;
                    }
                    server_routing.deliver(datagram, &new_server_link);
                }
            }
        }
        {
            assert!(
                server_outer
                    .poll(&mut *server_driver.borrow_mut())
                    .is_pending()
            );
            let sent = common::take_sent();
            let markings = common::take_sent_markings();
            let mut c = client.borrow_mut();
            for ((_, datagram), (tx_link, _)) in sent.into_iter().zip(markings) {
                if tx_link == new_server_link {
                    let frames = decrypt_client_1rtt_frames(&mut c, &datagram, &mut client_largest);
                    if frames.iter().any(|f| matches!(f, Frame::PathResponse(_))) {
                        saw_response = true;
                    }
                    client_routing.deliver(datagram, &new_client_link);
                }
            }
        }
        {
            let mut c = client.borrow_mut();
            if client_link_role(&mut c, &new_client_link) == Some(ObservedLinkPathRole::Active)
                && client_availability_deadline(&mut c).is_none()
            {
                recovered = true;
                break;
            }
        }
    }
    assert!(saw_challenge, "client sent PATH_CHALLENGE on new link");
    assert!(saw_response, "server sent PATH_RESPONSE on new link");
    assert!(
        recovered,
        "new link activated and WaitUntil deadline cleared"
    );

    // Advance past the original WaitUntil deadline and confirm connection survives.
    advance_to(wait_deadline + ms(100));
    assert!(
        client_outer
            .poll(&mut *client_driver.borrow_mut())
            .is_pending()
    );
    assert!(
        server_outer
            .poll(&mut *server_driver.borrow_mut())
            .is_pending()
    );
    {
        let mut c = client.borrow_mut();
        assert_eq!(
            client_link_role(&mut c, &new_client_link),
            Some(ObservedLinkPathRole::Active)
        );
        assert_eq!(client_availability_deadline(&mut c), None);
    }

    // Transfer application data in both directions over the remediated link.
    let (mut c_writer, mut c_reader) = client_layer.try_open_bi().expect("client open bi");
    ready(c_writer.write_all_unpin(Bytes::from_static(b"hello after remediation"), ()))
        .expect("client write");
    c_writer.close().expect("client close send");

    let mut accepted = None;
    let mut server_rx = Vec::new();
    let mut client_rx = Vec::new();
    let mut server_replied = false;
    for tick in 1..=50 {
        advance_to(wait_deadline + ms(100 + tick));
        {
            assert!(
                client_outer
                    .poll(&mut *client_driver.borrow_mut())
                    .is_pending()
            );
            let sent = common::take_sent();
            let markings = common::take_sent_markings();
            for ((_, datagram), (tx_link, _)) in sent.into_iter().zip(markings) {
                if tx_link == new_client_link {
                    server_routing.deliver(datagram, &new_server_link);
                }
            }
        }
        {
            assert!(
                server_outer
                    .poll(&mut *server_driver.borrow_mut())
                    .is_pending()
            );
            let sent = common::take_sent();
            let markings = common::take_sent_markings();
            for ((_, datagram), (tx_link, _)) in sent.into_iter().zip(markings) {
                if tx_link == new_server_link {
                    client_routing.deliver(datagram, &new_client_link);
                }
            }
        }
        if accepted.is_none()
            && let Poll::Ready(Ok(stream)) = poll_now(server_layer.accept_bi())
        {
            accepted = Some(stream);
        }
        if let Some((s_writer, s_reader)) = &mut accepted
            && !server_replied
        {
            while let Poll::Ready(Ok(Some(ChunkSegment { chunk, .. }))) =
                poll_now(s_reader.read_chunk_unpin(NonZeroUsize::new(64).unwrap()))
            {
                server_rx.extend_from_slice(&chunk);
            }
            if server_rx == b"hello after remediation" {
                ready(s_writer.write_all_unpin(Bytes::from_static(b"remediated ack"), ()))
                    .expect("server write");
                s_writer.close().expect("server close send");
                server_replied = true;
            }
        }
        while let Poll::Ready(Ok(Some(ChunkSegment { chunk, .. }))) =
            poll_now(c_reader.read_chunk_unpin(NonZeroUsize::new(64).unwrap()))
        {
            client_rx.extend_from_slice(&chunk);
        }
        if server_replied && client_rx == b"remediated ack" {
            return;
        }
    }
    panic!(
        "application data did not round-trip after WaitUntil remediation (server_rx={server_rx:?}, client_rx={client_rx:?})"
    );
}

#[test]
fn probe_and_switch_reports_unconfirmed_disabled_occupied_closing_and_not_open() {
    // 1) HandshakeUnconfirmed before HANDSHAKE_DONE.
    let pair = setup_wait_client_and_server(false);
    let client_handle = ConnectionHandle::new(Rc::clone(&pair.client)).unwrap();
    let unconfirmed = client_handle
        .lend_connection::<Cap<ProbeLinkPathCap<WaitClientChoices, Parts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.probe_and_switch(SoleLogicalPath, TestLink(link()))
                }
                ConnectionLoan::Ended(_) => panic!("client must be live"),
            },
        );
    assert_eq!(unconfirmed, Err(ProbeLinkPathError::HandshakeUnconfirmed));

    // 2) ActiveMigrationDisabled from another local end toward the handshake
    // peer when the server sent disable_active_migration.
    let pair = setup_wait_client_and_server(true);
    pair.drive_until_confirmed_with_spares();
    let disabled = switch_to(&pair, &link_from(OTHER_LOCAL, common::no_address()));
    assert_eq!(disabled, Err(ProbeLinkPathError::ActiveMigrationDisabled));

    // 3) LinkPathOccupied on existing active link.
    let pair = setup_wait_client_and_server(false);
    pair.drive_until_confirmed_with_spares();
    let client_handle = ConnectionHandle::new(Rc::clone(&pair.client)).unwrap();
    let occupied = client_handle
        .lend_connection::<Cap<ProbeLinkPathCap<WaitClientChoices, Parts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.probe_and_switch(SoleLogicalPath, TestLink(pair.client_link.clone()))
                }
                ConnectionLoan::Ended(_) => panic!("client must be live"),
            },
        );
    assert_eq!(occupied, Err(ProbeLinkPathError::LinkPathOccupied));

    // 4) Closing before polling, then NotOpen after Open ends.
    client_handle.close(common::AppClose(9));
    let closing = client_handle
        .lend_connection::<Cap<ProbeLinkPathCap<WaitClientChoices, Parts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.probe_and_switch(SoleLogicalPath, TestLink(link()))
                }
                ConnectionLoan::Ended(_) => panic!("client must be live"),
            },
        );
    assert_eq!(closing, Err(ProbeLinkPathError::Closing));

    assert!(
        pair.client_outer
            .poll(&mut *pair.client_driver.borrow_mut())
            .is_pending()
    );
    let not_open = client_handle
        .lend_connection::<Cap<ProbeLinkPathCap<WaitClientChoices, Parts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.probe_and_switch(SoleLogicalPath, TestLink(link()))
                }
                ConnectionLoan::Ended(_) => panic!("client root remains live during closing"),
            },
        );
    assert_eq!(not_open, Err(ProbeLinkPathError::NotOpen));
}

/// A local end other than the one of the handshake's link, which is that of
/// every link of [`link`] and [`crate::fixtures::link_to`].
pub(super) const OTHER_LOCAL: common::TestLocal = 1;

/// The preferred address the server of [`setup_disabled_pair`] offers.
const PREFERRED_ADDRESS: &str = "192.0.2.1:4433";

/// A new link between `local` and `peer`.
pub(super) fn link_from(local: common::TestLocal, peer: common::TestPeer) -> TestLinkId {
    TestLinkId::new::<()>(local, peer, &sakuya_link::BindingId::new())
}

fn peer_at(address: &str) -> common::TestPeer {
    common::address(address.parse().unwrap())
}

pub(super) fn switch_to(pair: &WaitPair, link: &TestLinkId) -> Result<(), ProbeLinkPathError> {
    ConnectionHandle::new(Rc::clone(&pair.client))
        .unwrap()
        .lend_connection::<Cap<ProbeLinkPathCap<WaitClientChoices, Parts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.probe_and_switch(SoleLogicalPath, TestLink(link.clone()))
                }
                ConnectionLoan::Ended(_) => panic!("client must be live"),
            },
        )
}

/// The role of the link path over `link` once the client handled what was
/// queued.
fn queued_role(pair: &WaitPair, link: &TestLinkId) -> Option<ObservedLinkPathRole> {
    assert!(
        pair.client_outer
            .poll(&mut *pair.client_driver.borrow_mut())
            .is_pending()
    );
    client_link_role(&mut pair.client.borrow_mut(), link)
}

/// A confirmed connection to [`HANDSHAKE_ADDRESS`] whose server sent
/// `disable_active_migration` and offered [`PREFERRED_ADDRESS`].
fn setup_disabled_pair() -> WaitPair {
    let pair = setup_wait_pair(true, Some(PREFERRED_ADDRESS.parse().unwrap()));
    pair.drive_until_confirmed_with_spares();
    pair
}

#[track_caller]
fn assert_taken(local: common::TestLocal, peer: common::TestPeer) {
    let pair = setup_disabled_pair();
    let target = link_from(local, peer);
    assert_eq!(switch_to(&pair, &target), Ok(()), "{peer:?}");
    assert_eq!(
        queued_role(&pair, &target),
        Some(ObservedLinkPathRole::Candidate),
        "{peer:?}"
    );
}

#[test]
fn a_disabled_peer_allows_new_links_from_the_handshake_local_end() {
    let handshake_local = 0;
    for peer in [HANDSHAKE_ADDRESS, "192.0.2.77:4433", PREFERRED_ADDRESS] {
        assert_taken(handshake_local, peer_at(peer));
    }
}

/// `disable_active_migration` only bars another local end from the handshake
/// address (RFC 9000 §9).
#[test]
fn a_disabled_peer_allows_another_local_end_toward_another_address() {
    for peer in [
        "192.0.2.77:4433",
        "192.0.2.100:8443",
        // The client has not moved there yet.
        PREFERRED_ADDRESS,
    ] {
        assert_taken(OTHER_LOCAL, peer_at(peer));
    }
    assert_taken(OTHER_LOCAL, common::no_address());
}

#[test]
fn a_disabled_peer_refuses_another_local_end_toward_the_handshake_address() {
    for peer in [HANDSHAKE_ADDRESS, "[::ffff:192.0.2.100]:4433"] {
        let pair = setup_disabled_pair();
        let target = link_from(OTHER_LOCAL, peer_at(peer));
        assert_eq!(
            switch_to(&pair, &target),
            Err(ProbeLinkPathError::ActiveMigrationDisabled),
            "{peer}"
        );
        assert_eq!(queued_role(&pair, &target), None);
    }
}

#[test]
fn another_local_end_reaches_the_handshake_address_when_migration_is_enabled() {
    let pair = setup_wait_pair(false, Some(PREFERRED_ADDRESS.parse().unwrap()));
    pair.drive_until_confirmed_with_spares();
    let target = link_from(OTHER_LOCAL, peer_at(HANDSHAKE_ADDRESS));
    assert_eq!(switch_to(&pair, &target), Ok(()));
}
