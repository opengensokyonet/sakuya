use std::{task::Poll, time::Duration};

use bytes::Bytes;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{driver::ViewField, structure::KeyAddress};
use nitori_hetero::{List, list, list_pat};
use sakuya_connection::{
    connection_id::DestinationConnectionIdStrategy,
    kind::{
        BeforeDraining, Connection, LinkPath, LogicalPath, Open, PathEntry, PathValidation,
        Recovery, SendSide,
    },
    role::{ActiveLinkPath, derive_link_path_role, driver::LinkPathExpiry},
    send_strategy::LinkPathRoleKind,
    share::SoleLogicalPath,
    v1::{
        self,
        advancing::ConnectionExporter,
        amplification::AddressValidation,
        application_handles::connection::ExporterOf,
        close::{CloseReasonRecord, roles_driver::close_rtt_estimate},
        confirmation::HandshakeConfirmation,
        connection_ids::{FirstLocalConnectionId, PathDestinationConnectionIdsOf},
        driver_declarations::{RecoveryRtt, RttOf},
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        keys::{DirectionKeys, InitialKeys, LevelKeys, OneRttKeys, OneRttProtection},
        new_token::ServerOnlyStart,
        path_validation::PathValidationOf,
        retry::ContinueOnRetry,
    },
};
use sakuya_link::{ArrivalFacts, EcnCodepoint, EcnMarking, ReceivedDatagram};
use sakuya_packet_protection_v1::initial::{INITIAL_AEAD, InitialSecrets};
use sakuya_recovery_v1::rtt::RttEstimate;
use sakuya_test_support::connection_driver::{
    ClientChoices, ClientDriver, ServerChoices, ServerDriver,
};
use sakuya_var_int::codec::read_var_int;
use sakuya_wire_v1::{
    frame::{Frame, FrameTypeValue, codec::read_fields},
    packet_number::PacketNumber,
    role::Role,
};

use crate::{
    common::{self, Outer, TestClock, TestLink, TestLinkId, advance_to, ms},
    fixtures::*,
    native_link::poll_and_deliver,
};

pub(super) type Parts = sakuya_wire::parts::List![v1::Part];
/// More connection IDs that lead to the server, for a peer that changes the
/// one it sends to again and again.
pub const OTHER_SERVER_IDS: [[u8; 8]; 4] = [[0xe1; 8], [0xe2; 8], [0xe3; 8], [0xe4; 8]];

type ClientRoot = Connection<ClientChoices, Parts>;
pub(super) type ServerRoot = Connection<ServerChoices, Parts>;
pub(super) type ServerPath = LogicalPath<ServerChoices, Parts>;
type LinkNode = LinkPath<ServerChoices, Parts>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedLinkPathRole {
    Active,
    Candidate,
    Settling(Duration),
    Closing(Duration),
    Draining(Duration),
}

pub(super) struct Peer {
    pub server: sakuya_test_support::driving::Direct<ServerDriver>,
    routing: Routing,
    client: sakuya_test_support::driving::Direct<ClientDriver>,
    client_link: TestLinkId,
    client_routing: Routing,
    client_outer: Outer,
    pub original: TestLinkId,
    pub outer: Outer,
    client_id_len: usize,
    received_at_client: Option<PacketNumber>,
    next: u32,
}

pub(super) struct Sent {
    pub link: TestLinkId,
    pub at: Duration,
    pub marking: EcnMarking,
    pub size: usize,
    pub number: PacketNumber,
    pub frames: Vec<Frame<Bytes>>,
}

impl Peer {
    pub fn connected() -> Self {
        Self::connected_over(sakuya_link::MIN_DATAGRAM_SIZE)
    }

    /// Connected over links that take datagrams of at most `ceiling` bytes.
    pub fn connected_over(ceiling: usize) -> Self {
        Self::connected_with(ceiling, first_local(&CLIENT_CID, 0xc1), link())
    }

    /// Connected to a client that is reached over `original`.
    pub fn connected_from(original: TestLinkId) -> Self {
        Self::connected_with(
            sakuya_link::MIN_DATAGRAM_SIZE,
            first_local(&CLIENT_CID, 0xc1),
            original,
        )
    }

    /// Connected to a client that receives with a zero-length connection ID.
    pub fn connected_to_a_zero_length_client_id() -> Self {
        Self::connected_with(
            sakuya_link::MIN_DATAGRAM_SIZE,
            FirstLocalConnectionId::ZeroLength,
            link(),
        )
    }

    fn connected_with(
        ceiling: usize,
        client_first: FirstLocalConnectionId,
        original: TestLinkId,
    ) -> Self {
        common::reset_links();
        common::set_link_ceilings(ceiling);
        common::reset_migration();
        common::set_new_token_issuing(true);
        common::events::reset();
        advance_to(Duration::ZERO);

        let clock = tls_clock();
        let client_link = link();
        let client_id = client_first.id();
        let client_id_len = client_id.len();
        let (client_routing, client_receiver) =
            Routing::with_id_lengths(&[client_id], &[client_id_len]);
        let (client_start, client_args) = args::<ClientChoices, Parts>(
            ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
            AddressValidation::Validated,
            client_capacities(),
            FirstFlight::Datagrams(Vec::new()),
            client_receiver,
            &client_routing,
            client_first,
        )
        .into_driver_inputs();
        let mut client = sakuya_test_support::driving::Direct::new(
            sakuya_connection::connection_driver::Connection::<ClientDriver>::start(
                TestClock,
                list![client_start],
                list![client_args, (), ()],
                SoleLogicalPath,
                TestLink(client_link.clone()),
            ),
            client_configuration(&clock, 1),
        );
        let client_outer = Outer::new();
        assert!(client_outer.poll(&mut client).is_pending());

        let ids: Vec<_> = [&CLIENT_DCID, &SERVER_CID]
            .into_iter()
            .chain(&OTHER_SERVER_IDS)
            .map(cid)
            .collect();
        let (routing, receiver) = Routing::new(&ids);
        let datagrams = common::take_sent()
            .into_iter()
            .map(|(_, payload)| arrived(payload, &original))
            .collect();
        let (server_start, server_args) = args::<ServerChoices, Parts>(
            ServerOnlyStart::new(common::TestNewTokenIssuer),
            AddressValidation::NotValidated,
            server_capacities(),
            FirstFlight::Datagrams(datagrams),
            receiver,
            &routing,
            first_local(&SERVER_CID, 0x5e),
        )
        .into_driver_inputs();
        let mut server = sakuya_test_support::driving::Direct::new(
            sakuya_connection::connection_driver::Connection::<ServerDriver>::start(
                TestClock,
                list![server_start],
                list![server_args, false, ()],
                SoleLogicalPath,
                TestLink(original.clone()),
            ),
            server_configuration(&clock),
        );
        let outer = Outer::new();
        let spare_for = link();
        let side = sakuya_connection::kind::SendSide::<ServerChoices, Parts>::at(SoleLogicalPath);
        for tick in 0..=100 {
            advance_to(ms(tick));
            poll_and_deliver(&outer, &mut server, &client_routing, &client_link);
            poll_and_deliver(&client_outer, &mut client, &routing, &original);
            let client_done =
                handshake_complete!(client, ClientRoot, ClientChoices, Parts, Role::Client);
            let server_done =
                handshake_complete!(server, ServerRoot, ServerChoices, Parts, Role::Server);
            if !client_done || !server_done {
                continue;
            }
            let spares = server
                .operate(&side, |view| {
                    let ids =
                        ViewField::<PathDestinationConnectionIdsOf<ServerChoices>>::field(&view);
                    <common::TestDestinationConnectionIds as DestinationConnectionIdStrategy<
                        TestLinkId,
                        Duration,
                        common::TestResetTokenRegistrar,
                    >>::offer(ids.destination(), &spare_for)
                    .filter(|id| id.sequence != 0)
                    .count()
                })
                .unwrap()
                .expect("the handshake has an active logical path");
            // a zero-length connection ID has no spares
            if spares >= 2 || client_id_len == 0 {
                common::take_sent_markings();
                return Self {
                    server,
                    routing,
                    client,
                    client_link,
                    client_routing,
                    client_outer,
                    original,
                    outer,
                    client_id_len,
                    received_at_client: None,
                    next: 1001,
                };
            }
        }
        panic!("the handshake did not confirm and exchange spare connection IDs by 100 ms");
    }

    pub fn with_live_initial_keys() -> Self {
        let mut peer = Self::connected();
        // Model a server with 1-RTT receive keys that has not yet validated
        // an address by processing a Handshake packet. The retired Initial
        // packet number space never processes a packet in these tests.
        let initial = InitialSecrets::derive(&AwsLcBackend, &cid(&CLIENT_DCID)).unwrap();
        let keys = LevelKeys {
            send: DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &initial.server),
            receive: DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &initial.client),
        };
        peer.server
            .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
                let initial =
                    ViewField::<v1::keys::InitialKeySlot<InitialKeys<AwsLcBackend>>>::into_field(
                        view,
                    )
                    .keys_mut();
                assert!(matches!(initial, InitialKeys::Discarded));
                *initial = InitialKeys::Live(Box::new(keys));
            })
            .unwrap()
            .unwrap();
        peer
    }

    pub fn packet(&mut self, number: u32, payload: &[u8]) -> Bytes {
        self.packet_to(number, &SERVER_CID, payload)
    }

    pub fn packet_to(&mut self, number: u32, destination: &[u8; 8], payload: &[u8]) -> Bytes {
        self.server
            .operate(&KeyAddress::here(), |view| {
                seal(
                    ViewField::<OneRttKeys<AwsLcBackend, Duration>>::field(&view),
                    number,
                    destination,
                    payload,
                )
            })
            .unwrap()
            .unwrap()
    }

    pub fn deliver(&self, datagram: Bytes, link: &TestLinkId) {
        self.routing.deliver(datagram, link);
    }

    pub fn receive(&mut self, link: &TestLinkId, payload: &[u8]) -> usize {
        let number = self.next;
        self.next += 1;
        let datagram = self.packet(number, payload);
        let size = datagram.len();
        self.deliver(datagram, link);
        self.pending();
        size
    }

    /// As [`receive`](Self::receive), sent to `destination`, another of the
    /// server's connection IDs.
    pub fn receive_to(&mut self, link: &TestLinkId, destination: &[u8; 8], payload: &[u8]) {
        let number = self.next;
        self.next += 1;
        let datagram = self.packet_to(number, destination, payload);
        self.deliver(datagram, link);
        self.pending();
    }

    /// Receive a packet of each of `payloads` over `link` before the server
    /// can send anything.
    pub fn receive_together(&mut self, link: &TestLinkId, payloads: &[&[u8]]) {
        for payload in payloads {
            let number = self.next;
            self.next += 1;
            let datagram = self.packet(number, payload);
            self.deliver(datagram, link);
        }
        self.pending();
    }

    /// As [`receive`](Self::receive), over a link that reads the ECN field.
    pub fn receive_marked(&mut self, link: &TestLinkId, payload: &[u8], ecn: EcnCodepoint) {
        let number = self.next;
        self.next += 1;
        let datagram = self.packet(number, payload);
        self.routing.router.route(ReceivedDatagram::new(
            &datagram[..],
            ArrivalFacts::new(TestLink(link.clone()), common::now(), Some(ecn)),
        ));
        self.pending();
    }

    /// Whether the client was reset once it received `datagram`.
    pub fn resets_client(&mut self, datagram: Bytes) -> bool {
        self.client_routing.deliver(datagram, &self.client_link);
        assert!(self.client_outer.poll(&mut self.client).is_pending());
        self.client
            .operate(&KeyAddress::<ClientRoot, ClientRoot>::here(), |view| {
                let record =
                    ViewField::<CloseReasonRecord<v1::CloseCauseOf<ClientChoices, Parts>>>::field(
                        &view,
                    );
                match record.reason() {
                    None => false,
                    Some(sakuya_stream_v1::connection::CloseReason::StatelessReset) => true,
                    Some(other) => panic!("closed by {other:?}"),
                }
            })
            .unwrap()
            .unwrap()
    }

    pub fn poll(
        &mut self,
    ) -> Poll<sakuya_stream_v1::connection::CloseReason<v1::CloseCauseOf<ServerChoices, Parts>>>
    {
        self.outer.poll(&mut self.server)
    }

    pub fn pending(&mut self) {
        assert!(
            self.poll().is_pending(),
            "the server ended at {:?}",
            common::now()
        );
    }

    /// Read the packet number on the wire before the sender receives its receipt.
    pub fn held_number(&mut self) -> PacketNumber {
        let batch = common::take_held_batch();
        let [datagram] = batch.as_slice() else {
            panic!("expected one held datagram, got {}", batch.len());
        };
        assert_eq!(datagram[0] & 0x80, 0);
        let offset = 1 + self.client_id_len;
        let largest = self.received_at_client;
        self.client
            .operate(&KeyAddress::<ClientRoot, ClientRoot>::here(), |view| {
                let keys = ViewField::<OneRttKeys<AwsLcBackend, Duration>>::field(&view);
                let keys = keys.receive().expect("the client has 1-RTT receive keys");
                let mut wire = datagram.to_vec();
                keys.header()
                    .remove(&mut wire, offset)
                    .unwrap()
                    .decode(largest)
            })
            .unwrap()
            .unwrap()
    }

    pub fn sent(&mut self) -> Vec<Sent> {
        let datagrams = common::take_sent();
        let markings = common::take_sent_markings();
        assert_eq!(datagrams.len(), markings.len());
        let largest = &mut self.received_at_client;
        let offset = 1 + self.client_id_len;
        datagrams
            .into_iter()
            .zip(markings)
            .filter_map(|((at, datagram), (link, marking))| {
                if datagram[0] & 0x80 != 0 {
                    return None;
                }
                let (number, frames) = self
                    .client
                    .operate(&KeyAddress::<ClientRoot, ClientRoot>::here(), |view| {
                        let keys = ViewField::<OneRttKeys<AwsLcBackend, Duration>>::field(&view);
                        let keys = keys.receive().expect("the client has 1-RTT receive keys");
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
                                FrameTypeValue::of(read_var_int(&mut payload).unwrap()).unwrap();
                            frames.push(read_fields(&mut payload, kind).unwrap());
                        }
                        (number, frames)
                    })
                    .unwrap()
                    .unwrap();
                Some(Sent {
                    at,
                    link,
                    marking,
                    size: datagram.len(),
                    number,
                    frames,
                })
            })
            .collect()
    }

    pub fn role(&mut self, link: &TestLinkId) -> Option<ObservedLinkPathRole> {
        let (end_time, is_settling) = self
            .server
            .operate(&link_at(link), |view| {
                let expiry = ViewField::<LinkPathExpiry<Duration>>::field(&view);
                (expiry.end_time(), expiry.is_settling())
            })
            .unwrap()?;
        let has_recovery = self.recovery(link);
        let send_side =
            KeyAddress::<ServerRoot, ServerRoot>::below::<PathEntry<ServerChoices, Parts>, _, _>(
                SoleLogicalPath,
                KeyAddress::child::<SendSide<ServerChoices, Parts>, _>(()),
            );
        let active_link = self
            .server
            .operate(&send_side, |view| {
                ViewField::<ActiveLinkPath<TestLinkId>>::into_field(view)
                    .link()
                    .cloned()
            })
            .unwrap();
        let has_send_side = active_link.is_some();
        let active_link = active_link.flatten();
        let open_alive = self
            .server
            .operate(&Open::<ServerChoices, Parts>::at(), |_| ())
            .unwrap()
            .is_some();
        let before_draining = KeyAddress::<ServerRoot, ServerRoot>::child::<
            BeforeDraining<ServerChoices, Parts>,
            _,
        >(());
        let before_draining_alive = self
            .server
            .operate(&before_draining, |_| ())
            .unwrap()
            .is_some();
        let kind = derive_link_path_role(
            link,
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

    pub fn recovery(&mut self, link: &TestLinkId) -> bool {
        self.server
            .operate(&recovery_at(link), |_| ())
            .unwrap()
            .is_some()
    }

    pub fn rtt(&mut self, link: &TestLinkId) -> RttEstimate {
        self.server
            .operate(&recovery_at(link), |view| {
                let rtt = ViewField::<RecoveryRtt<RttOf<ServerChoices, Parts>>>::field(&view);
                close_rtt_estimate::<Duration, _>(rtt)
            })
            .unwrap()
            .expect("the link has recovery state")
    }

    pub fn validation_times(&mut self, link: &TestLinkId) -> (Duration, Duration) {
        self.server
            .operate(&validation_at(link), |view| {
                let state = ViewField::<PathValidationOf<ServerChoices>>::field(&view);
                (
                    state.resend_at().expect("the challenge can be resent"),
                    state
                        .abandon_at()
                        .expect("validation has an abandonment deadline"),
                )
            })
            .unwrap()
            .unwrap()
    }

    pub fn abandon_at(&mut self, link: &TestLinkId) -> Duration {
        self.server
            .operate(&validation_at(link), |view| {
                ViewField::<PathValidationOf<ServerChoices>>::field(&view).abandon_at()
            })
            .unwrap()
            .flatten()
            .expect("the link is validating and its first challenge was sent")
    }
}

pub(super) fn validation_at(
    link: &TestLinkId,
) -> KeyAddress<ServerRoot, PathValidation<ServerChoices, Parts>> {
    ServerPath::below(
        SoleLogicalPath,
        KeyAddress::below::<LinkNode, _, _>(
            link.clone(),
            KeyAddress::child::<PathValidation<ServerChoices, Parts>, _>(()),
        ),
    )
}

pub(super) fn link_at(link: &TestLinkId) -> KeyAddress<ServerRoot, LinkNode> {
    ServerPath::below(
        SoleLogicalPath,
        KeyAddress::<ServerPath, ServerPath>::child::<LinkNode, _>(link.clone()),
    )
}

pub(super) fn recovery_at(
    link: &TestLinkId,
) -> KeyAddress<ServerRoot, Recovery<ServerChoices, Parts>> {
    ServerPath::below(
        SoleLogicalPath,
        KeyAddress::<ServerPath, ServerPath>::below::<LinkNode, _, _>(
            link.clone(),
            KeyAddress::<LinkNode, LinkNode>::child::<Recovery<ServerChoices, Parts>, _>(()),
        ),
    )
}

fn seal(
    keys: &OneRttKeys<AwsLcBackend, Duration>,
    number: u32,
    destination: &[u8; 8],
    payload: &[u8],
) -> Bytes {
    let keys = keys.receive().expect("the receiver has 1-RTT keys");
    let mut wire = vec![0x43];
    wire.extend_from_slice(destination);
    let pn_offset = wire.len();
    wire.extend_from_slice(&number.to_be_bytes());
    let payload_at = wire.len();
    wire.extend_from_slice(payload);
    wire.resize(wire.len() + 16, 0);
    keys.current()
        .packet()
        .seal(
            &SoleLogicalPath,
            PacketNumber::new(u64::from(number)).unwrap(),
            &mut wire,
            payload_at,
        )
        .unwrap();
    keys.header().apply(&mut wire, pn_offset).unwrap();
    Bytes::from(wire)
}

#[test]
fn a_client_drops_a_packet_from_an_unknown_server_address() {
    use super::admission::path_challenge;
    use sakuya_connection::v1::events::DropReason;

    let mut peer = Peer::connected();
    // Deliver pending handshake datagrams before creating an authenticated
    // application packet on a different server address.
    poll_and_deliver(
        &peer.client_outer,
        &mut peer.client,
        &peer.routing,
        &peer.original,
    );
    let datagram = peer
        .client
        .operate(&KeyAddress::<ClientRoot, ClientRoot>::here(), |view| {
            seal(
                ViewField::<OneRttKeys<AwsLcBackend, Duration>>::field(&view),
                1000,
                &CLIENT_CID,
                &path_challenge(),
            )
        })
        .unwrap()
        .unwrap();
    let changed = link();
    peer.client_routing.deliver(datagram.clone(), &changed);
    assert!(peer.client_outer.poll(&mut peer.client).is_pending());
    assert!(
        common::take_sent_markings()
            .iter()
            .all(|(link, _)| link != &changed)
    );
    common::take_sent();
    let candidate = LogicalPath::<ClientChoices, Parts>::below(
        SoleLogicalPath,
        KeyAddress::<LogicalPath<ClientChoices, Parts>, LogicalPath<ClientChoices, Parts>>::child::<
            LinkPath<ClientChoices, Parts>,
            _,
        >(changed),
    );
    assert_eq!(peer.client.operate(&candidate, |_| ()), Ok(None));
    assert!(common::events::recorded(Role::Client).iter().any(|event| matches!(
        event, common::events::Recorded::Dropped { reason, .. } if reason == &format!("{:?}", DropReason::NoLinkPath)
    )));

    peer.client_routing.deliver(datagram, &peer.client_link);
    assert!(peer.client_outer.poll(&mut peer.client).is_pending());
    assert!(
        common::events::recorded(Role::Client)
            .iter()
            .any(|event| matches!(
                event,
                common::events::Recorded::Received {
                    number: 1000,
                    whole: true,
                    ..
                }
            ))
    );
}
