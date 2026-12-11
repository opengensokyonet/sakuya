use std::{task::Poll, time::Duration};

use bytes::Bytes;
use kasen_handshake::message::MessageLimits;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{driver::ViewField, structure::KeyAddress};
use nitori_hetero::{List, list, list_pat};
use sakuya_connection::{
    connection_driver::ConnectionDriver,
    connection_id::DestinationConnectionIdStrategy,
    kind::{Connection, LinkPath, LogicalPath, Recovery},
    role::LinkPathRole,
    share::SoleLogicalPath,
    v1::{
        self,
        advancing::{ConnectionExporter, HandshakeStart},
        amplification::AddressValidation,
        application_handles::connection::ExporterOf,
        close::{CloseReasonRecord, roles_driver::close_rtt_estimate},
        confirmation::HandshakeConfirmation,
        connection_ids::ConnectionIdsOf,
        driver_declarations::{RecoveryRtt, RttOf},
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        keys::{DirectionKeys, InitialKeys, LevelKeys, OneRttKeys, OneRttProtection},
        new_token::ServerOnlyStart,
        path_validation::PathValidationOf,
        retry::ContinueOnRetry,
    },
};
use sakuya_link::EcnMarking;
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
type ClientRoot = Connection<ClientChoices, Parts>;
pub(super) type ServerRoot = Connection<ServerChoices, Parts>;
pub(super) type ServerPath = LogicalPath<ServerChoices, Parts>;
type LinkNode = LinkPath<ServerChoices, Parts>;

pub(super) struct Peer {
    pub server: ConnectionDriver<ServerDriver>,
    routing: Routing,
    client: ConnectionDriver<ClientDriver>,
    client_link: TestLinkId,
    client_routing: Routing,
    client_outer: Outer,
    pub original: TestLinkId,
    outer: Outer,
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
        common::reset_links();
        common::reset_migration();
        common::set_new_token_issuing(true);
        common::events::reset();
        advance_to(Duration::ZERO);

        let clock = tls_clock();
        let limits = MessageLimits::default();
        let client_link = link();
        let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
        let (client_start, client_args) = args::<ClientChoices, Parts>(
            HandshakeStart::new(client_engine(&clock, 1), limits),
            ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry, ()),
            AddressValidation::Validated,
            client_capacities(),
            FirstFlight::Datagrams(Vec::new()),
            client_receiver,
            &client_routing,
            first_local(&CLIENT_CID, 0xc1),
        )
        .into_driver_inputs();
        let mut client = ConnectionDriver::<ClientDriver>::new(
            TestClock,
            list![client_start],
            list![client_args, (), ()],
            SoleLogicalPath,
            TestLink(client_link.clone()),
        );
        let client_outer = Outer::new();
        assert!(client_outer.poll(&mut client).is_pending());

        let original = link();
        let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
        let datagrams = common::take_sent()
            .into_iter()
            .map(|(_, payload)| arrived(payload, &original))
            .collect();
        let (server_start, server_args) = args::<ServerChoices, Parts>(
            HandshakeStart::new(server_engine(&clock), limits),
            ServerOnlyStart::new(common::TestNewTokenIssuer),
            AddressValidation::NotValidated,
            server_capacities(),
            FirstFlight::Datagrams(datagrams),
            receiver,
            &routing,
            first_local(&SERVER_CID, 0x5e),
        )
        .into_driver_inputs();
        let mut server = ConnectionDriver::<ServerDriver>::new(
            TestClock,
            list![server_start],
            list![server_args, false, ()],
            SoleLogicalPath,
            TestLink(original.clone()),
        );
        let outer = Outer::new();
        let spare_for = link();
        let path = KeyAddress::<ServerRoot, ServerRoot>::child::<ServerPath, _>(SoleLogicalPath);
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
                .operate(&path, |view| {
                    let ids = ViewField::<ConnectionIdsOf<ServerChoices>>::field(&view);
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
            if spares >= 2 {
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
                let initial = ViewField::<InitialKeys<AwsLcBackend>>::into_field(view);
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

    pub fn poll(&mut self) -> Poll<()> {
        self.outer.poll(&mut self.server)
    }

    pub fn pending(&mut self) {
        assert!(
            self.poll().is_pending(),
            "the server ended at {:?}",
            common::now()
        );
    }

    pub fn sent(&mut self) -> Vec<Sent> {
        let datagrams = common::take_sent();
        let markings = common::take_sent_markings();
        assert_eq!(datagrams.len(), markings.len());
        let largest = &mut self.received_at_client;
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

    pub fn role(&mut self, link: &TestLinkId) -> Option<LinkPathRole<Duration>> {
        self.server
            .operate(&link_at(link), |view| {
                *ViewField::<LinkPathRole<Duration>>::field(&view)
            })
            .unwrap()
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
            .operate(&link_at(link), |view| {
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
            .operate(&link_at(link), |view| {
                ViewField::<PathValidationOf<ServerChoices>>::field(&view).abandon_at()
            })
            .unwrap()
            .flatten()
            .expect("the link is validating and its first challenge was sent")
    }
}

pub(super) fn link_at(link: &TestLinkId) -> KeyAddress<ServerRoot, LinkNode> {
    KeyAddress::<ServerRoot, ServerRoot>::below::<ServerPath, _, _>(
        SoleLogicalPath,
        KeyAddress::<ServerPath, ServerPath>::child::<LinkNode, _>(link.clone()),
    )
}

pub(super) fn recovery_at(
    link: &TestLinkId,
) -> KeyAddress<ServerRoot, Recovery<ServerChoices, Parts>> {
    KeyAddress::<ServerRoot, ServerRoot>::below::<ServerPath, _, _>(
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
    let candidate = KeyAddress::<ClientRoot, ClientRoot>::below::<
        LogicalPath<ClientChoices, Parts>,
        _,
        _,
    >(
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
