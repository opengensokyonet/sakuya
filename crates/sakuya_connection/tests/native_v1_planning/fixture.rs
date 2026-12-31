//! The recording server and packet fixtures shared by native sender tests.

#[path = "../common/handshake_native.rs"]
mod handshake;
#[path = "../native_v1_packets/wire.rs"]
mod wire;

use crate::{common, congestion};
use std::task::Poll;
pub(super) use std::time::Duration;

pub(super) use bytes::Bytes;
use bytes::BytesMut;
pub(super) use common::{
    Outer, TestClock, TestLink, TestLinkId, TestReceiver, advance_to, events, ms,
    strategy::{self, EventLoggingSendStrategy, take_strategy_events},
};
pub(super) use handshake::{
    CLIENT_CID, CLIENT_DCID, Routing, SERVER_CID, ServerConfiguration, args, arrived, cid,
    first_local, link, server_capacities,
};
use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::HashAlgorithm;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::request::NodeRequest;
pub(super) use nitori_driver::{driver::ViewField, structure::KeyAddress};
use nitori_hetero::list;
pub(super) use nitori_hetero::list_pat;
use sakuya_connection::{
    clock::ConnectionChoices,
    kind::{
        BeforeDraining, Connection, ConnectionRequest, LinkPath, LinkPathStart, LogicalPath, Open,
        PathEntry, Recovery, SendSide,
    },
    v1::{
        self,
        advancing::cancel_driver::HandshakeCancellation,
        amplification::AntiAmplificationFactor,
        common_choices::{CommonHostChoices, V1Choices},
        first_flight::FirstFlight,
        keys::DirectionKeys,
        new_token::ServerOnlyStart,
        state_choices::{StateHostChoices, StateMakerChoices},
    },
};
pub(super) use sakuya_connection::{
    role::{ActiveLinkPath, LinkPathInitialRole, derive_link_path_role, driver::LinkPathExpiry},
    send_strategy::LinkPathRoleKind,
    share::SoleLogicalPath,
    v1::amplification::AddressValidation,
};
pub(super) use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_packet_protection_v1::initial::{INITIAL_AEAD, InitialSecrets};

pub(super) use sakuya_wire_v1::packet_number::PacketNumber;
use sakuya_wire_v1::{
    header::TypeFields,
    protected_packet::{Packet, ProtectedPacket, into_packets},
};

pub(crate) struct ServerChoices;

impl ConnectionChoices for ServerChoices {
    type Clock = TestClock;
    type Link = TestLink;
}

impl V1Choices for ServerChoices {
    type Side = v1::Server<ServerConfiguration, common::TestNewTokenIssuer>;
    type Host = Self;
}

impl StateMakerChoices for ServerChoices {
    type Crypto = AwsLcBackend;
    type ResetTokenRegistry = common::TestResetTokenRegistry;
    type ConnectionIdIssuer = common::TestConnectionIdIssuer;
}

impl v1::MakerChoices for ServerChoices {
    type Receiver = TestReceiver;
}

impl CommonHostChoices<Self> for ServerChoices {
    type ApplicationError = common::AppClose;
    type Streams = sakuya_connection::v1::streams::owned::OwnedStreamSetFamily;
    type SendStrategy<I: sakuya_connection::send_strategy::SendStrategyTypes> =
        EventLoggingSendStrategy<I>;
    type ImmediateClosePolicy = common::TestImmediateClosePolicy;
    type Events<L> = common::events::RecordingEvents;
}

impl StateHostChoices<Self> for ServerChoices {
    type Recovery<V: Clone + Eq + std::fmt::Debug + 'static> = congestion::RecordingRecovery<V>;
    type ConnectionIdFactory = common::TestConnectionIdFactory;
    type MigrationPolicy = common::TestMigrationPolicy;
}

pub(super) type Parts = sakuya_wire::parts::List![v1::Part];
pub(super) type Root = Connection<ServerChoices, Parts>;
pub(super) type Path = LogicalPath<ServerChoices, Parts>;
pub(super) type LinkNode = LinkPath<ServerChoices, Parts>;
pub(super) type RecoveryNode = Recovery<ServerChoices, Parts>;

#[allow(
    clippy::type_complexity,
    clippy::too_many_arguments,
    reason = "the composition generates constructors and concrete loan types"
)]
mod driver {
    pub(crate) type Q = sakuya_v1_test_server::Composition<super::ServerChoices>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ObservedLinkPathRole {
    Active,
    Candidate,
    Settling(Duration),
    Closing(Duration),
    Draining(Duration),
}

pub(super) struct Server {
    pub(super) driver: sakuya_connection::connection_driver::ExclusiveDriver<driver::Q>,
    _handshake: sakuya_connection::v1::handshake::Handshake<driver::Q>,
    routing: Routing,
    pub(super) link: TestLinkId,
    outer: Outer,
}

impl Server {
    pub(super) fn new(validation: AddressValidation, ceiling: usize, first: Option<Bytes>) -> Self {
        common::reset_links();
        common::reset_migration();
        strategy::plan_normally();
        strategy::forget_stale_overheads();
        events::reset();
        take_strategy_events();
        congestion::take();
        congestion::take_sealed();
        advance_to(ms(0));
        let link = link();
        common::set_link_ceiling(&link, ceiling);
        let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
        let mut inputs = args::<ServerChoices, Parts>(
            ServerOnlyStart::new(common::TestNewTokenIssuer),
            validation,
            server_capacities(),
            FirstFlight::Datagrams(
                first
                    .into_iter()
                    .map(|packet| arrived(packet, &link))
                    .collect(),
            ),
            receiver,
            &routing,
            first_local(&SERVER_CID, 0x5e),
        );
        inputs.common.anti_amplification = AntiAmplificationFactor::new(2).unwrap();
        let (start, args) = inputs.into_driver_inputs();
        let sakuya_connection::v1::handshake::Started {
            connection,
            handshake,
        } = sakuya_connection::connection_driver::Connection::<driver::Q>::start(
            TestClock,
            list![start],
            list![args, ()],
            SoleLogicalPath,
            TestLink(link.clone()),
        );
        let mut driver =
            sakuya_connection::connection_driver::ConnectionDriver::exclusive(connection).unwrap();
        let open = sakuya_connection::kind::Open::<ServerChoices, Parts>::at();
        driver
            .operate(&open, |mut view| {
                ViewField::<HandshakeCancellation>::field_mut(&mut view).cancel()
            })
            .unwrap()
            .unwrap();
        Self {
            driver,
            _handshake: handshake,
            routing,
            link,
            outer: Outer::new(),
        }
    }

    pub(super) fn poll(
        &mut self,
        at: Duration,
    ) -> Poll<sakuya_stream_v1::connection::CloseReason<v1::CloseCauseOf<ServerChoices, Parts>>>
    {
        advance_to(at);
        self.outer.poll(&mut self.driver)
    }

    pub(super) fn receive(&mut self, at: Duration, packet: Bytes) {
        advance_to(at);
        self.routing.deliver(packet, &self.link);
        assert!(self.poll(at).is_pending());
    }

    /// A packet arrives over `link`, not necessarily the first link path's.
    pub(super) fn receive_over(&mut self, at: Duration, packet: Bytes, link: &TestLinkId) {
        advance_to(at);
        self.routing.deliver(packet, link);
        assert!(self.poll(at).is_pending());
    }

    pub(super) fn add_candidate(&mut self, candidate: TestLinkId) {
        let here = KeyAddress::<Root, Root>::here();
        self.driver
            .operate(&here, |view| {
                view.requests.push(NodeRequest::new(
                    here.clone(),
                    ConnectionRequest::AddLinkPath {
                        path: SoleLogicalPath,
                        link: candidate.clone(),
                        start: LinkPathStart {
                            link: TestLink(candidate),
                            role: LinkPathInitialRole::Candidate {
                                activate_on_validation: false,
                            },
                            peer_switched_local_id: false,
                            amplification_prepayment: 0,
                            validation: None,
                            peer_address_may_change: false,
                        },
                    },
                ));
            })
            .unwrap()
            .unwrap()
    }

    pub(super) fn install_handshake_keys(&mut self) {
        self.driver
            .operate_named(|mut ops| {
                ops.install_handshake_keys(&KeyAddress::here(), |steps| {
                    let (_, steps) = steps.next(|keys| {
                        let _ = keys.install(v1::keys::LevelKeys {
                            send: DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secret(0x5e)),
                            receive: DirectionKeys::derive(
                                &AwsLcBackend,
                                INITIAL_AEAD,
                                &secret(0xc1),
                            ),
                        });
                    });
                    steps.next(|mut notify| notify.fire(()));
                })
            })
            .unwrap()
            .unwrap()
            .unwrap();
    }

    pub(super) fn install_application_keys(&mut self) {
        self.driver
            .operate_named(|mut ops| {
                ops.install_application_keys(&KeyAddress::here(), |steps| {
                    let (_, steps) = steps.next(|keys| {
                        let _ =
                            keys.install(AwsLcBackend, INITIAL_AEAD, secret(0x5e), secret(0xc1));
                    });
                    steps.next(|mut notify| notify.fire(()));
                })
            })
            .unwrap()
            .unwrap()
            .unwrap();
    }

    pub(super) fn discard_initial_keys(&mut self, at: Duration) {
        advance_to(at);
        self.driver
            .operate_named(|mut ops| {
                ops.discard_initial(&KeyAddress::here(), |steps| {
                    let (changed, steps) = steps.next(|list_pat![keys, crypto, events]| {
                        v1::keys::discard_initial_fields::<ServerChoices, Parts>(
                            keys, crypto, events, at,
                        )
                    });
                    let ((), steps) = steps.next(|mut notify| notify.fire(()));
                    if changed.expect("the Initial keys were live") {
                        steps.next(|mut notify| notify.fire(()));
                    }
                })
            })
            .unwrap()
            .unwrap()
            .unwrap();
    }

    pub(super) fn confirm(&mut self, at: Duration) {
        advance_to(at);
        self.driver
            .operate_named(|mut ops| {
                ops.report_confirmation(&KeyAddress::here(), |steps| {
                    let (state, steps) = steps.next(|state| state);
                    assert_eq!(
                        state,
                        sakuya_connection::v1::confirmation::HandshakeConfirmation::NotConfirmed
                    );
                    let (_, steps) = steps.next(|mut fire| fire.fire(()));
                    steps.next(|requests| {
                        requests.push(nitori_driver::request::NodeRequest::new(
                            KeyAddress::here(),
                            sakuya_connection::kind::ConnectionRequest::test_end_handshake(),
                        ))
                    });
                })
            })
            .unwrap()
            .unwrap()
            .unwrap();
    }

    pub(super) fn write_crypto(&mut self, data: Bytes) {
        self.driver
            .operate_named(|mut ops| {
                ops.write_crypto(&KeyAddress::here(), |steps| {
                    let (_, steps) = steps.next(|senders| {
                        let sender = senders.expect("the connection is open");
                        let _ = sender.write(data).unwrap();
                    });
                    steps.next(|mut notify| notify.fire(()));
                })
            })
            .unwrap()
            .unwrap()
            .unwrap();
    }

    pub(super) fn application_close(&mut self) {
        sakuya_test_support::connection_driver::application_close::close(
            &mut self.driver,
            common::AppClose(7),
        );
    }

    pub(super) fn role(&mut self, link: &TestLinkId) -> Option<ObservedLinkPathRole> {
        let (end_time, is_settling) = self
            .driver
            .operate(&link_address(link), |view| {
                let expiry = ViewField::<LinkPathExpiry<Duration>>::field(&view);
                (expiry.end_time(), expiry.is_settling())
            })
            .unwrap()?;
        let recovery_at = Path::below(
            SoleLogicalPath,
            KeyAddress::below::<LinkNode, _, _>(
                link.clone(),
                KeyAddress::child::<RecoveryNode, _>(()),
            ),
        );
        let has_recovery = self.driver.operate(&recovery_at, |_| ()).unwrap().is_some();
        let send_side = KeyAddress::<Root, Root>::below::<PathEntry<ServerChoices, Parts>, _, _>(
            SoleLogicalPath,
            KeyAddress::child::<SendSide<ServerChoices, Parts>, _>(()),
        );
        let active_link = self
            .driver
            .operate(&send_side, |view| {
                ViewField::<ActiveLinkPath<TestLinkId>>::into_field(view)
                    .link()
                    .cloned()
            })
            .unwrap();
        let has_send_side = active_link.is_some();
        let active_link = active_link.flatten();
        let open_alive = self
            .driver
            .operate(&Open::<ServerChoices, Parts>::at(), |_| ())
            .unwrap()
            .is_some();
        let before_draining =
            KeyAddress::<Root, Root>::child::<BeforeDraining<ServerChoices, Parts>, _>(());
        let before_draining_alive = self
            .driver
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
}

pub(super) fn link_address(link: &TestLinkId) -> KeyAddress<Root, LinkNode> {
    Path::below(
        SoleLogicalPath,
        KeyAddress::child::<LinkNode, _>(link.clone()),
    )
}

pub(super) fn strategy_events(prefix: &str) -> Vec<String> {
    take_strategy_events()
        .into_iter()
        .filter(|event| event.starts_with(prefix))
        .collect()
}

pub(super) fn secret(byte: u8) -> TrafficSecret {
    TrafficSecret::new(HashAlgorithm::Sha256, &[byte; 32]).unwrap()
}

pub(super) const PING: &[u8] = &[0x01];
pub(super) const ACK_ZERO: &[u8] = &[0x02, 0, 0, 0, 0];

pub(super) fn initial(number: u32, payload: &[u8]) -> Bytes {
    let secrets = InitialSecrets::derive(&AwsLcBackend, &cid(&CLIENT_DCID)).unwrap();
    let keys = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.client);
    wire::protected_long(
        0xc3,
        &CLIENT_DCID,
        &CLIENT_CID,
        &keys,
        number,
        payload,
        MIN_DATAGRAM_SIZE,
    )
}

pub(super) fn one_rtt_from_client(number: u32, payload: &[u8]) -> Bytes {
    let keys = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secret(0xc1));
    let mut packet = vec![0x43];
    packet.extend_from_slice(&SERVER_CID);
    let offset = packet.len();
    packet.extend_from_slice(&number.to_be_bytes());
    packet.extend_from_slice(payload);
    packet.extend_from_slice(&[0; 16]);
    keys.packet()
        .seal(
            PacketNumber::new(u64::from(number)).unwrap(),
            &mut packet,
            offset + 4,
        )
        .unwrap();
    keys.header().apply(&mut packet, offset).unwrap();
    Bytes::from(packet)
}

pub(super) fn open_initial(datagram: &Bytes, number: PacketNumber) -> Bytes {
    let dcid = cid(&CLIENT_CID);
    let mut packets = into_packets(BytesMut::from(datagram.as_ref()), dcid.length());
    let Some(Ok(Packet::Protected(ProtectedPacket::Initial(header, mut packet)))) = packets.next()
    else {
        panic!("the server sent a protected Initial");
    };
    assert_eq!(*header.dcid(), dcid);
    assert!(packets.next().is_none());
    let TypeFields::Initial { protected, .. } = header.fields() else {
        panic!("the header is Initial");
    };
    let secrets = InitialSecrets::derive(&AwsLcBackend, &cid(&CLIENT_DCID)).unwrap();
    let keys = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.server);
    let offset = protected.start;
    let truncated = keys.header().remove(&mut packet, offset).unwrap();
    let payload = keys
        .packet()
        .open(number, &mut packet, offset + truncated.encoded_len().get())
        .unwrap();
    Bytes::copy_from_slice(payload)
}

pub(super) fn open_one_rtt(datagram: &Bytes, number: PacketNumber) -> Bytes {
    let keys = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secret(0x5e));
    let mut packet = datagram.to_vec();
    let offset = 1 + CLIENT_CID.len();
    let truncated = keys.header().remove(&mut packet, offset).unwrap();
    let payload = keys
        .packet()
        .open(number, &mut packet, offset + truncated.encoded_len().get())
        .unwrap();
    Bytes::copy_from_slice(payload)
}
