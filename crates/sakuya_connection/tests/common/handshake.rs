//! What the handshake tests share: the two sides' engines and their
//! choices, the part that notes what the tests look at, the routing of the
//! datagrams, and the harness of the runs.
#![allow(dead_code)]

use sakuya_connection::role::LinkPathRoleChanged;
use std::{
    fmt::Debug,
    future::Future,
    num::NonZeroUsize,
    pin::pin,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Duration,
};

use crate::common::{self, TestClock, TestLink, TestReceiver, now};
use bytes::{Bytes, BytesMut};
use kasen_handshake::{
    cipher_suite::CipherSuite,
    client::{
        ServerTarget,
        engine::{ClientHandshake, ClientHandshakeSettings},
        identity::NoClientCertificate,
        offering::PreferenceOffering,
        ticket::TakeOnceTicketMap,
    },
    clock::ManualClock,
    extension::alpn::{ProtocolName, ProtocolNameList},
    message::{MessageLimits, new_session_ticket::TicketLifetime},
    server::{
        choice::{GroupPreference, PreferenceTable},
        engine::{ServerHandshake, ServerHandshakeSettings},
        identity::CertifiedKey,
        layers::PassThroughLayers,
        peer::NoCertificateRequest,
        targets::SniTargets,
        ticket::ZeroRttOnceTicketTable,
    },
    verify::{
        AnchorStore, NoRevocationCheck, SpkiDistrustList, WebPkiVerifier,
        transparency::{EmbeddedSctPolicy, LogList, StaleLogListAction},
    },
};
use nitori_crypto::{NamedGroup, SignatureScheme, SigningKey as _};
use nitori_crypto_aws_lc::{AwsLcBackend, Ed25519SigningKey};
use sakuya_connection::v1::SendParametersOf;
use sakuya_connection::{
    call::CallBundle,
    clock::{ConnectionChoices, InstantOf},
    component::{ArgsOf, Build, DataComponent, LineageOf, ParentsOf, RequestOf},
    component_event::{EventSubscriptions, Happened, NodeStarted, TriggeredEvents},
    connection_id::DestinationConnectionIdStrategy,
    dispatch::{DispatchFacts, FrameDispatch, FrameFieldsErrorPart},
    driver::{LendNode, LendableLayer, NotLent},
    error::ConnectionErrorsOf,
    layer::{self},
    others::OtherNodes,
    role::LinkPathRole,
    share::{
        LayerShare, LineageLists, LineagePartList, LinkPathIdentifierOf, LogicalPathKeyShare,
        SoleLogicalPath,
    },
    share::{PartList, RemainsOf},
    shared::DrivenFromOutside,
    take::GetAt,
    v1::{
        self, CloseCauseOf, Side,
        advancing::ConnectionExporter,
        close::{CloseReasonRecord, LocalCloseCause},
        component_events::{
            CloseReasonWritten, DestinationConnectionIdsChanged, HandshakeConfirmed,
            HandshakeDonePendingChanged, KeysDiscarded, KeysInstalled, LocalConnectionIdsChanged,
            RetryReceived, SpaceRetired, level,
        },
        confirmation::HandshakeConfirmation,
        connection_ids::{ConnectionIdsOf, FirstLocalConnectionId},
        crypto::CryptoReceiveCapacities,
        keys::{HandshakeKeys, InitialKeys},
        streams::StreamsOf,
    },
};
use sakuya_datagram_routing_v1::{
    claim::{
        deliverer::DatagramDeliverer,
        delivery::DatagramDelivery,
        erased::ErasedDatagramDeliverer,
        queue::{
            DatagramDeliveryPoster, DatagramDeliveryQueue, RefCellDatagramDeliveryPoster,
            RefCellDatagramDeliveryQueue,
        },
    },
    route::{
        association::{MatchAssociation, PacketForms, RouteMatcher},
        index::{HashMapRouteEntryRegistration, HashMapRouteIndex, RouteIndex},
        recognizer::ConnectionIdLengths,
        reset::StatelessResetTokens,
        router::DatagramRouter,
    },
};
use sakuya_link::{ArrivalFacts, BindingId, LinkId, ReceivedDatagram};
use sakuya_packet_protection_ring::RingBackend;
use sakuya_recovery_v1::packet_number_space::{
    PacketNumberSpaceKind, PacketNumberSpaceState, PacketNumberSpaces,
};
use sakuya_stream_v1::connection::{AbortCause, CloseReason, LayerEnd};
use sakuya_test_support::handshake_state::{Noted, client_poll, note};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{List, List0, Sum0};
use sakuya_wire_v1::header::VERSION;
use sakuya_wire_v1::{
    connection_id::{ConnectionId, ConnectionIdLength, NonEmptyCid, StatelessResetToken},
    parameters::ParametersPart,
};
use sakuya_wire_v1::{
    frame::set::{FrameSetPart, FrameTypeValues},
    role::Role,
    transport_parameters::TransportParameterSpace,
};
use time::UtcDateTime;

pub(crate) const PATH: SoleLogicalPath = SoleLogicalPath;

/// The Destination Connection ID of the client's first Initial packet.
pub(crate) const CLIENT_DCID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
/// The client's own connection ID.
pub(crate) const CLIENT_CID: [u8; 8] = [0xc1, 0xc1, 0xc1, 0xc1, 0x01, 0x02, 0x03, 0x04];
/// The server's own connection ID.
pub(crate) const SERVER_CID: [u8; 8] = [0x5e, 0x5e, 0x5e, 0x5e, 0x01, 0x02, 0x03, 0x04];

pub(crate) fn cid(bytes: &[u8; 8]) -> ConnectionId {
    // invariant: eight bytes is a valid connection ID length
    ConnectionId::new(bytes).expect("eight bytes")
}

pub(crate) fn first_local(bytes: &[u8; 8], token: u8) -> FirstLocalConnectionId {
    FirstLocalConnectionId::Issued {
        id: NonEmptyCid::new(cid(bytes)).expect("not empty"),
        reset_token: StatelessResetToken::new([token; 16]),
    }
}

// ---- the certificates ----

/// The certificates and keys of the tests: Ed25519, signed with
/// nitori_crypto_aws_lc.
pub(crate) mod pki {
    use super::*;

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match content.len() {
            len @ 0..=127 => out.push(len as u8),
            len @ 128..=255 => out.extend([0x81, len as u8]),
            len => out.extend([0x82, (len >> 8) as u8, len as u8]),
        }
        out.extend_from_slice(content);
        out
    }

    fn seq(parts: &[&[u8]]) -> Vec<u8> {
        tlv(0x30, &parts.concat())
    }

    fn name(common_name: &str) -> Vec<u8> {
        let attribute = seq(&[
            &tlv(0x06, &[0x55, 0x04, 0x03]),
            &tlv(0x0c, common_name.as_bytes()),
        ]);
        seq(&[&tlv(0x31, &attribute)])
    }

    fn ed25519() -> Vec<u8> {
        seq(&[&tlv(0x06, &[0x2b, 0x65, 0x70])])
    }

    fn bits(bytes: &[u8]) -> Vec<u8> {
        tlv(0x03, &[&[0], bytes].concat())
    }

    fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
        let critical = if critical {
            tlv(0x01, &[0xff])
        } else {
            Vec::new()
        };
        seq(&[&tlv(0x06, oid), &critical, &tlv(0x04, value)])
    }

    /// The Ed25519 key with the 32-byte seed `[seed; 32]`.
    pub fn key(seed: u8) -> Ed25519SigningKey {
        let mut pkcs8 = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        pkcs8.extend([seed; 32]);
        Ed25519SigningKey::from_pkcs8(&pkcs8).unwrap()
    }

    fn certificate(
        serial: u8,
        issuer: &str,
        subject: &str,
        public_key: &[u8],
        extensions: &[Vec<u8>],
        signer: &Ed25519SigningKey,
    ) -> Vec<u8> {
        let extensions: Vec<&[u8]> = extensions.iter().map(Vec::as_slice).collect();
        let validity = seq(&[&tlv(0x17, b"250101000000Z"), &tlv(0x17, b"491231235959Z")]);
        let tbs = seq(&[
            &tlv(0xa0, &tlv(0x02, &[2])),
            &tlv(0x02, &[serial]),
            &ed25519(),
            &name(issuer),
            &validity,
            &name(subject),
            &seq(&[&ed25519(), &bits(public_key)]),
            &tlv(0xa3, &seq(&extensions)),
        ]);
        let signature = ready(signer.sign(SignatureScheme::ED25519, &tbs)).unwrap();
        seq(&[&tbs, &ed25519(), &bits(signature.as_bytes())])
    }

    /// A root, self-signed by `key(seed)`.
    pub fn root(seed: u8) -> Vec<u8> {
        let root = key(seed);
        let basic_constraints = extension(&[0x55, 0x1d, 0x13], true, &seq(&[&tlv(0x01, &[0xff])]));
        certificate(
            seed,
            "Test Root",
            "Test Root",
            root.public_key(),
            &[basic_constraints],
            &root,
        )
    }

    /// The certificate of `key(2)` for example.com, issued by `root(1)`.
    pub fn leaf() -> Vec<u8> {
        let alternative_names = extension(
            &[0x55, 0x1d, 0x11],
            false,
            &seq(&[&tlv(0x82, b"example.com")]),
        );
        let server_auth = extension(
            &[0x55, 0x1d, 0x25],
            false,
            &seq(&[&tlv(
                0x06,
                &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01],
            )]),
        );
        certificate(
            2,
            "Test Root",
            "example.com",
            key(2).public_key(),
            &[alternative_names, server_auth],
            &key(1),
        )
    }

    /// The client's verifier: it trusts `root(seed)` alone, and skips the
    /// check of certificate transparency, as the certificates carry no
    /// SCTs and the log list is past its age.
    pub fn verifier(seed: u8, clock: &Arc<ManualClock<TlsSynchronization>>) -> Verifier {
        let transparency = EmbeddedSctPolicy::with_list_age(
            LogList::new(Vec::new(), UtcDateTime::UNIX_EPOCH),
            Duration::ZERO,
            StaleLogListAction::SkipCheck,
        );
        WebPkiVerifier::new(
            AwsLcBackend,
            AnchorStore::from_certificates([root(seed).as_slice()]).unwrap(),
            SpkiDistrustList::default(),
            NoRevocationCheck,
            transparency,
            Arc::clone(clock),
        )
    }
}

/// The output of a future that is ready at once.
pub(crate) fn ready<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("future not ready"),
    }
}

/// 2026-11-04T00:00:00Z, for the validity of the certificates.
pub(crate) fn tls_now() -> UtcDateTime {
    UtcDateTime::UNIX_EPOCH + Duration::from_secs(1_793_750_400)
}

#[path = "tls_types.rs"]
mod tls_types;
pub(crate) use tls_types::*;

pub(crate) fn h3() -> ProtocolName<Bytes> {
    ProtocolName::new(Bytes::from_static(b"h3")).unwrap()
}

pub(crate) fn server_engine(clock: &Arc<ManualClock<TlsSynchronization>>) -> ServerEngine {
    let mut targets = SniTargets::new();
    targets.insert("example.com", "web", vec![h3()]);
    ServerHandshake::new(
        AwsLcBackend,
        PreferenceTable::new(
            vec![
                CipherSuite::TLS_AES_128_GCM_SHA256,
                CipherSuite::TLS_AES_256_GCM_SHA384,
            ],
            vec![NamedGroup::X25519, NamedGroup::SECP256R1],
            GroupPreference::KeyShareFirst,
        ),
        ZeroRttOnceTicketTable::new(
            AwsLcBackend,
            Arc::clone(clock),
            2,
            TicketLifetime::new(3600).unwrap(),
            true,
            16,
        ),
        PassThroughLayers,
        targets,
        CertifiedKey::new(vec![Bytes::from(pki::leaf())], pki::key(2)).unwrap(),
        NoCertificateRequest,
        Arc::clone(clock),
        (),
        ServerHandshakeSettings::default(),
    )
}

/// The client's engine, whose verifier trusts `root(root_seed)`.
pub(crate) fn client_engine(
    clock: &Arc<ManualClock<TlsSynchronization>>,
    root_seed: u8,
) -> ClientEngine {
    ClientHandshake::new(
        AwsLcBackend,
        PreferenceOffering::new(
            vec![
                CipherSuite::TLS_AES_128_GCM_SHA256,
                CipherSuite::TLS_AES_256_GCM_SHA384,
            ],
            vec![NamedGroup::X25519, NamedGroup::SECP256R1],
            vec![NamedGroup::X25519],
        )
        .unwrap(),
        Arc::new(TakeOnceTicketMap::new(
            Arc::clone(clock),
            Duration::from_secs(86_400),
            4,
        )),
        pki::verifier(root_seed, clock),
        NoClientCertificate,
        Arc::clone(clock),
        (),
        ServerTarget::from_host_name("example.com").unwrap(),
        Some(ProtocolNameList::new(vec![h3()]).unwrap()),
        ClientHandshakeSettings::default(),
    )
}

include!("choices.rs");

// ---- what the tests look at ----

pub(crate) mod watch {
    use super::*;
    use sakuya_connection::share::LogicalPathKeys;
    use sakuya_connection::v1::common_choices::CommonSide;

    /// The part that notes what the tests look at; it has nothing else.
    pub struct Part<F = List0>(core::marker::PhantomData<fn() -> F>);
    impl<F: sakuya_wire::parts::list::List> LogicalPathKeyShare for Part<F> {
        type Fields = F;
    }
    impl<L, F> sakuya_connection::error::ConnectionErrorPart<L> for Part<F> {
        type ConnectionError = core::convert::Infallible;
    }
    impl<F> sakuya_stream_sets::resets::StreamResetsPart for Part<F> {
        type Fold<Prev: sakuya_stream_sets::resets::StreamResets> = Prev;
    }
    impl<F> ParametersPart<TransportParameterSpace> for Part<F> {
        type Parameters = List0;
    }
    impl<F> sakuya_connection::send_strategy::SendIntentPart for Part<F> {
        type SendIntents = Sum0;
        type FrameSources = List0;

        fn intent_item(intent: &Sum0) -> Sum0 {
            match *intent {}
        }
    }
    impl<T: sakuya_connection::clock::ConnectionChoices, L: LogicalPathKeys, V, F>
        sakuya_connection::frame_source::DriverContentPart<T, L, V, ()> for Part<F>
    {
        fn pending<J>(
            _: &sakuya_connection::take::Lineage<'_, V>,
            _: &LinkPathIdentifierOf<T, L>,
            _: &mut sakuya_connection::send_strategy::DriverContent<J>,
            _: impl Fn(Sum0) -> J,
        ) {
        }
    }
    impl<T, L, F> sakuya_connection::frame_source::EstablishedSourceComponentsPart<T, L> for Part<F> {
        type Components = List0;
    }
    impl<K: sakuya_connection::frame_source::PacketKind, F>
        sakuya_connection::frame_source::FrameSourcePart<K> for Part<F>
    {
        fn item(intent: &Sum0) -> Option<Sum0> {
            match *intent {}
        }
    }

    const NO_FRAME_TYPES: FrameTypeValues = FrameTypeValues::new(&[]);

    impl<F> FrameSetPart for Part<F> {
        type Run<D> = Sum0;
        type Kind = Sum0;
        type TypeValue = Sum0;
        type FieldsError = Sum0;

        const FRAME_TYPE_VALUES: &'static FrameTypeValues = &NO_FRAME_TYPES;

        fn type_value_of(_: VarInt) -> Option<Sum0> {
            None
        }

        fn kind_of(type_value: Sum0) -> Sum0 {
            match type_value {}
        }

        fn run_kind<D>(run: &Sum0) -> Sum0 {
            match *run {}
        }

        fn read_run<S: bytes::Buf + nitori_io::SplitTo>(
            _: &mut S,
            type_value: Sum0,
        ) -> Result<Sum0, Sum0> {
            match type_value {}
        }
    }
    impl<T: ConnectionChoices, L, F> FrameDispatch<T, L, ()> for Part<F>
    where
        for<'v> L: LineageLists<'v, T>,
    {
        fn dispatch<'v, B: CallBundle>(
            _: &mut LineageOf<'v, T, L, layer::LogicalPath>,
            _: &mut OtherNodes<'v, T, L, B>,
            run: Sum0,
            _: &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, L>>,
        ) -> Result<(), core::convert::Infallible> {
            match run {}
        }
    }

    impl<L, F> FrameFieldsErrorPart<L> for Part<F> {
        fn fields_error(error: Sum0) -> core::convert::Infallible {
            match error {}
        }
    }

    /// In the connection node: notes the confirmation, the keys of the
    /// Initial and Handshake levels, the record and what only the side has
    /// whenever one changes.
    #[derive(Debug)]
    pub struct Watch;
    impl<T: v1::Choices, L> Build<T, L, layer::Connection, ()> for Watch
    where
        for<'v> L: LineageLists<'v, T>,
    {
        fn build<'v>(
            _: &mut ParentsOf<'v, T, L, layer::Connection>,
            _: &mut ArgsOf<T, L, layer::Connection>,
        ) -> Self {
            Watch
        }
    }
    impl<T, L, Ic, Ii, Ih, Ir, Io, Ie>
        DataComponent<T, L, layer::Connection, (Ic, Ii, Ih, Ir, Io, Ie)> for Watch
    where
        T: v1::Choices<Crypto = RingBackend, Clock = TestClock>,
        L: LineagePartList<T> + ConnectionErrorsOf,
        <T::Side as Side>::Own: Debug,
        CloseCauseOf<T, L>: Debug,
        for<'v> <L as LineageLists<'v, T>>::Connection: GetAt<HandshakeConfirmation, Ic>
            + GetAt<InitialKeys<RingBackend>, Ii>
            + GetAt<HandshakeKeys<RingBackend>, Ih>
            + GetAt<CloseReasonRecord<CloseCauseOf<T, L>>, Ir>
            + GetAt<<T::Side as Side>::Own, Io>
            + GetAt<ConnectionExporter<<T::Side as CommonSide>::Exporter>, Ie>,
    {
        fn subscribes(out: &mut EventSubscriptions) {
            // what changes the confirmation, the keys, the record, the
            // side's own data and the exporter, which the handshake holds
            // as it installs the 1-RTT keys
            out.add::<HandshakeConfirmed>()
                .add::<KeysInstalled<level::Initial>>()
                .add::<KeysDiscarded<level::Initial>>()
                .add::<KeysInstalled<level::Handshake>>()
                .add::<KeysDiscarded<level::Handshake>>()
                .add::<KeysInstalled<level::OneRtt>>()
                .add::<CloseReasonWritten>()
                .add::<HandshakeDonePendingChanged>()
                .add::<RetryReceived>()
                .add::<NodeStarted<layer::Connection>>();
        }
        fn on_events<'v, B: CallBundle>(
            _: TriggeredEvents<'_>,
            lineage: LineageOf<'v, T, L, layer::Connection>,
            _: &mut OtherNodes<'v, T, L, B>,
            _: Duration,
        ) -> Option<RequestOf<T, L>> {
            let reason = lineage
                .get::<CloseReasonRecord<CloseCauseOf<T, L>>, Ir>()
                .reason();
            let alert = match reason {
                Some(CloseReason::Local(cause)) => match &**cause {
                    LocalCloseCause::Handshake(error) => error.alert().map(|alert| alert.get()),
                    LocalCloseCause::Connection(_)
                    | LocalCloseCause::Application(_)
                    | LocalCloseCause::LinkEnded(_) => None,
                },
                _ => None,
            };
            let peer_close = match reason {
                Some(CloseReason::Peer(close)) => Some(close.clone()),
                _ => None,
            };
            let snapshot = Noted {
                confirmed: *lineage.get::<HandshakeConfirmation, Ic>()
                    == HandshakeConfirmation::Confirmed,
                initial_keys: format!("{:?}", lineage.get::<InitialKeys<RingBackend>, Ii>()),
                handshake_keys: format!("{:?}", lineage.get::<HandshakeKeys<RingBackend>, Ih>()),
                record: reason.map(|reason| format!("{reason:?}")),
                alert,
                peer_close,
                own: format!("{:?}", lineage.get::<<T::Side as Side>::Own, Io>()),
                exporter: format!(
                    "{:?}",
                    lineage.get::<ConnectionExporter<<T::Side as CommonSide>::Exporter>, Ie>()
                ),
                spaces: Vec::new(),
                streams: false,
                local_connection_ids: 0,
                offered_connection_ids: 0,
            };
            note(<T::Side as CommonSide>::ROLE, |noted| {
                *noted = Noted {
                    spaces: core::mem::take(&mut noted.spaces),
                    streams: noted.streams,
                    local_connection_ids: noted.local_connection_ids,
                    offered_connection_ids: noted.offered_connection_ids,
                    ..snapshot
                };
            });
            None
        }
    }

    /// In the logical path: notes the packet number spaces it keeps
    /// whenever they change.
    #[derive(Debug)]
    pub struct SpaceWatch;
    impl<T: v1::Choices, L> Build<T, L, layer::LogicalPath, ()> for SpaceWatch
    where
        for<'v> L: LineageLists<'v, T>,
    {
        fn build<'v>(
            _: &mut ParentsOf<'v, T, L, layer::LogicalPath>,
            _: &mut ArgsOf<T, L, layer::LogicalPath>,
        ) -> Self {
            SpaceWatch
        }
    }
    impl<T, L, Is> DataComponent<T, L, layer::LogicalPath, Is> for SpaceWatch
    where
        T: v1::Choices<Clock = TestClock>,
        for<'v> L: LineageLists<'v, T>,
        for<'v> <L as LineageLists<'v, T>>::LogicalPath:
            GetAt<PacketNumberSpaces<PacketNumberSpaceState>, Is>,
    {
        fn subscribes(out: &mut EventSubscriptions) {
            out.add::<SpaceRetired>()
                .add::<NodeStarted<layer::LogicalPath>>();
        }
        fn on_events<'v, B: CallBundle>(
            _: TriggeredEvents<'_>,
            lineage: LineageOf<'v, T, L, layer::LogicalPath>,
            _: &mut OtherNodes<'v, T, L, B>,
            _: Duration,
        ) -> Option<RequestOf<T, L>> {
            let spaces = lineage.get::<PacketNumberSpaces<PacketNumberSpaceState>, Is>();
            let kept = PacketNumberSpaceKind::ALL
                .into_iter()
                .filter(|kind| spaces.get(*kind).is_some())
                .collect();
            note(<T::Side as CommonSide>::ROLE, |noted| noted.spaces = kept);
            None
        }
    }

    /// In the logical path: notes how many connection IDs of this side the
    /// local connection ID strategy keeps active, and how many of the
    /// peer's the destination strategy offers for the first link path,
    /// whenever the connection IDs change.
    #[derive(Debug)]
    pub struct ConnectionIdsWatch;
    impl<T: v1::Choices, L> Build<T, L, layer::LogicalPath, ()> for ConnectionIdsWatch
    where
        for<'v> L: LineageLists<'v, T>,
    {
        fn build<'v>(
            _: &mut ParentsOf<'v, T, L, layer::LogicalPath>,
            _: &mut ArgsOf<T, L, layer::LogicalPath>,
        ) -> Self {
            ConnectionIdsWatch
        }
    }
    impl<T, L, Ii> DataComponent<T, L, layer::LogicalPath, Ii> for ConnectionIdsWatch
    where
        T: v1::Choices<
                Clock = TestClock,
                Link = TestLink,
                Host: v1::HostChoices<
                    T,
                    DestinationConnectionIds = common::TestDestinationConnectionIds,
                    LocalConnectionIds = common::TestLocalConnectionIds,
                >,
            >,
        for<'v> L: LineageLists<'v, T>,
        for<'v> <L as LineageLists<'v, T>>::LogicalPath: GetAt<ConnectionIdsOf<T>, Ii>,
    {
        fn subscribes(out: &mut EventSubscriptions) {
            out.add::<DestinationConnectionIdsChanged>()
                .add::<LocalConnectionIdsChanged>()
                .add::<NodeStarted<layer::LogicalPath>>()
                .add::<NodeStarted<layer::LinkPath>>();
        }
        fn on_events<'v, B: CallBundle>(
            _: TriggeredEvents<'_>,
            lineage: LineageOf<'v, T, L, layer::LogicalPath>,
            others: &mut OtherNodes<'v, T, L, B>,
            _: Duration,
        ) -> Option<RequestOf<T, L>> {
            let ids = lineage.get::<ConnectionIdsOf<T>, Ii>();
            let local = ids.local_strategy().inner().active().count();
            let offered = others
                .link_path_keys()
                .find_map(|key| match key {
                    layer::NodeKey::LinkPath(_, link) => Some(link.clone()),
                    _ => None,
                })
                .map_or(0, |link| {
                    <common::TestDestinationConnectionIds as DestinationConnectionIdStrategy<
                        LinkId<(), ()>,
                        Duration,
                        common::TestResetTokenRegistrar,
                    >>::offer(ids.destination(), &link)
                    .count()
                });
            note(<T::Side as CommonSide>::ROLE, |noted| {
                noted.local_connection_ids = local;
                noted.offered_connection_ids = offered;
            });
            None
        }
    }

    /// In the established layer: notes that the layer holds the stream set
    /// once it is built, subscribing to the layer built.
    #[derive(Debug)]
    pub struct StreamsWatch;
    impl<T: v1::Choices, L> Build<T, L, layer::Established, ()> for StreamsWatch
    where
        for<'v> L: LineageLists<'v, T>,
    {
        fn build<'v>(
            _: &mut ParentsOf<'v, T, L, layer::Established>,
            _: &mut ArgsOf<T, L, layer::Established>,
        ) -> Self {
            StreamsWatch
        }
    }
    impl<T, L, Is> DataComponent<T, L, layer::Established, (Is,)> for StreamsWatch
    where
        T: v1::Choices<Clock = TestClock>,
        L: LineagePartList<T> + ConnectionErrorsOf,
        v1::send::SendTypes<T, L>: v1::send_planning::HostSendStrategyTypes,
        v1::StreamSetFamilyOf<T>: v1::send_planning::ComponentPublishing<
                v1::send::SendTypes<T, L>,
                v1::streams::send::StreamIntent<SendParametersOf<T>>,
            >,
        for<'v> <L as LineageLists<'v, T>>::Established: GetAt<StreamsOf<T, L>, Is>,
    {
        fn subscribes(out: &mut EventSubscriptions) {
            out.add::<NodeStarted<layer::Established>>();
        }
        fn on_events<'v, B: CallBundle>(
            _: TriggeredEvents<'_>,
            lineage: LineageOf<'v, T, L, layer::Established>,
            _: &mut OtherNodes<'v, T, L, B>,
            _: Duration,
        ) -> Option<RequestOf<T, L>> {
            let _ = lineage.get::<StreamsOf<T, L>, Is>();
            note(<T::Side as CommonSide>::ROLE, |noted| noted.streams = true);
            None
        }
    }

    /// Request a panic in the client's next poll.
    pub fn panic_client() {
        sakuya_test_support::handshake_state::panic_client();
    }

    /// Set the client's link-path role in its next poll.
    pub fn set_client_role(role: fn(Duration) -> LinkPathRole<Duration>) {
        sakuya_test_support::handshake_state::set_client_role(role);
    }

    /// In the link path: gives the client's link path the role
    /// [`set_client_role`] asked for, or panics as [`panic_client`] asked.
    #[derive(Debug)]
    pub struct RoleSetter;
    impl<T: v1::Choices, L> Build<T, L, layer::LinkPath, ()> for RoleSetter
    where
        for<'v> L: LineageLists<'v, T>,
    {
        fn build<'v>(
            _: &mut ParentsOf<'v, T, L, layer::LinkPath>,
            _: &mut ArgsOf<T, L, layer::LinkPath>,
        ) -> Self {
            RoleSetter
        }
    }
    impl<T, L, Ir> DataComponent<T, L, layer::LinkPath, (Ir,)> for RoleSetter
    where
        T: v1::Choices<Clock = TestClock>,
        for<'v> L: LineageLists<'v, T>,
        for<'v> <L as LineageLists<'v, T>>::LinkPath: GetAt<LinkPathRole<Duration>, Ir>,
    {
        const ACTS_BEFORE_CALLS: bool = true;

        fn before_calls<'v, B: CallBundle>(
            mut lineage: LineageOf<'v, T, L, layer::LinkPath>,
            _: &mut OtherNodes<'v, T, L, B>,
            now: Duration,
            waker: &Waker,
        ) -> Option<RequestOf<T, L>> {
            if <T::Side as CommonSide>::ROLE == Role::Client
                && let Some(role) = client_poll(waker)
            {
                *lineage.get_mut::<LinkPathRole<Duration>, Ir>() = role(now);
                lineage.publish(Happened::<LinkPathRoleChanged>::new());
            }
            None
        }
    }

    macro_rules! none {
        ($($lv:ident),*) => {$(
            impl<T: v1::Choices, L, F> LayerShare<T, L, layer::$lv> for Part<F> {
                type Data = List0;
                type Calls = List0;
            }
        )*};
    }
    none!(LinkEntry, Recovery);
    impl<T: v1::Choices, L, F> LayerShare<T, L, layer::LinkPath> for Part<F> {
        type Data = List![RoleSetter];
        type Calls = List0;
    }
    impl<T: v1::Choices, L, F> LayerShare<T, L, layer::Established> for Part<F> {
        type Data = List![StreamsWatch];
        type Calls = List0;
    }
    impl<T: v1::Choices, L, F> LayerShare<T, L, layer::Connection> for Part<F> {
        type Data = List![Watch];
        type Calls = List0;
    }
    impl<T: v1::Choices, L, F> LayerShare<T, L, layer::LogicalPath> for Part<F> {
        type Data = List![SpaceWatch, ConnectionIdsWatch];
        type Calls = List0;
    }
}

// ---- the network ----

/// A datagram of the tests, as it arrived.
pub(crate) type Datagram = ReceivedDatagram<BytesMut, TestLink>;
/// What routing gives a deliverer of the tests.
pub(crate) type Delivery =
    DatagramDelivery<Datagram, (), sakuya_datagram_routing_v1::claim::finish::ReleaseUnclaimed>;
/// The deliverers of the tests' routing domains.
pub(crate) type Target = dyn ErasedDatagramDeliverer<Datagram, ()>;

/// A deliverer that posts to a connection's receiver.
pub(crate) struct Posting(RefCellDatagramDeliveryPoster<Delivery>);
impl DatagramDeliverer<Datagram, ()> for Posting {
    fn deliver(&self, delivery: Delivery) {
        self.0.post(delivery);
    }
}

/// The routing domain of one side: an entry for each of its connection
/// IDs, posting to the receiver of its connection's first logical path.
pub(crate) struct Routing {
    pub(crate) router: DatagramRouter<
        BytesMut,
        TestLink,
        HashMapRouteIndex<Target, (), std::hash::RandomState>,
        ConnectionIdLengths,
        common::TestResetTokenRegistry,
    >,
    pub(crate) reset_tokens: common::TestResetTokenRegistry,
    pub(crate) _registrations:
        Vec<HashMapRouteEntryRegistration<Target, (), std::hash::RandomState>>,
}

impl Routing {
    /// A routing domain for `ids`, and the receiver it posts to.
    pub(crate) fn new(ids: &[ConnectionId]) -> (Self, TestReceiver) {
        let queue = RefCellDatagramDeliveryQueue::new(NonZeroUsize::new(64).expect("not zero"))
            .expect("a capacity a queue can have");
        let index = HashMapRouteIndex::<Target, (), std::hash::RandomState>::new();
        let registrations = ids
            .iter()
            .map(|id| {
                index.register(
                    RouteMatcher::new(
                        MatchAssociation::LocalCid(NonEmptyCid::new(*id).expect("not empty")),
                        PacketForms::ALL,
                        VERSION,
                    ),
                    Arc::new(Posting(queue.poster())) as Arc<Target>,
                )
            })
            .collect();
        let reset_tokens = common::TestResetTokenRegistry::new();
        let router = DatagramRouter::new(
            index,
            ConnectionIdLengths::new([ConnectionIdLength::new(8).expect("a length")]),
        )
        .with_stateless_reset(reset_tokens.clone());
        (
            Self {
                router,
                reset_tokens,
                _registrations: registrations,
            },
            queue,
        )
    }

    /// Route `payload`, arrived over `link` now.
    pub(crate) fn deliver(&self, payload: Bytes, link: &LinkId<(), ()>) {
        self.router.route(arrived(payload, link));
    }
}

pub(crate) fn arrived(payload: Bytes, link: &LinkId<(), ()>) -> Datagram {
    ReceivedDatagram::new(
        BytesMut::from(&payload[..]),
        ArrivalFacts::new(TestLink(link.clone()), now(), None),
    )
}

pub(crate) fn link() -> LinkId<(), ()> {
    LinkId::new::<()>((), (), &BindingId::new())
}

/// The capacities of the CRYPTO data a server receives: the least the
/// default message limits allow.
pub(crate) fn server_capacities() -> CryptoReceiveCapacities {
    CryptoReceiveCapacities::server(MessageLimits::default(), false, 16 * 1024 + 4, 4096)
        .expect("the least capacities the limits allow")
}

/// The capacities of the CRYPTO data a client receives.
pub(crate) fn client_capacities() -> CryptoReceiveCapacities {
    CryptoReceiveCapacities::client(
        MessageLimits::default(),
        16 * 1024 + 4,
        64 * 1024 + 4,
        16 * 1024 + 4,
    )
    .expect("the least capacities the limits allow")
}

/// A connection of the parts `Parts` in scope, of the choices `$t`, whose
/// first link path is over `$link`: version 1's facts `$args`, nothing for
/// the watch, and `$rest` for the parts after it.
macro_rules! connection {
    ($t:ty, $args:expr, $link:expr, [$($before:expr),*] [$($after:expr),*]) => {
        <$t as sakuya_connection::composition::Composition<$t, Parts>>::connection(
            TestClock,
            sakuya_wire::parts::list![$($before,)* $args $(, $after)*],
            LogicalPathArgs { path: PATH },
            LinkPathArgs {
                path: PATH,
                link: TestLink($link),
                role: LinkPathRole::Active,
                peer_switched_local_id: false,
            },
        )
        .0
    };
}

/// A connection made later (`Later`): until it is, it lends nothing and
/// is not driven, as a handle taken before it was made sees it.
pub(crate) struct Later<D>(pub(crate) Option<D>);

impl<T, L, D> LendNode<T, L> for Later<D>
where
    T: ConnectionChoices,
    L: PartList<T>,
    for<'v> L: LineageLists<'v, T>,
    D: LendNode<T, L>,
{
    fn lend<Lv: LendableLayer, R>(
        &mut self,
        at: Lv::At<T, L>,
        op: impl for<'v> FnOnce(LineageOf<'v, T, L, Lv>, InstantOf<T>) -> (R, Option<RequestOf<T, L>>),
    ) -> Result<R, NotLent<'_, RemainsOf<T, L>>> {
        match &mut self.0 {
            Some(connection) => connection.lend::<Lv, R>(at, op),
            None => Err(NotLent::Absent),
        }
    }
}

impl<D: Future<Output = ()> + Unpin> Future for Later<D> {
    type Output = ();
    fn poll(self: core::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        match &mut self.get_mut().0 {
            Some(connection) => core::pin::Pin::new(connection).poll(cx),
            None => Poll::Pending,
        }
    }
}

impl<D: DrivenFromOutside> DrivenFromOutside for Later<D> {
    fn driving_dropped(&mut self) {
        if let Some(connection) = &mut self.0 {
            connection.driving_dropped();
        }
    }
}

/// Whether `datagram` starts with an Initial packet.
pub(crate) fn starts_with_initial(datagram: &[u8]) -> bool {
    datagram
        .first()
        .is_some_and(|&byte| byte & 0x80 != 0 && (byte >> 4) & 0b11 == 0)
}

/// Version 1's server arguments for a test of the driver shares.
#[allow(unused_macros, reason = "some targets use only the handshake harness")]
macro_rules! server_driver_args {
    ($parts:ty; first_flight via $client:path) => {{
        use sakuya_connection::v1::first_flight::{FirstFlightReadState, read_first_flight};

        common::reset_links();
        advance_to(ms(0));
        let clock = tls_clock();
        let client_dcid = cid(&CLIENT_DCID);
        let (client_routing, client_receiver) = Routing::new(&[client_dcid]);
        let client_args = args(
            HandshakeStart::new(client_engine(&clock, 1), MessageLimits::default()),
            ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry, ()),
            AddressValidation::Validated,
            client_capacities(),
            FirstFlight::Datagrams(Vec::new()),
            client_receiver,
            &client_routing,
            first_local(&CLIENT_CID, 0xc1),
        );
        let mut client = $client(client_args, link());
        assert!(Outer::new().poll(&mut client).is_pending());
        let sent = common::take_sent();
        assert!(!sent.is_empty(), "the client sends its first flight");

        let server_link = link();
        let (routing, mut receiver) = Routing::new(&[client_dcid, cid(&SERVER_CID)]);
        let limits = MessageLimits::default();
        let mut read = FirstFlightReadState::<ServerChoices>::new(
            &RingBackend,
            &client_dcid,
            &server_capacities(),
            MaxAckRanges::DEFAULT,
            16,
        );
        let datagrams = sent
            .into_iter()
            .map(|(_, payload)| arrived(payload, &server_link));
        assert!(matches!(
            poll_now(read_first_flight::<ServerChoices, $parts, _, _, _, _>(
                &mut read,
                datagrams,
                &mut receiver,
                limits,
            )),
            Poll::Ready(Ok(()))
        ));
        args::<ServerChoices, $parts>(
            HandshakeStart::new(server_engine(&clock), limits),
            v1::new_token::ServerOnlyStart::new(common::TestNewTokenIssuer),
            AddressValidation::NotValidated,
            server_capacities(),
            FirstFlight::Read(read),
            receiver,
            &routing,
            first_local(&SERVER_CID, 0x5e),
        )
    }};
    ($parts:ty) => {{
        let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
        args::<ServerChoices, $parts>(
            HandshakeStart::new(server_engine(&tls_clock()), MessageLimits::default()),
            v1::new_token::ServerOnlyStart::new(common::TestNewTokenIssuer),
            AddressValidation::NotValidated,
            server_capacities(),
            FirstFlight::Datagrams(Vec::new()),
            receiver,
            &routing,
            first_local(&SERVER_CID, 0x5e),
        )
    }};
}

macro_rules! handshake_args {
    () => {
/// Version 1's facts for a connection of the choices `T`.
#[allow(clippy::too_many_arguments)]
fn args<T, P: sakuya_connection::share::LogicalPathKeys>(
    handshake: HandshakeStart<<T::Side as Side>::Tls>,
    side: <T::Side as Side>::Start,
    validation: AddressValidation,
    crypto_receive: CryptoReceiveCapacities,
    first_flight: FirstFlight<T>,
    receiver: TestReceiver,
    routing: &Routing,
    first_local_connection_id: FirstLocalConnectionId,
) -> v1::ConnectionArgs<T, P>
where
    T: v1::Choices<
            Crypto = RingBackend,
            Link = TestLink,
            Receiver = TestReceiver,
            ResetTokenRegistry = common::TestResetTokenRegistry,
            ConnectionIdIssuer = common::TestConnectionIdIssuer,
            Host: v1::HostChoices<
                T,
                DestinationConnectionIds = common::TestDestinationConnectionIds,
                ImmediateClosePolicy = common::TestImmediateClosePolicy,
                ResumedParametersPolicy = v1::parameters::UseConfiguredParameters,
                ApplicationError = common::AppClose,
            >,
        >,
    v1::recovery::RecoveryConfigOf<T, P>: Default,
{
    let mut parameters = TransportParameters::<Vec<u8>>::new();
    parameters.set(MaxIdleTimeout::new(VarInt::from_u32(30_000)));
    // each side lets the other open a few bidirectional streams and send
    // a little on them
    parameters.set(InitialMaxData::new(VarInt::from_u32(65_536)));
    parameters.set(InitialMaxStreamDataBidiLocal::new(VarInt::from_u32(16_384)));
    parameters.set(InitialMaxStreamDataBidiRemote::new(VarInt::from_u32(
        16_384,
    )));
    parameters.set(InitialMaxStreamsBidi::new(
        StreamCount::new(4).expect("a stream count"),
    ));
    // each side takes as many of the other's connection IDs as sakuya's
    // local connection ID strategy keeps issued
    parameters.set(
        ActiveConnectionIdLimit::new(VarInt::from_u32(4)).expect("at least 2"),
    );
    v1::ConnectionArgs {
        common: v1::common_args::CommonConnectionArgs {
            client_dcid: cid(&CLIENT_DCID),
            original_destination_connection_id: None,
            anti_amplification: AntiAmplificationFactor::new(3).expect("3 is a factor"),
            transport_parameters: parameters.known,
            first_link: LinkFacts { validation },
            resumed_parameters_policy: v1::parameters::UseConfiguredParameters,
            close_request: CloseRequestCell::new(),
            stream_set: Default::default(),
            events: Default::default(),
        },
        state: v1::state_args::StateConnectionArgs {
            crypto: RingBackend,
            // the recommended values for timers that fire to the millisecond
        recovery: Default::default(),
            loss_thresholds: LossThresholds::recommended(ms(1))
            .expect("the test clock's timers fire to the millisecond"),
            max_ack_ranges: MaxAckRanges::DEFAULT,
            key_update: Default::default(),
            crypto_receive,
            destination_connection_ids:
            sakuya_connection::connection_id::sequence_map::SequenceMapDestinationConnectionIdStrategyConfig::new(8),
            reset_token_registry: routing.reset_tokens.clone(),
            local_connection_id_issuer: common::local_connection_id_issuer(&first_local_connection_id),
            first_local_connection_id,
        },
        handshake,
        side,
        first_flight,
        initial_receiver: InitialPathReceiver::new(receiver),
        max_datagrams_per_poll: NonZeroUsize::new(16).expect("not zero"),
        max_held_inputs: 16,
        max_datagrams_per_send: NonZeroUsize::new(16).expect("not zero"),
        immediate_close_policy: common::TestImmediateClosePolicy,
    }
}

    };
}

/// The harness of the runs for the parts `Parts` in scope: version 1's
/// facts ([`args`]), what a run left ([`Run`]) and the run of a handshake
/// ([`handshake`]); `$server` and `$client` are what each side's parts
/// after version 1 are given, in the order of `Parts`.
macro_rules! harness {
    (server: [$($server:expr),*], client: [$($client:expr),*]) => {
        harness!(server: [] [$($server),*], client: [] [$($client),*]);
    };
    (
        server: [$($server_before:expr),*] [$($server:expr),*],
        client: [$($client_before:expr),*] [$($client:expr),*]
    ) => {
        harness!(@client [$($client_before),*] [$($client),*]);
        harness!(@run [$($server_before),*] [$($server),*]);
    };
    (shared_client; server: [$($server:expr),*]) => {
        harness!(@run [] [$($server),*]);
    };
    (@client [$($client_before:expr),*] [$($client:expr),*]) => {
/// The client's connection of these parts.
type ClientConnection = impl DrivenFromOutside + LendNode<ClientChoices, Parts> + 'static;

/// The client's connection made with `args`, over `link`.
#[define_opaque(ClientConnection)]
fn client_connection(
    args: v1::ConnectionArgs<ClientChoices, Parts>,
    link: LinkId<(), ()>,
) -> ClientConnection {
    connection!(ClientChoices, args, link, [$($client_before),*] [$($client),*])
}
    };
    (@run [$($server_before:expr),*] [$($server:expr),*]) => {
handshake_args!();

/// The server's connection of these parts.
type ServerConnection = impl DrivenFromOutside + LendNode<ServerChoices, Parts> + 'static;

/// The server's connection made with `args`, over `link`.
#[define_opaque(ServerConnection)]
fn server_connection(
    args: v1::ConnectionArgs<ServerChoices, Parts>,
    link: LinkId<(), ()>,
) -> ServerConnection {
    connection!(ServerChoices, args, link, [$($server_before),*] [$($server),*])
}

/// What a run of a handshake left.
struct Run {
    /// The datagrams the client sent, in order.
    client_sent: Vec<Bytes>,
    /// The datagrams the server sent, in order, each with when it was
    /// sent and whether the link lost it.
    #[allow(dead_code, reason = "not every harness's tests look at them")]
    server_sent: Vec<(Duration, Bytes, bool)>,
    /// Whether the server's connection ended.
    server_ended: bool,
    /// Whether the client's connection ended.
    client_ended: bool,
    /// Whether a poll of the client's connection panicked; the harness
    /// caught the panic, dropped the driver and polled it no more.
    #[allow(dead_code, reason = "not every harness's tests make it panic")]
    client_panicked: bool,
    /// How many times the drivers' waker was woken, as of the last time
    /// the test was asked whether it is done.
    #[allow(dead_code, reason = "only the measurements read it")]
    driver_wakes: usize,
    /// The client's connection handle.
    client_handle: ConnectionHandle<ClientChoices, Parts, Rc<RefCell<ClientConnection>>>,
    /// The server's connection handle.
    server_handle: ConnectionHandle<ServerChoices, Parts, Rc<RefCell<Later<ServerConnection>>>>,
    /// The client's link.
    #[allow(dead_code, reason = "not every harness's tests end the link")]
    client_link: LinkId<(), ()>,
}

/// Run a client of the engine `client` against a server until `done` says
/// so, or for at most 3 s of the tests' clock; `done` is called once every
/// millisecond, after the datagrams of that millisecond went across, and
/// may act on the connections' handles.
fn handshake(
    client: ClientEngine,
    clock: &Arc<ManualClock<TlsSynchronization>>,
    mut done: impl FnMut(&Run) -> bool,
) -> Run {
    use sakuya_test_support::handshake_state::{
        CLIENT_DATAGRAMS_LOST, CLIENT_DATAGRAMS_LOST_AT, CLIENT_TOKEN, FIRST_FLIGHT_DELAY_MS,
        NOTED, Noted, SERVER_ADDRESS_VALIDATED, SERVER_DATAGRAMS_LOST, SERVER_READS_FIRST,
    };

    NOTED.with(|n| *n.borrow_mut() = [Noted::default(), Noted::default()]);
    common::events::reset();
    common::reset_links();
    advance_to(ms(0));
    let (client_link, server_link) = (link(), link());
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let client_args = args::<ClientChoices, Parts>(
        HandshakeStart::new(client, MessageLimits::default()),
        ClientOnlyStart::new(
            CLIENT_TOKEN.with(|token| token.take()),
            common::TestTokenSink,
            ContinueOnRetry,
            (),
        ),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        client_receiver,
        &client_routing,
        first_local(&CLIENT_CID, 0xc1),
    );
    let client_shared = Rc::new(RefCell::new(client_connection(client_args, client_link.clone())));
    let client_handle = ConnectionHandle::new(client_shared.clone());
    let mut client = Some(SharedConnectionDriver::new(client_shared));
    let outer = Outer::new();
    assert!(outer.poll(client.as_mut().expect("made")).is_pending());
    let first: Vec<Bytes> = common::take_sent()
        .into_iter()
        .map(|(_, datagram)| datagram)
        .collect();
    assert!(!first.is_empty(), "the client sends its first flight");
    let first_sent = first.clone();
    // the server's connection is made once its first datagrams arrive: the
    // first flight, or, when the link loses it, what the client sends
    // later
    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let server_args = args::<ServerChoices, Parts>(
        HandshakeStart::new(server_engine(clock), MessageLimits::default()),
        v1::new_token::ServerOnlyStart::new(common::TestNewTokenIssuer),
        if SERVER_ADDRESS_VALIDATED.with(Cell::get) {
            AddressValidation::Validated
        } else {
            AddressValidation::NotValidated
        },
        server_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        server_receiver,
        &server_routing,
        first_local(&SERVER_CID, 0x5e),
    );
    // the server's handle is there before its connection, as the
    // application's would be: it answers once the connection is made
    let server_shared = Rc::new(RefCell::new(Later(None)));
    let server_handle = ConnectionHandle::new(server_shared.clone());
    let mut server_args = Some(server_args);
    let mut server = None;
    // the datagrams that arrive before the server's connection is made
    let mut waiting: Vec<Bytes> = Vec::new();
    let lose = |datagram: Bytes, waiting: &mut Vec<Bytes>| {
        let lost = CLIENT_DATAGRAMS_LOST.with(|lost| {
            let loses = lost.get() > 0;
            lost.set(lost.get().saturating_sub(1));
            loses
        });
        if !lost {
            waiting.push(datagram);
        }
    };
    let lost_at = |index: usize| CLIENT_DATAGRAMS_LOST_AT.with(|at| at.borrow().contains(&index));
    for (index, datagram) in first.into_iter().enumerate() {
        if !lost_at(index) {
            lose(datagram, &mut waiting);
        }
    }
    let mut run = Run {
        client_sent: first_sent,
        server_sent: Vec::new(),
        server_ended: false,
        client_ended: false,
        client_panicked: false,
        driver_wakes: 0,
        client_handle,
        server_handle,
        client_link: client_link.clone(),
    };
    for millis in 0..3000 {
        advance_to(ms(millis));
        loop {
            let mut moved = false;
            if server.is_none()
                && !waiting.is_empty()
                && now() >= ms(FIRST_FLIGHT_DELAY_MS.with(Cell::get))
            {
                let mut args = server_args.take().expect("made once");
                let datagrams = waiting
                    .drain(..)
                    .map(|datagram| arrived(datagram, &server_link));
                args.first_flight = if SERVER_READS_FIRST.with(Cell::get) {
                    let mut state = v1::first_flight::FirstFlightReadState::<ServerChoices>::new(
                        &RingBackend,
                        &cid(&CLIENT_DCID),
                        &server_capacities(),
                        MaxAckRanges::DEFAULT,
                        16,
                    );
                    // the first flight holds the whole ClientHello: the
                    // reading takes nothing from its receiver
                    let (_, mut receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
                    let read = poll_now(v1::first_flight::read_first_flight::<
                        ServerChoices,
                        Parts,
                        _,
                        _,
                        _,
                        _,
                    >(
                        &mut state,
                        datagrams,
                        &mut receiver,
                        MessageLimits::default(),
                    ));
                    assert!(matches!(read, Poll::Ready(Ok(()))), "the first flight was read");
                    FirstFlight::Read(state)
                } else {
                    FirstFlight::Datagrams(datagrams.collect())
                };
                server_shared.borrow_mut().0 = Some(server_connection(args, server_link.clone()));
                server = Some(SharedConnectionDriver::new(server_shared.clone()));
            }
            if !run.server_ended
                && let Some(server) = &mut server
            {
                run.server_ended = outer.poll(server).is_ready();
            }
            for (_, datagram) in common::take_sent() {
                moved = true;
                let lost = SERVER_DATAGRAMS_LOST.with(|lost| {
                    let loses = lost.get() > 0;
                    lost.set(lost.get().saturating_sub(1));
                    loses
                });
                run.server_sent.push((now(), datagram.clone(), lost));
                if !lost {
                    client_routing.deliver(datagram, &client_link);
                }
            }
            if !run.client_ended
                && !run.client_panicked
                && let Some(driver) = &mut client
            {
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| outer.poll(driver))) {
                    Ok(polled) => run.client_ended = polled.is_ready(),
                    Err(_) => {
                        // the host caught the panic; it drops the driver
                        run.client_panicked = true;
                        client = None;
                    }
                }
            }
            for (_, datagram) in common::take_sent() {
                moved = true;
                let index = run.client_sent.len();
                run.client_sent.push(datagram.clone());
                if lost_at(index) {
                    continue;
                }
                if server.is_some() {
                    server_routing.deliver(datagram, &server_link);
                } else {
                    lose(datagram, &mut waiting);
                }
            }
            if !moved {
                break;
            }
        }
        run.driver_wakes = outer.wakes();
        if done(&run) {
            break;
        }
    }
    run
}

    };
}

pub(crate) fn tls_clock() -> Arc<ManualClock<TlsSynchronization>> {
    Arc::new(ManualClock::new(tls_now()))
}

/// The output of `future` if it is ready on its first poll.
pub(crate) fn poll_now<F: Future>(future: F) -> Poll<F::Output> {
    pin!(future).poll(&mut Context::from_waker(Waker::noop()))
}

/// A waker that counts how often it was woken.
#[derive(Default)]
pub(crate) struct Wakes(std::sync::atomic::AtomicUsize);

impl std::task::Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// A future kept across the harness's calls, polled with a waker of its
/// own that counts its wakes.
pub(crate) struct Waiting<F: Future> {
    pub(crate) future: core::pin::Pin<Box<F>>,
    pub(crate) wakes: Arc<Wakes>,
}

impl<F: Future> Waiting<F> {
    pub(crate) fn new(future: F) -> Self {
        Self {
            future: Box::pin(future),
            wakes: Arc::default(),
        }
    }

    pub(crate) fn poll(&mut self) -> Poll<F::Output> {
        let waker = Waker::from(Arc::clone(&self.wakes));
        self.future.as_mut().poll(&mut Context::from_waker(&waker))
    }

    /// How often its waker was woken.
    pub(crate) fn wakes(&self) -> usize {
        self.wakes.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Whether `end` is the end of a layer whose driver panicked.
pub(crate) fn panicked<C>(end: &LayerEnd<C>) -> bool {
    matches!(
        end,
        LayerEnd::ConnectionClosed(CloseReason::Aborted(AbortCause::Panicked))
    )
}
