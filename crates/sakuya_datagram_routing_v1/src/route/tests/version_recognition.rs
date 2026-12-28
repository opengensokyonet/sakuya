//! Multi-version recognition and compatible version-family route matching.

use std::num::NonZeroUsize;
use std::sync::Arc;

use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
use sakuya_wire::version::Version;
use sakuya_wire_v1::connection_id::ConnectionId;
use sakuya_wire_v1::header::{
    FIXED_BIT, LongHeaderVersion, LongPacketHeader, LongPacketType, RETRY_INTEGRITY_TAG_LEN, V1,
    VERSION as V1_VERSION, VersionRecognizer,
    codec::{write_long_packet_header, write_retry_packet_without_tag_for},
};
use sakuya_wire_v1::packet_number::PacketNumberLength;

use super::support::{
    Factory, Index, Judging, Local, Recorder, Target, VersionProbe, cid, datagram, lengths, link,
    local_end, nonempty, other_version,
};
use crate::claim::erased::ErasedDatagramDeliverer;
use crate::claim::queue::RefCellItemQueue;
use crate::route::acceptance::InitialAcceptance;
use crate::route::association::{MatchAssociation, PacketForms, RouteMatcher};
use crate::route::index::{HashMapRouteIndex, RouteIndex};
use crate::route::interpretation::FirstPacketInterpretation;
use crate::route::recognizer::ConnectionIdLengths;
use crate::route::router::DatagramRouter;

const V2_VERSION: Version = Version::new(0x6b33_43cf);
const V3_UNLISTED: Version = Version::new(0x0000_0003);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TestFamilyVersion {
    V1,
    V2,
}

impl LongHeaderVersion for TestFamilyVersion {
    fn version(self) -> Version {
        match self {
            Self::V1 => V1_VERSION,
            Self::V2 => V2_VERSION,
        }
    }

    fn encode_long_packet_type(self, packet_type: LongPacketType) -> u8 {
        match self {
            Self::V1 => V1.encode_long_packet_type(packet_type),
            Self::V2 => match packet_type {
                LongPacketType::Retry => 0b00,
                LongPacketType::Initial => 0b01,
                LongPacketType::ZeroRtt => 0b10,
                LongPacketType::Handshake => 0b11,
            },
        }
    }

    fn decode_long_packet_type(self, type_bits: u8) -> LongPacketType {
        match self {
            Self::V1 => V1.decode_long_packet_type(type_bits),
            Self::V2 => match type_bits & 0b11 {
                0b00 => LongPacketType::Retry,
                0b01 => LongPacketType::Initial,
                0b10 => LongPacketType::ZeroRtt,
                _ => LongPacketType::Handshake,
            },
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct TestV1OrV2Recognizer;

impl VersionRecognizer for TestV1OrV2Recognizer {
    type Version = TestFamilyVersion;

    fn recognize(&self, version: Version) -> Option<Self::Version> {
        match version {
            v if v == V1_VERSION => Some(TestFamilyVersion::V1),
            v if v == V2_VERSION => Some(TestFamilyVersion::V2),
            _ => None,
        }
    }
}

fn build_long_packet(
    version: TestFamilyVersion,
    packet_type: LongPacketType,
    dcid: &[u8],
    scid: &[u8],
    payload_len: usize,
) -> Vec<u8> {
    let dcid = ConnectionId::new(dcid).unwrap();
    let scid = ConnectionId::new(scid).unwrap();
    let mut out = Vec::new();
    if packet_type == LongPacketType::Retry {
        write_retry_packet_without_tag_for(&mut out, version, 0, dcid, scid, b"retry-tok");
        out.extend_from_slice(&[0xaa; RETRY_INTEGRITY_TAG_LEN]);
        return out;
    }
    let len = VarIntField::new(
        VarInt::try_from(u64::try_from(payload_len).unwrap()).unwrap(),
        VarIntWidth::Two,
    )
    .unwrap();
    let header = match packet_type {
        LongPacketType::Initial => LongPacketHeader::initial_for(
            version,
            dcid,
            scid,
            VarIntWidth::One,
            Default::default(),
            PacketNumberLength::Two,
            len,
        )
        .unwrap(),
        LongPacketType::ZeroRtt => {
            LongPacketHeader::zero_rtt_for(version, dcid, scid, PacketNumberLength::Two, len)
        }
        LongPacketType::Handshake => {
            LongPacketHeader::handshake_for(version, dcid, scid, PacketNumberLength::Two, len)
        }
        LongPacketType::Retry => unreachable!(),
    };
    write_long_packet_header(&mut out, header);
    out.resize(out.len() + payload_len, 0x55);
    out
}

#[test]
fn route_matcher_for_versions_deduplicates_and_filters_family() {
    let assoc = MatchAssociation::<Local>::LocalCid(nonempty(&cid(1)));
    let matcher = RouteMatcher::for_versions(
        assoc.clone(),
        PacketForms::ALL,
        [V1_VERSION, V2_VERSION, V1_VERSION],
    );
    assert_eq!(matcher.versions(), &[V1_VERSION, V2_VERSION]);
    assert_eq!(matcher.version(), V1_VERSION);
    assert!(matcher.matches_version(V1_VERSION));
    assert!(matcher.matches_version(V2_VERSION));
    assert!(!matcher.matches_version(V3_UNLISTED));

    assert!(matcher.applies(&FirstPacketInterpretation::Long {
        fixed_bit: true,
        version: V1_VERSION,
        packet_type: LongPacketType::Initial,
    }));
    assert!(matcher.applies(&FirstPacketInterpretation::Long {
        fixed_bit: true,
        version: V2_VERSION,
        packet_type: LongPacketType::Handshake,
    }));
    assert!(!matcher.applies(&FirstPacketInterpretation::Long {
        fixed_bit: true,
        version: V3_UNLISTED,
        packet_type: LongPacketType::Initial,
    }));
    assert!(matcher.applies(&FirstPacketInterpretation::VersionNegotiation));

    let empty = RouteMatcher::for_versions(assoc, PacketForms::ALL, []);
    assert!(empty.versions().is_empty());
    assert_eq!(empty.version(), Version::NEGOTIATION);
    assert!(!empty.matches_version(V1_VERSION));
    assert!(!empty.applies(&FirstPacketInterpretation::Long {
        fixed_bit: true,
        version: V1_VERSION,
        packet_type: LongPacketType::Initial,
    }));
    assert!(empty.applies(&FirstPacketInterpretation::VersionNegotiation));
}

#[test]
fn router_with_recognizer_decodes_all_v2_long_packet_types() {
    let index = Index::new();
    let reflow = RefCellItemQueue::new(NonZeroUsize::new(16).unwrap()).unwrap();
    let factory = Factory::new();
    let versions = VersionProbe::default();
    let router =
        DatagramRouter::with_recognizer(index.clone(), lengths(&[8]), TestV1OrV2Recognizer)
            .with_version_service(versions.clone())
            .with_initial_acceptance(InitialAcceptance::new(
                factory.clone(),
                Arc::new(reflow.poster()),
            ));

    let end = local_end();
    let arrival = link(&end);
    let local_rec = Recorder::new(1, Judging::Accept);
    let initial_rec = Recorder::new(2, Judging::Accept);
    let _local_reg = index.register(
        RouteMatcher::for_versions(
            MatchAssociation::LocalCid(nonempty(&cid(1))),
            PacketForms::ALL,
            [V1_VERSION, V2_VERSION],
        ),
        Arc::clone(&local_rec) as Arc<Target>,
    );
    let _initial_reg = index.register(
        RouteMatcher::for_versions(
            MatchAssociation::InitialDcid(nonempty(&cid(2))),
            PacketForms::ALL,
            [V1_VERSION, V2_VERSION],
        ),
        Arc::clone(&initial_rec) as Arc<Target>,
    );

    // V2 type bits (RFC 9369 §3.2):
    // Initial = 0b01, ZeroRtt = 0b10, Handshake = 0b11, Retry = 0b00.
    let v2_initial = build_long_packet(
        TestFamilyVersion::V2,
        LongPacketType::Initial,
        &cid(2),
        &cid(9),
        1200,
    );
    assert_eq!((v2_initial[0] >> 4) & 0b11, 0b01);
    assert_ne!(v2_initial[0] & FIXED_BIT, 0);

    let v2_zero_rtt = build_long_packet(
        TestFamilyVersion::V2,
        LongPacketType::ZeroRtt,
        &cid(2),
        &cid(9),
        40,
    );
    assert_eq!((v2_zero_rtt[0] >> 4) & 0b11, 0b10);

    let v2_handshake = build_long_packet(
        TestFamilyVersion::V2,
        LongPacketType::Handshake,
        &cid(1),
        &cid(9),
        40,
    );
    assert_eq!((v2_handshake[0] >> 4) & 0b11, 0b11);

    let v2_retry = build_long_packet(
        TestFamilyVersion::V2,
        LongPacketType::Retry,
        &cid(1),
        &cid(9),
        0,
    );
    assert_eq!((v2_retry[0] >> 4) & 0b11, 0b00);

    for payload in [v2_initial, v2_zero_rtt] {
        let d = datagram(payload, &arrival);
        router.route(super::support::lent(&d));
    }
    for payload in [v2_handshake, v2_retry] {
        let d = datagram(payload, &arrival);
        router.route(super::support::lent(&d));
    }

    assert_eq!(
        initial_rec.interpretations(),
        [
            FirstPacketInterpretation::Long {
                fixed_bit: true,
                version: V2_VERSION,
                packet_type: LongPacketType::Initial,
            },
            FirstPacketInterpretation::Long {
                fixed_bit: true,
                version: V2_VERSION,
                packet_type: LongPacketType::ZeroRtt,
            },
        ]
    );
    assert_eq!(
        local_rec.interpretations(),
        [
            FirstPacketInterpretation::Long {
                fixed_bit: true,
                version: V2_VERSION,
                packet_type: LongPacketType::Handshake,
            },
            FirstPacketInterpretation::Long {
                fixed_bit: true,
                version: V2_VERSION,
                packet_type: LongPacketType::Retry,
            },
        ]
    );

    // Retry under InitialDcid is not looked up (only LocalCid), confirming
    // V2 0b00 is classified as Retry rather than V1 Initial.
    let v2_retry_to_initial = build_long_packet(
        TestFamilyVersion::V2,
        LongPacketType::Retry,
        &cid(2),
        &cid(9),
        0,
    );
    let d = datagram(v2_retry_to_initial, &arrival);
    router.route(super::support::lent(&d));
    assert_eq!(initial_rec.delivery_count(), 2);

    // Unrecognized version enters Classification::Unsupported.
    let unknown = other_version(V3_UNLISTED, &cid(1));
    let d = datagram(unknown, &arrival);
    router.route(super::support::lent(&d));
    assert_eq!(*versions.0.lock().unwrap(), [V3_UNLISTED]);
}

#[test]
fn compatible_family_matcher_routes_v1_and_v2_and_rejects_unlisted_version() {
    type NoHandoffTarget =
        dyn ErasedDatagramDeliverer<super::support::Datagram, super::support::TestLink>;
    type NoHandoffIndex = HashMapRouteIndex<NoHandoffTarget, Local, std::hash::RandomState>;

    let index = NoHandoffIndex::new();
    let versions = VersionProbe::default();
    let router: DatagramRouter<
        Vec<u8>,
        super::support::TestLink,
        NoHandoffIndex,
        ConnectionIdLengths,
        (),
        VersionProbe,
        (),
        (),
        TestV1OrV2Recognizer,
    > = DatagramRouter::with_recognizer(index.clone(), lengths(&[8]), TestV1OrV2Recognizer)
        .with_version_service(versions.clone());

    let end = local_end();
    let arrival = link(&end);
    let v1_only = Arc::new(NoHandoffRecorder::new(Judging::Reject));
    let family = Arc::new(NoHandoffRecorder::new(Judging::Accept));

    let _reg_v1 = index.register(
        RouteMatcher::new(
            MatchAssociation::LocalCid(nonempty(&cid(1))),
            PacketForms::ALL,
            V1_VERSION,
        ),
        Arc::clone(&v1_only) as Arc<NoHandoffTarget>,
    );
    let _reg_family = index.register(
        RouteMatcher::for_versions(
            MatchAssociation::LocalCid(nonempty(&cid(1))),
            PacketForms::ALL,
            [V1_VERSION, V2_VERSION],
        ),
        Arc::clone(&family) as Arc<NoHandoffTarget>,
    );

    let v1_hs = build_long_packet(
        TestFamilyVersion::V1,
        LongPacketType::Handshake,
        &cid(1),
        &cid(9),
        40,
    );
    let v2_hs = build_long_packet(
        TestFamilyVersion::V2,
        LongPacketType::Handshake,
        &cid(1),
        &cid(9),
        40,
    );
    let unlisted = other_version(Version::new(0x1a2a_3a4a), &cid(1));

    for payload in [v1_hs, v2_hs, unlisted] {
        let d = datagram(payload, &arrival);
        router.route(super::support::lent(&d));
    }

    assert_eq!(
        *v1_only.seen.lock().unwrap(),
        [FirstPacketInterpretation::Long {
            fixed_bit: true,
            version: V1_VERSION,
            packet_type: LongPacketType::Handshake,
        }]
    );
    assert_eq!(
        *family.seen.lock().unwrap(),
        [
            FirstPacketInterpretation::Long {
                fixed_bit: true,
                version: V1_VERSION,
                packet_type: LongPacketType::Handshake,
            },
            FirstPacketInterpretation::Long {
                fixed_bit: true,
                version: V2_VERSION,
                packet_type: LongPacketType::Handshake,
            },
        ]
    );
    assert_eq!(*versions.0.lock().unwrap(), [Version::new(0x1a2a_3a4a)]);
}

struct NoHandoffRecorder {
    judging: Judging,
    seen: std::sync::Mutex<Vec<FirstPacketInterpretation>>,
}

impl NoHandoffRecorder {
    fn new(judging: Judging) -> Self {
        Self {
            judging,
            seen: std::sync::Mutex::new(Vec::new()),
        }
    }
}

impl crate::claim::deliverer::DatagramDeliverer<super::support::Datagram, super::support::TestLink>
    for NoHandoffRecorder
{
    type Handoff = crate::claim::finish::ReleaseUnclaimed;

    fn deliver(
        &self,
        _datagram: &sakuya_link::ReceivedDatagram<&[u8], super::support::TestLink>,
        candidate: crate::claim::candidate::DatagramClaimCandidate<
            super::support::Datagram,
            Local,
            Self::Handoff,
        >,
    ) {
        self.seen
            .lock()
            .unwrap()
            .push(candidate.route_match().interpretation());
        match self.judging {
            Judging::Accept => candidate.claim(),
            Judging::Reject => drop(candidate),
        }
    }
}
