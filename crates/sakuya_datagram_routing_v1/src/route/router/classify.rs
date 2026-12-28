use sakuya_link::LinkId;
use sakuya_wire::header::{
    HeaderForm,
    codec::{read_long_header, read_short_header, read_version_negotiation},
};
use sakuya_wire::version::Version;
use sakuya_wire_v1::connection_id::{ConnectionId, NonEmptyCid};
use sakuya_wire_v1::header::codec::read_long_packet_for;
use sakuya_wire_v1::header::{FIXED_BIT, LongPacketType, VersionRecognizer};
use smallvec::SmallVec;

use super::super::index::Lookup;
use super::super::interpretation::{FirstPacketInterpretation, RecognizedInitial};
use super::super::recognizer::ConnectionIdRecognizer;

/// The lookups a first packet calls for.
pub(super) type Queries<Local> = SmallVec<[(Lookup<Local>, FirstPacketInterpretation); 4]>;

pub(super) enum Classification<Local> {
    /// The fields needed for lookup cannot be read safely, or the first
    /// packet is not a valid packet of the version it reads as.
    Release,
    /// A long header of an unsupported, non-zero version.
    Unsupported(Version),
    /// Look these up.
    Route(Queries<Local>),
    /// A short header: look these up; `nonempty_dcid` when an interpretation
    /// reads a non-empty destination connection ID.
    RouteShort {
        queries: Queries<Local>,
        fixed_bit: bool,
        nonempty_dcid: bool,
    },
    /// A supported Initial or 0-RTT first packet: look these up, and keep
    /// what was recognized.
    RouteInitial {
        queries: Queries<Local>,
        initial: RecognizedInitial<Local>,
    },
}

pub(super) fn classify<Local: Clone, Peer, R: VersionRecognizer>(
    bytes: &[u8],
    link: &LinkId<Local, Peer>,
    recognizer: &impl ConnectionIdRecognizer<Local, Peer>,
    version_recognizer: &R,
    dual: bool,
    admit: bool,
) -> Classification<Local> {
    let Some(&first) = bytes.first() else {
        return Classification::Release;
    };
    let local = &link.local;
    let by_dcid = |dcid: ConnectionId, interpretation, with_initial: bool| {
        let mut queries = Queries::new();
        let lookup = match NonEmptyCid::new(dcid) {
            Ok(cid) if with_initial => Lookup::LocalAndInitial(cid),
            Ok(cid) => Lookup::Local(cid),
            Err(_) => Lookup::Zero(local.clone()),
        };
        queries.push((lookup, interpretation));
        queries
    };
    let fixed_bit = first & FIXED_BIT != 0;
    match HeaderForm::of(first) {
        HeaderForm::Short if !fixed_bit && !dual => Classification::Release,
        HeaderForm::Short => {
            let mut queries = Queries::new();
            let mut nonempty_dcid = false;
            for dcid_len in recognizer.short_dcid_lengths(bytes, link) {
                let mut input = bytes;
                let Ok(short) = read_short_header(&mut input, u8::from(dcid_len)) else {
                    continue;
                };
                let Ok(dcid) = ConnectionId::try_from(*short.dcid()) else {
                    continue;
                };
                let interpretation = FirstPacketInterpretation::Short {
                    dcid_len,
                    fixed_bit,
                };
                if queries.iter().any(|(_, seen)| *seen == interpretation) {
                    continue;
                }
                nonempty_dcid |= !dcid_len.is_zero();
                queries.extend(by_dcid(dcid, interpretation, false));
            }
            Classification::RouteShort {
                queries,
                fixed_bit,
                nonempty_dcid,
            }
        }
        HeaderForm::Long => {
            let mut input = bytes;
            let Ok(long) = read_long_header(&mut input) else {
                return Classification::Release;
            };
            let version = long.version();
            if version == Version::NEGOTIATION {
                let Ok(packet) = read_version_negotiation(&mut input, long) else {
                    return Classification::Release;
                };
                let Ok(dcid) = ConnectionId::try_from(*packet.dcid()) else {
                    return Classification::Release;
                };
                return Classification::Route(by_dcid(
                    dcid,
                    FirstPacketInterpretation::VersionNegotiation,
                    false,
                ));
            }
            if version_recognizer.recognize(version).is_none() {
                return Classification::Unsupported(version);
            }
            if !fixed_bit && !dual && !admit {
                return Classification::Release;
            }
            let Ok(packet) = read_long_packet_for(&mut input, long, version_recognizer) else {
                return Classification::Release;
            };
            let packet_type = packet.packet_type();
            let interpretation = FirstPacketInterpretation::Long {
                fixed_bit,
                version,
                packet_type,
            };
            let dcid = *packet.dcid();
            match packet_type {
                LongPacketType::Initial | LongPacketType::ZeroRtt => Classification::RouteInitial {
                    queries: by_dcid(dcid, interpretation, true),
                    initial: RecognizedInitial::new(
                        fixed_bit,
                        version,
                        packet_type,
                        dcid,
                        *packet.scid(),
                        local.clone(),
                    ),
                },
                _ if !fixed_bit && !dual => Classification::Release,
                LongPacketType::Handshake | LongPacketType::Retry => {
                    Classification::Route(by_dcid(dcid, interpretation, false))
                }
            }
        }
    }
}
