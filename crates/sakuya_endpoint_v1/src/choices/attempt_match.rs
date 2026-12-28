//! What tells the datagrams of an incoming attempt from those of others under
//! the same destination connection ID.

use alloc::sync::Arc;
use std::sync::OnceLock;

use sakuya_datagram_routing_v1::route::interpretation::{
    FirstPacketInterpretation, RecognizedInitial,
};
use sakuya_link::{Link as _, LinkId, ReceivedDatagram};
use sakuya_wire::{header::codec::read_long_header, version::Version};
use sakuya_wire_v1::{connection_id::ConnectionId, header::LongPacketType};

use super::{EndpointChoices, LinkOf, LocalOf, PeerOf};

/// What the first datagram of an incoming attempt says about the ones after
/// it, all read from plaintext, for the deliverer of its route entry.
///
/// The client chooses the destination connection ID the entry is under, so
/// other clients can use the same one. Until the attempt starts sending, a
/// datagram is the attempt's when it arrives over the same link and its
/// first packet is an Initial or 0-RTT packet of the same version from the
/// same source connection ID. Once it started, the client may change its
/// address, and the connection judges what it reads. Once it was handed off,
/// a datagram is the attempt's when its first packet is a long header from
/// the same source over the same link, of any version the entry is under.
pub(super) struct AttemptMatch<E: EndpointChoices> {
    link: LinkId<LocalOf<E>, PeerOf<E>>,
    scid: ConnectionId,
    version: Version,
    reader: AttemptReader,
}

/// What a deliverer does with a datagram and its candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Judgment {
    /// The datagram is the receiver's: queue it, and claim it unless the
    /// receiver is gone.
    Claim,
    /// The receiver judges as it reads: queue the datagram undecided.
    LeaveToReader,
    /// The datagram is not the receiver's: queue nothing.
    Decline,
}

/// Who reads the receiver of an incoming attempt once the attempt is over
/// (`ReaderKind`), which says what is left for it to judge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReaderKind {
    /// The connection the attempt started. The client may change its address.
    Connection,
    /// The [`PassthroughReceiver`](crate::passthrough::PassthroughReceiver)
    /// the attempt was handed off to, which has no connection to tell a
    /// migration by: it takes the client's own packets only, and the deliverer
    /// can tell them as well.
    Forwarder,
}

/// Who judges the datagrams of the receiver of an incoming attempt, shared by
/// the receiver and the deliverer of its entry: the deliverer alone until
/// the attempt is over and its reader is set, once, and after that too when
/// the reader forwards.
///
/// The deliverer reads it once for each datagram, so each is judged one way
/// or the other. The connection checks all earlier deliveries again at
/// packet boundaries, while a delivery judged after handover must already
/// match the new reader's QUIC Bit policy. A datagram declined just before the switch is one
/// that would have been declined had it arrived a moment earlier.
#[derive(Clone, Default)]
pub(super) struct AttemptReader(Arc<OnceLock<(ReaderKind, bool)>>);

impl AttemptReader {
    /// The attempt is over, and `reader` reads from now on.
    pub(super) fn set(&self, reader: ReaderKind, accepts_clear: bool) {
        // the first stands: a receiver leaves its attempt once
        let _ = self.0.set((reader, accepts_clear));
    }

    fn get(&self) -> Option<(ReaderKind, bool)> {
        self.0.get().copied()
    }
}

impl<E: EndpointChoices> AttemptMatch<E> {
    /// The match for the attempt whose first datagram arrived over `link`
    /// with the first packet `initial`.
    pub(super) fn new(
        link: &LinkOf<E>,
        initial: &RecognizedInitial<LocalOf<E>>,
        reader: AttemptReader,
    ) -> Self {
        Self {
            link: link.id().clone(),
            scid: *initial.scid(),
            version: initial.version(),
            reader,
        }
    }

    /// `interpretation` is how routing read the first packet of `datagram`.
    pub(super) fn judge(
        &self,
        datagram: &ReceivedDatagram<&[u8], LinkOf<E>>,
        interpretation: FirstPacketInterpretation,
    ) -> Judgment {
        let mut bytes: &[u8] = datagram.payload();
        // the source connection ID is where every version has it
        let same_source = read_long_header(&mut bytes)
            .ok()
            .map(|header| header.scid().as_bytes() == self.scid.as_bytes());
        let same_link = datagram.link().id() == &self.link;
        if let Some((reader, accepts_clear)) = self.reader.get() {
            // A route frozen before handover can reach the new reader.
            if !accepts_clear && interpretation.requires_clear_quic_bit() {
                return Judgment::Decline;
            }
            return match reader {
                // a short header states no source to compare
                ReaderKind::Connection if same_source.unwrap_or(true) => Judgment::LeaveToReader,
                ReaderKind::Forwarder if same_link && same_source == Some(true) => Judgment::Claim,
                ReaderKind::Connection | ReaderKind::Forwarder => Judgment::Decline,
            };
        }
        let may_start = matches!(
            interpretation,
            FirstPacketInterpretation::Long {
                version,
                packet_type: LongPacketType::Initial | LongPacketType::ZeroRtt,..
            } if version == self.version
        );
        if may_start && same_source == Some(true) && same_link {
            Judgment::Claim
        } else {
            Judgment::Decline
        }
    }
}
