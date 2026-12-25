//! Connection-wide control frames that can travel on any open path.

use super::*;
use crate::{
    abandonment::LocalAbandonRecords,
    paths::{PathAdmissions, PathStatus, budget::PathLimitPolicy},
};
use sakuya_connection::{
    frame_source::{FrameSource, FrameSourceKind},
    send_strategy::{
        MinimumLengths, SendIntent,
        ranked::{RankedIntent, SendPriority, SendRank},
    },
};
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_wire_multipath::frame::{
    path_abandon::PathAbandonFrame,
    path_limits::{MaxPathIdFrame, PathCidsBlockedFrame, PathsBlockedFrame},
    path_status::{PathStatusAvailableFrame, PathStatusBackupFrame},
};

/// A plan names the exact frame whose length was used to reserve room.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PathControlIntent {
    MaxPathId(MaxPathIdFrame),
    PathsBlocked(PathsBlockedFrame),
    PathCidsBlocked(PathCidsBlockedFrame),
    PathAbandon(PathAbandonFrame),
    PathStatusAvailable(PathStatusAvailableFrame),
    PathStatusBackup(PathStatusBackupFrame),
}

/// Identifies the state to settle after loss or acknowledgment. The path
/// table, or the path entry's local abandonment, retains the original
/// frame for any retransmission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PathControlSummary {
    MaxPathId(PathId),
    PathsBlocked(PathId),
    PathCidsBlocked(PathId),
    PathAbandon(PathId),
    /// The latest status of a path, by its sequence number.
    PathStatus {
        path: PathId,
        sequence: VarInt,
    },
}

impl SendIntent for PathControlIntent {
    type SourceKey = PathControlSummary;
    type Class = InFlightClass;

    fn source_key(&self) -> Self::SourceKey {
        match self {
            Self::MaxPathId(frame) => PathControlSummary::MaxPathId(frame.maximum_path_id().get()),
            Self::PathsBlocked(frame) => {
                PathControlSummary::PathsBlocked(frame.maximum_path_id().get())
            }
            Self::PathCidsBlocked(frame) => {
                PathControlSummary::PathCidsBlocked(frame.path_id().get())
            }
            Self::PathAbandon(frame) => PathControlSummary::PathAbandon(frame.path_id().get()),
            Self::PathStatusAvailable(frame) => PathControlSummary::PathStatus {
                path: frame.path_id().get(),
                sequence: frame.path_status_sequence_number().get(),
            },
            Self::PathStatusBackup(frame) => PathControlSummary::PathStatus {
                path: frame.path_id().get(),
                sequence: frame.path_status_sequence_number().get(),
            },
        }
    }

    fn min_lengths(&self) -> MinimumLengths {
        let len = match self {
            Self::MaxPathId(frame) => frame.encoded_len(),
            Self::PathsBlocked(frame) => frame.encoded_len(),
            Self::PathCidsBlocked(frame) => frame.encoded_len(),
            Self::PathAbandon(frame) => frame.encoded_len(),
            Self::PathStatusAvailable(frame) => frame.encoded_len(),
            Self::PathStatusBackup(frame) => frame.encoded_len(),
        };
        MinimumLengths {
            with_length: len,
            as_last: len,
        }
    }
}

impl RankedIntent for PathControlIntent {
    fn rank(&self) -> SendRank {
        SendRank {
            priority: SendPriority::Control,
            holds_place: true,
        }
    }
}

pub enum PathControlFrames {}

impl FrameSourceKind for PathControlFrames {
    type Item<'a> = &'a PathControlIntent;
    type Summary<I> = PathControlSummary;
}

/// Both transitions are committed only after the frame fits. A stale plan
/// cannot grant a superseded limit or repeat an already delivered frame.
/// Each write of a PATH_ABANDON calls `stop` with the abandoned path,
/// which sends nothing more once the frame is written (RFC 10069 §3.4).
pub struct PathControlSource<'a, F, A, S> {
    pub paths: &'a mut Paths<F>,
    pub admissions: &'a mut PathAdmissions,
    pub abandons: A,
    pub stop: S,
}

impl<F: PathLimitPolicy, A: LocalAbandonRecords, S: FnMut(PathId)> FrameSource
    for PathControlSource<'_, F, A, S>
{
    type Summary = PathControlSummary;
    type Class = InFlightClass;
    type Item<'a> = &'a PathControlIntent;

    fn supply<W, P, Idx>(
        &mut self,
        item: &PathControlIntent,
        mut packet: OpenPacket<W, InFlightClass, P>,
    ) -> Supplied<W, InFlightClass, P>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<Self::Summary, Idx>,
        P: PacketPosition,
    {
        let summary = || <SummaryOf<W>>::inject_summary(item.source_key());
        match *item {
            PathControlIntent::MaxPathId(frame) => {
                if self.paths.pending_max_path_id() == Some(frame)
                    && packet.write_frame(frame, summary()).is_ok()
                {
                    self.paths.sent_max_path_id(&frame);
                }
            }
            PathControlIntent::PathsBlocked(frame) => {
                if self.paths.pending_paths_blocked() == Some(frame)
                    && packet.write_frame(frame, summary()).is_ok()
                {
                    self.paths.sent_paths_blocked();
                }
            }
            PathControlIntent::PathCidsBlocked(frame) => {
                if self.paths.awaits_first_id(&frame)
                    && packet.write_frame(frame, summary()).is_ok()
                {
                    self.paths.sent_first_id_hint(frame.path_id().get());
                }
            }
            PathControlIntent::PathAbandon(frame) => {
                if self.abandons.due(&frame) && packet.write_frame(frame, summary()).is_ok() {
                    let path = frame.path_id().get();
                    self.abandons.wrote(&frame);
                    self.paths.sent_abandon(self.admissions, path);
                    (self.stop)(path);
                }
            }
            PathControlIntent::PathStatusAvailable(frame) => {
                let (path, sequence) = (
                    frame.path_id().get(),
                    frame.path_status_sequence_number().get(),
                );
                if self
                    .paths
                    .awaits_path_status(path, PathStatus::Available, sequence)
                    && packet.write_frame(frame, summary()).is_ok()
                {
                    self.paths.sent_path_status(path, sequence);
                }
            }
            PathControlIntent::PathStatusBackup(frame) => {
                let (path, sequence) = (
                    frame.path_id().get(),
                    frame.path_status_sequence_number().get(),
                );
                if self
                    .paths
                    .awaits_path_status(path, PathStatus::Backup, sequence)
                    && packet.write_frame(frame, summary()).is_ok()
                {
                    self.paths.sent_path_status(path, sequence);
                }
            }
        }
        Supplied::Open(packet)
    }

    fn delivered(&mut self, _: PacketNumberSpaceKind, summary: Self::Summary) {
        summary.delivered(Some(self.paths), &mut self.abandons);
    }

    fn lost(&mut self, _: PacketNumberSpaceKind, summary: &Self::Summary) {
        summary.lost(Some(self.paths), &mut self.abandons);
    }
}

impl PathControlSummary {
    /// Return whether the local abandonment of a path must end now.
    pub(crate) fn delivered<F: PathLimitPolicy>(
        self,
        paths: Option<&mut Paths<F>>,
        abandons: &mut impl LocalAbandonRecords,
    ) -> bool {
        match (self, paths) {
            (Self::PathAbandon(path), _) => return abandons.delivered(path),
            (Self::MaxPathId(limit), Some(paths)) => paths.delivered_max_path_id(limit),
            (Self::PathsBlocked(limit), Some(paths)) => paths.delivered_paths_blocked(limit),
            (Self::PathCidsBlocked(path), Some(paths)) => paths.delivered_first_id_hint(path),
            (Self::PathStatus { path, sequence }, Some(paths)) => {
                paths.delivered_path_status(path, sequence)
            }
            (_, None) => {}
        }
        false
    }

    /// Return whether a frame is pending again.
    pub(crate) fn lost<F: PathLimitPolicy>(
        self,
        paths: Option<&mut Paths<F>>,
        abandons: &mut impl LocalAbandonRecords,
    ) -> bool {
        match (self, paths) {
            (Self::MaxPathId(limit), Some(paths)) => {
                let before = paths.pending_max_path_id();
                paths.lost_max_path_id(limit);
                before != paths.pending_max_path_id()
            }
            (Self::PathsBlocked(limit), Some(paths)) => {
                paths.lost_paths_blocked(limit);
                false
            }
            (Self::PathCidsBlocked(path), Some(paths)) => {
                paths.lost_first_id_hint(path);
                false
            }
            (Self::PathStatus { path, sequence }, Some(paths)) => {
                paths.lost_path_status(path, sequence)
            }
            (Self::PathAbandon(path), _) => abandons.lost(path),
            (_, None) => false,
        }
    }
}

/// An application ACK frame of a path, written as a PATH_ACK (RFC 10069
/// §4.1) by the path itself or by another path carrying it. The length is
/// the shortest frame with the path ID as encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PathAckIntent {
    pub path: PathId,
    pub len: usize,
    /// It only rides along in a packet sent anyway.
    pub piggyback: bool,
}

impl SendIntent for PathAckIntent {
    type SourceKey = PathId;
    type Class = AckOnlyClass;

    fn source_key(&self) -> PathId {
        self.path
    }

    fn min_lengths(&self) -> MinimumLengths {
        MinimumLengths {
            with_length: self.len,
            as_last: self.len,
        }
    }

    fn only_piggybacks(&self) -> bool {
        self.piggyback
    }
}

/// As for a path's own ACK frame, a due one holds its place.
impl RankedIntent for PathAckIntent {
    fn rank(&self) -> SendRank {
        SendRank {
            priority: SendPriority::Acknowledgment,
            holds_place: !self.piggyback,
        }
    }
}

/// Which connection ID frame of a path, in its PATH_* form, is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PathConnectionIdFrameKind {
    /// PATH_NEW_CONNECTION_ID, from the path's local strategy.
    New,
    /// PATH_RETIRE_CONNECTION_ID, from the path's destination strategy.
    Retire,
}

/// The path and the sequence number a connection ID frame is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PathConnectionIdTarget {
    pub path: PathId,
    pub sequence: u64,
}

/// A connection ID frame of a path in its PATH_* form (RFC 10069
/// §§4.4–4.5), written by the path itself or by another path carrying it.
/// The length is the frame's as the target's pending record encodes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PathConnectionIdIntent {
    pub kind: PathConnectionIdFrameKind,
    pub target: PathConnectionIdTarget,
    pub len: usize,
}

impl SendIntent for PathConnectionIdIntent {
    type SourceKey = Self;
    type Class = InFlightClass;

    fn source_key(&self) -> Self {
        *self
    }

    fn min_lengths(&self) -> MinimumLengths {
        MinimumLengths {
            with_length: self.len,
            as_last: self.len,
        }
    }
}

impl RankedIntent for PathConnectionIdIntent {
    fn rank(&self) -> SendRank {
        SendRank {
            priority: SendPriority::Control,
            holds_place: true,
        }
    }
}

/// PATH_ACK frames, of the carrier's path or of another.
pub enum PathAckFrames {}

impl FrameSourceKind for PathAckFrames {
    type Item<'a> = PathAckIntent;
    type Summary<I> = PathSummary<AckSummary<I>>;
}

/// PATH_NEW_CONNECTION_ID frames, of the carrier's path or of another.
pub enum PathNewConnectionIdFrames {}

impl FrameSourceKind for PathNewConnectionIdFrames {
    type Item<'a> = PathConnectionIdTarget;
    type Summary<I> = PathSummary<NewConnectionIdSummary>;
}

/// PATH_RETIRE_CONNECTION_ID frames, of the carrier's path or of another.
pub enum PathRetireConnectionIdFrames {}

impl FrameSourceKind for PathRetireConnectionIdFrames {
    type Item<'a> = PathConnectionIdTarget;
    type Summary<I> = PathSummary<RetireConnectionIdSummary>;
}
