//! Protocol observations of the sending peer, independent of local delivery.
use super::remote_reset::RemoteResetFacts;
use sakuya_var_int::VarInt;

/// The current peer facts, frozen when the receive direction completes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerReceiveState<R> {
    /// The final size is unknown.
    Open {
        /// The largest end offset accounted for so far.
        accounted_end: VarInt,
    },
    /// A FIN fixed the size. A reset may still follow.
    Fin {
        /// The stream's final size.
        final_size: VarInt,
    },
    /// The merged reset facts, including the final size.
    Reset(R),
}

impl<R: RemoteResetFacts> PeerReceiveState<R> {
    /// The end offset charged to flow control, including any gaps.
    pub fn accounted_end(self) -> VarInt {
        match self {
            Self::Open { accounted_end } => accounted_end,
            Self::Fin { final_size } => final_size,
            Self::Reset(reset) => reset.final_size(),
        }
    }

    /// The current termination facts once the size is known.
    pub fn end(self) -> Option<PeerEnd<R>> {
        match self {
            Self::Open { .. } => None,
            Self::Fin { final_size } => Some(PeerEnd::Fin { final_size }),
            Self::Reset(reset) => Some(PeerEnd::Reset(reset)),
        }
    }
}

/// What the peer has announced for a stream of known final size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerEnd<R> {
    /// The peer still owes all bytes.
    Fin {
        /// The stream's final size.
        final_size: VarInt,
    },
    /// The reset determines how much the peer still owes.
    Reset(R),
}

/// Which reset satisfies a wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetWhen {
    /// Even a reset promising the whole stream.
    Any,
    /// Only a reset promising strictly less than this end offset.
    OwedBelow(VarInt),
}

/// One observation target on the receive direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerReceiveTarget {
    /// Wait for the accounted end to pass this offset.
    Beyond(VarInt),
    /// Wait for a FIN or any reset.
    FinalSize,
    /// Wait for a matching reset or proof that none can arrive.
    Reset(ResetWhen),
}

/// The outcome of waiting for the accounted end to pass an offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OffsetProgress {
    /// The current accounted end is strictly beyond the offset.
    Reached(VarInt),
    /// This final size makes the target unreachable.
    FinalSize(VarInt),
}

/// The resolved value for the corresponding receive target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerReceiveResult<R> {
    /// The offset was passed or cannot be passed.
    Beyond(OffsetProgress),
    /// The final size is known.
    FinalSize(PeerEnd<R>),
    /// The matching reset, or absence once the target is impossible.
    Reset(Option<R>),
}
