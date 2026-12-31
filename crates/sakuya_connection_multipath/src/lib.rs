//! Multipath QUIC ([RFC 10069](https://www.rfc-editor.org/rfc/rfc10069.html)).
//!
//! The initial logical path is keyed by path ID zero, including when only
//! one endpoint advertises the extension. Each additional logical path
//! has its own application packet number and connection ID sequences.
//!
//! For extensions built atop multipath (via [`paths`]), this crate exposes
//! read-only views of [`paths::PathTable`] / [`paths::PathTableOf`] /
//! [`paths::PathIdStatus`], the control-frame reaction point
//! [`paths::PathControlPending`], and the atomic [`paths::ClaimPathCap`]
//! capability for claiming prepared path IDs alongside queuing candidate link
//! paths.
//!
//! Each path ID also records the usage preference each endpoint expressed with
//! PATH_STATUS_AVAILABLE and PATH_STATUS_BACKUP ([`paths::PathStatuses`], RFC
//! 10069 §3.3). The connection stores a peer's preference, ignoring outdated
//! frames, and sends the latest local one with retransmission. A component of
//! the connection sets the local preference with the atomic
//! [`paths::SetPathStatusCap`] capability; the host sets it and reads both with
//! [`application::SetPathStatuses`] and [`application::ReadPathStatuses`] on
//! the connection handle, which a path's handle forwards. A path either
//! endpoint marked as backup is given to the sending strategy as a standby
//! one: the strategy keeps the content of any active link path off it while
//! another path is regular and not stalled (`sending::targets::preference_of`
//! reads both preferences).
#![feature(associated_type_defaults, impl_trait_in_assoc_type)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;
extern crate self as sakuya_connection_multipath;

use core::{
    fmt::Debug,
    marker::PhantomData,
    ops::{Add, Sub},
    time::Duration,
};

use bytes::Buf;
use nitori_bytes::SplitTo;
use sakuya_connection::{
    protocol::{PacketVersionSpec, Protocol, ProtocolStep},
    share::LogicalPathSpec,
    start::{IntoDriverInputs, NodeStarts, PartStart},
    v1::{Choices, HostOf, events::SharedEventsPart, parameters::AcceptedZeroRttParametersPart},
};
use sakuya_packet_protection_v1::version::VersionCryptoLabels;
use sakuya_var_int::VarInt;
use sakuya_wire::parts::Lookup;
use sakuya_wire_multipath::{
    Part as WirePart,
    frame::{Frame, FrameType, FrameTypeValue, codec::ReadFieldsError},
    path_id::PathId,
    transport_parameter::InitialMaxPathId,
};
use sakuya_wire_v1::{
    frame::set::{FrameSetPart, FrameTypeValues},
    parameters::{ParameterLocalIndexOf, ParameterOffset, ParameterOffsetOf, ParametersPart},
    transport_parameters::TransportParameterSpace,
};

mod abandonment;
pub mod application;
pub mod blocked;
mod branches;
mod dispatch;
mod driver_part;
mod feedback;
mod sending;

/// Native declarations contributed by the multipath extension.
#[doc(hidden)]
pub mod driver_declarations {
    #[nitori_driver::reexport_declarations(Build, Component)]
    pub use crate::abandonment::LocalAbandonRecord;
    pub use crate::abandonment::PathAbandonWritten;
    pub use crate::abandonment::unanswered::UnansweredPathAbandonPolicyOf;
    #[nitori_driver::reexport_declarations(Reaction)]
    pub use crate::abandonment::unanswered::{AskUnansweredAbandon, SettleAnsweredAbandon};
    #[nitori_driver::reexport_declarations(Build, Component)]
    pub use crate::abandonment::unanswered::{
        ConnectionUnansweredPathAbandonPolicy, PathAbandonAnswerState,
    };
    #[nitori_driver::reexport_declarations(Reaction)]
    pub use crate::abandonment::{
        AbandonPathFailingValidation, SettleWrittenAbandon, WakeAbandonWriters,
    };
    #[nitori_driver::reexport_declarations(Build, Component)]
    pub use crate::application::states::PathHandleStates;
    #[nitori_driver::reexport_declarations(Reaction)]
    pub use crate::application::states::{
        AbandonUnvalidatedPath, ConfirmInitialPath, DropPathRecord, KeepPathHandleWaker,
        NotePreparedPath, NoteSendingStopped, NoteValidationOutcome, RefreshPathIds,
        WakePathOpeners, WakePathTasks,
    };
    #[nitori_driver::reexport_declarations(Contribute)]
    pub use crate::dispatch::ReceiveMultipath;
    #[nitori_driver::reexport_declarations(part)]
    pub use crate::driver_part::MultipathDriverPart;
    #[nitori_driver::reexport_declarations(Capability)]
    pub use crate::feedback::RetainedPathControl;
    #[nitori_driver::reexport_declarations(Build, Component)]
    pub use crate::feedback::targets::TargetFeedbackOf;
    pub use crate::feedback::targets::TargetFeedbackPending;
    #[nitori_driver::reexport_declarations(Build, Component)]
    pub use crate::paths::handshake_address::HandshakeAddressOf;
    #[nitori_driver::reexport_declarations(Build, Component)]
    pub use crate::paths::preferred_address::PreferredAddressesOf;
    pub use crate::preparation::ConfirmedPathPending;
    #[nitori_driver::reexport_declarations(Build, Component)]
    pub use crate::preparation::{PathSlot, PathTableOf};
    #[nitori_driver::reexport_declarations(Capability)]
    pub use crate::receiving::{ReceivePathAck, ReceivePathLocalIds, ReceivePathNewConnectionId};
    pub use crate::sending::{PathControlPending, PathLimitSent};
    #[nitori_driver::reexport_declarations(Contribute)]
    pub use crate::{
        feedback::ReturnPathControl,
        sending::{GatherPathControl, WritePathControl},
    };
    #[nitori_driver::reexport_declarations(Reaction)]
    pub use crate::{feedback::targets::SettleTargetFeedback, sending::targets::WakeCarriers};
    #[nitori_driver::reexport_declarations(Reaction)]
    pub use crate::{
        negotiation::{ConfigurePathOffer, NegotiatePaths},
        preparation::{
            ActivatePreparedPath, NoteFirstLinkPath, PrepareConfirmedPaths, PrepareNextPath,
            QueueConfirmedPath,
        },
    };
    pub use sakuya_connection::v1::parameters::UseConfiguredParameters;
}

pub mod error;
pub mod frames;
#[doc(hidden)]
pub mod negotiation;
pub mod paths;
#[doc(hidden)]
pub mod preparation;
pub mod protection;
#[cfg(feature = "qlog")]
pub mod qlog;
#[doc(hidden)]
pub mod receiving;

/// Authority proof token for mutating multipath extension state from outside
/// the connection tree via [`Lend`](nitori_driver::driver::Lend).
///
/// External crates cannot construct a `MultipathAuth` value:
///
/// ```compile_fail,E0423
/// use sakuya_connection_multipath::MultipathAuth;
///
/// let _forged = MultipathAuth(());
/// ```
#[derive(Clone, Copy, Debug)]
pub struct MultipathAuth(());

pub(crate) const MULTIPATH_AUTH: MultipathAuth = MultipathAuth(());

/// The connection part for RFC 10069.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, nitori_driver::id::Numbered)]
pub struct Part;

impl nitori_driver::driver::ExternalAuthority for Part {
    type Authority = MultipathAuth;
}

#[doc(hidden)]
pub use crate::__multipath_part_entry as Part;

/// The multipath choices of a connection's host.
pub trait MultipathChoices: 'static {
    /// Decides when to grant additional path IDs within the budget.
    type PathLimitPolicy: paths::budget::PathLimitPolicy + 'static = paths::budget::OnePathAtATime;
    /// Decides, once per path, what to do when the peer does not answer
    /// this endpoint's PATH_ABANDON; `I` is the instant of the connection's
    /// clock, with the operations the clock guarantees. Each connection
    /// builds its own with `Default`.
    type UnansweredPathAbandonPolicy<
        I: Ord + Copy + Add<Duration, Output = I> + Sub<Output = Duration> + Debug + 'static,
    >: paths::unanswered_abandon::UnansweredPathAbandonPolicy<I> + Default + 'static =
        paths::unanswered_abandon::RetainUnansweredPath;
}

/// The policy selected by the host.
pub type PathLimitPolicyOf<T> = <HostOf<T> as MultipathChoices>::PathLimitPolicy;

/// The local path resource budget and the policy for this connection.
#[derive(Debug, Clone)]
pub struct MultipathConnectionArgs<F = paths::budget::OnePathAtATime> {
    /// No budget omits the parameter. A budget for path zero alone
    /// advertises support with an initial maximum of zero.
    pub budget: Option<paths::budget::PathBudget>,
    /// Moved into the connection, so it need not be clonable.
    pub policy: F,
}

impl<F> IntoDriverInputs<NodeStarts<(), Option<F>, ()>, Option<paths::budget::PathBudget>>
    for MultipathConnectionArgs<F>
{
    fn into_driver_inputs(
        self,
    ) -> (
        NodeStarts<(), Option<F>, ()>,
        Option<paths::budget::PathBudget>,
    ) {
        (
            NodeStarts {
                root: (),
                open: Some(self.policy),
                initial_path: (),
                initial_send_side: (),
                initial_link: (),
            },
            self.budget,
        )
    }
}

impl<T: Choices<Host: MultipathChoices>, P> PartStart<T, P> for Part {
    type Input = MultipathConnectionArgs<PathLimitPolicyOf<T>>;
    type Start = NodeStarts<(), Option<PathLimitPolicyOf<T>>, ()>;
    type RootStart = ();
    type OpenStart = Option<PathLimitPolicyOf<T>>;
    type DriverArgs = Option<paths::budget::PathBudget>;
}

/// Protocol capabilities with path-specific packet protection, acknowledgments
/// and connection ID frames. The base still selects the QUIC version.
pub struct WithMultipath<Prev>(PhantomData<fn() -> Prev>);

impl<Prev: Protocol> ProtocolStep<Prev> for Part
where
    <Prev::Version as PacketVersionSpec>::Version: VersionCryptoLabels,
{
    type Output = WithMultipath<Prev>;
}

impl<Prev: Protocol> Protocol for WithMultipath<Prev>
where
    <Prev::Version as PacketVersionSpec>::Version: VersionCryptoLabels,
{
    type Version = Prev::Version;
    type StreamResets = Prev::StreamResets;
    type LogicalPath = Part;
    type OneRttProtection = Part;
    type ApplicationAck = frames::MultipathApplicationAck<Prev::ApplicationAck>;
    type ConnectionIdFrames = frames::MultipathConnectionIdFrames<Prev::ConnectionIdFrames>;
    type QuicBit = Prev::QuicBit;
}

/// A logical link within one logical path. A migration changes the link
/// while keeping the packet number space identified by the path ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkPathId<Id> {
    /// The logical path's wire identifier.
    pub path: PathId,
    /// The logical link's identity.
    pub link: Id,
}

impl LogicalPathSpec for Part {
    type Key = PathId;
    type Admission = paths::PathAdmissions;
    type LinkPathIdentifier<Id: Clone + Eq + core::fmt::Debug + 'static> = LinkPathId<Id>;

    fn initial_key() -> PathId {
        PathId::ZERO
    }

    fn link_path_identifier<Id: Clone + Eq + core::fmt::Debug + 'static>(
        path: &PathId,
        link: &Id,
    ) -> LinkPathId<Id> {
        LinkPathId {
            path: *path,
            link: link.clone(),
        }
    }
}

impl SharedEventsPart for Part {
    type SharedEvent = !;
}

impl ParametersPart<TransportParameterSpace> for Part {
    type Parameters = <WirePart as ParametersPart<TransportParameterSpace>>::Parameters;
}

impl ParameterOffset<TransportParameterSpace, InitialMaxPathId> for Part {
    type Offset = ParameterOffsetOf<WirePart, TransportParameterSpace, InitialMaxPathId>;
    type LocalIndex = ParameterLocalIndexOf<WirePart, TransportParameterSpace, InitialMaxPathId>;
}

// The peer's previous initial_max_path_id grants no rights in 0-RTT (§2.1).
impl<L, S: Lookup<Option<InitialMaxPathId>, J>, J> AcceptedZeroRttParametersPart<L, S, (J,)>
    for Part
{
    fn check_accepted(_: &S, _: &S) -> Result<(), error::ConnectionError> {
        Ok(())
    }
}

impl FrameSetPart for Part {
    type Run<D> = Frame;
    type Kind = FrameType;
    type TypeValue = FrameTypeValue;
    type FieldsError = ReadFieldsError;

    const FRAME_TYPE_VALUES: &'static FrameTypeValues = WirePart::FRAME_TYPE_VALUES;

    fn type_value_of(value: VarInt) -> Option<FrameTypeValue> {
        WirePart::type_value_of(value)
    }

    fn kind_of(value: FrameTypeValue) -> FrameType {
        WirePart::kind_of(value)
    }

    fn run_kind<D>(frame: &Frame) -> FrameType {
        WirePart::run_kind::<D>(frame)
    }

    fn read_run<S: Buf + SplitTo>(
        source: &mut S,
        value: FrameTypeValue,
    ) -> Result<Frame, ReadFieldsError> {
        WirePart::read_run(source, value)
    }
}

#[cfg(test)]
mod tests;
