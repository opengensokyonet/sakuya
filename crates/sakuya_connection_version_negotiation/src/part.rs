//! Parallel root protocol part [`Part<VS>`] and its `composition!` integration.

use core::{fmt, marker::PhantomData};
use std::sync::Arc;

use bytes::Buf;
use nitori_bytes::SplitTo;
use nitori_driver::{
    call::Composition,
    driver::{Driver, Lend},
    id::Numbered,
    nitori_hetero::{
        list,
        list::Concat,
        sum::{Sum0, Sum3, Sum4, Sum7},
    },
};
use sakuya_connection::{
    connection_driver::{PartKeeps, RetainPart, Retained},
    connection_id::Rfc9000ConnectionIdFrames,
    dispatch::FrameFieldsErrorPart,
    error::{
        ConnectionErrorPart, ConnectionErrorsOf, ErrorPrependMode, ShiftErrorWithinSegment,
        SumErrorSlotShift, TransportParameterValueErrorPart,
    },
    frame_source::{FrameSourceItemsOf, FrameSourcePart, PacketKind},
    kind,
    part::TransportParameterPosition,
    protocol::{
        Empty, InitialKeysOf, PacketVersionSpec, Protocol, ProtocolList, ProtocolOf, ProtocolStep,
        StreamResetsOf,
    },
    send_strategy::SendIntentPart,
    share::{LogicalPathKeys, SingleLogicalPath},
    start::{IntoDriverInputs, NodeStarts, PartStart, PartStarts},
    v1::{
        self, Choices, ClientSide, ConnectionArgs, DriverConnectionArgs, HasBaseStart, ServerSide,
        StartVersions,
        application_handles::connection::{
            ConnectionHandleRemainsOf, RetainHandleNeeds, retain_handle_records,
        },
        common_choices::CommonSide,
        error::{ConnectionError as V1ConnectionError, V1ConnectionErrorOf},
        events::SharedEventsPart,
        handshake::version::VersionParameters,
        keys::{InitialKeys, SingleSpaceOneRttSpec},
        parameters::{
            AcceptedZeroRttParametersPart, BaseParametersPart, PartSlots, ZeroRttLimitSlots,
        },
        send::Rfc9000ApplicationAck,
    },
};
use sakuya_packet_protection_v1::{backend::CryptoBackend, version::VersionProtection};
use sakuya_stream_sets::resets::Rfc9000StreamResets;
use sakuya_var_int::VarInt;
use sakuya_wire::{
    parts::{List, PartsError, Sum, Uninject},
    version::Version,
};
use sakuya_wire_v1::{
    frame::set::FrameSetPart,
    header::LongHeaderVersion as _,
    parameters::{ParameterOffset, ParametersPart, ReadValueError, codec::ReadParametersError},
    role::Role,
    transport_parameters::{TransportParameterSpace, TransportParameterValueErrors},
};
use sakuya_wire_version_negotiation::{ReadVersionInformationError, VersionInformation};
use smallvec::SmallVec;

use crate::{
    initial_keys::NegotiatedInitialKeys,
    suite::{FullyDeployedVersions, VersionSuite},
};

#[cfg(test)]
mod tests;

mod part_number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct VersionNegotiationPart;
}

/// Parallel root protocol part implementing RFC 9368 Compatible Version
/// Negotiation for the [`VersionSuite`] `VS`.
///
/// Must appear as the first (root) part of a composition instead of
/// [`sakuya_connection::v1::Part`].
pub struct Part<VS>(PhantomData<fn() -> VS>);

impl<VS> Clone for Part<VS> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<VS> Copy for Part<VS> {}

impl<VS> Default for Part<VS> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<VS> fmt::Debug for Part<VS> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Part").finish_non_exhaustive()
    }
}

impl<VS> PartialEq for Part<VS> {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl<VS> Eq for Part<VS> {}

impl<VS> Numbered for Part<VS> {
    type Number = <part_number::VersionNegotiationPart as Numbered>::Number;
}

/// What `sakuya_connection::composition!` expands for [`Part<VS>`].
#[doc(hidden)]
#[macro_export]
macro_rules! __vn_part_entry {
    ([$vs:ty] [$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! {
            $($state)*
            [base {} [] [(|args| (args, ::nitori_hetero::list![]))]]
        }
    };
}

/// What `sakuya_connection::composition!` writes for [`Part<VS>`].
#[doc(hidden)]
pub use crate::__vn_part_entry as Part;

/// Version specification for [`Part<VS>`] in a [`Protocol`].
pub struct VnVersionSpec<VS>(PhantomData<fn() -> VS>);

impl<VS: VersionSuite> PacketVersionSpec for VnVersionSpec<VS> {
    type Version = VS::Version;
    type Recognizer = VS::Recognizer;
    type HandshakeParameters = Negotiation<VS>;
    type InitialKeys<B: CryptoBackend + 'static>
        = NegotiatedInitialKeys<B, VS>
    where
        Self::Version: VersionProtection<B>;
}

/// Folded [`Protocol`] produced by [`Part<VS>`] at the root of a composition.
pub struct VnProtocol<VS>(PhantomData<fn() -> VS>);

impl<VS: VersionSuite> Protocol for VnProtocol<VS> {
    type Version = VnVersionSpec<VS>;
    type StreamResets = Rfc9000StreamResets;
    type LogicalPath = SingleLogicalPath;
    type OneRttProtection = SingleSpaceOneRttSpec;
    type ApplicationAck = Rfc9000ApplicationAck;
    type ConnectionIdFrames = Rfc9000ConnectionIdFrames;
    type QuicBit = sakuya_connection::protocol::FixedQuicBit;
}

/// [`Part<VS>`] may only step out of [`Empty`] as the parallel root part.
impl<VS: VersionSuite> ProtocolStep<Empty> for Part<VS> {
    type Output = VnProtocol<VS>;
}

impl<VS> SharedEventsPart for Part<VS> {
    type SharedEvent = <v1::Part as SharedEventsPart>::SharedEvent;
}

type V1Parameters = <v1::Part as ParametersPart<TransportParameterSpace>>::Parameters;
type VnParameters =
    <sakuya_wire_version_negotiation::Part as ParametersPart<TransportParameterSpace>>::Parameters;

impl<VS> ParametersPart<TransportParameterSpace> for Part<VS> {
    type Parameters = <V1Parameters as Concat<VnParameters>>::Output;
}

impl<VS> BaseParametersPart for Part<VS> {
    fn lift_base_slots(base: PartSlots<v1::Part>) -> PartSlots<Self> {
        base.concat(list![None::<VersionInformation>])
    }
}

/// The version information follows the base parameters. Its local slot is
/// the transport parameter position in a composition of this part alone.
impl<VS> ParameterOffset<TransportParameterSpace, VersionInformation> for Part<VS> {
    type Offset = V1Parameters;
    type LocalIndex = <List![Self] as TransportParameterPosition<Self, VersionInformation>>::Index;
}

/// Two-slot error prepending placing `Own` (`V1ConnectionErrorOf<L>`) at index 0
/// (`BasePartIndex`) and `Second` (`VS::Error`) at
/// [`SecondConnectionErrorIndex<L>`](sakuya_connection::error::SecondConnectionErrorIndex).
pub struct TwoSlotErrorPrepend<Second>(PhantomData<fn() -> Second>);

impl<Own, Second> ErrorPrependMode<Own> for TwoSlotErrorPrepend<Second> {
    type Prepend<Rest: Sum> = <Rest::Prepended<Second> as Sum>::Prepended<Own>;
    type ShiftIndex<Rest: SumErrorSlotShift, I: ShiftErrorWithinSegment + 'static> =
        Rest::ShiftTwo<I>;

    type ValueError = nitori_hetero::Sum![Own, Second];

    fn inject_value<Rest: Sum>(error: Self::ValueError) -> Self::Prepend<Rest> {
        use nitori_hetero::sum::Sum2;
        match error {
            Sum2::V0(first) => Self::inject_own::<Rest>(first),
            Sum2::V1(second) => Rest::inject_head(second).inject_tail(),
            Sum2::Next(empty) => match empty {},
        }
    }

    fn inject_own<Rest: Sum>(own: Own) -> Self::Prepend<Rest> {
        <Rest::Prepended<Second>>::inject_head(own)
    }

    fn inject_rest<Rest: Sum>(rest: Rest) -> Self::Prepend<Rest> {
        rest.inject_tail().inject_tail()
    }
}

impl<VS: VersionSuite, L: StreamResetsOf> ConnectionErrorPart<L> for Part<VS> {
    type ConnectionError = V1ConnectionErrorOf<L>;
    type ErrorPrepend = TwoSlotErrorPrepend<VS::Error>;
}

impl<VS, L, E0, E1, E2, E3, E4, E5, E6, E7, E8, E9, E10, E11, E12, E13, E14, E15, E16>
    TransportParameterValueErrorPart<
        Sum4<
            E0,
            E1,
            E2,
            E3,
            Sum7<
                E4,
                E5,
                E6,
                E7,
                E8,
                E9,
                E10,
                Sum7<
                    E11,
                    E12,
                    E13,
                    E14,
                    E15,
                    E16,
                    ReadValueError<ReadVersionInformationError>,
                    Sum0,
                >,
            >,
        >,
        L,
    > for Part<VS>
where
    VS: VersionSuite,
    L: StreamResetsOf,
    PartsError<
        Sum3<
            E0,
            E1,
            E2,
            Sum7<E3, E4, E5, E6, E7, E8, E9, Sum7<E10, E11, E12, E13, E14, E15, E16, Sum0>>,
        >,
    >: Into<PartsError<TransportParameterValueErrors>>,
{
    fn value_error(
        id: VarInt,
        source: PartsError<
            Sum4<
                E0,
                E1,
                E2,
                E3,
                Sum7<
                    E4,
                    E5,
                    E6,
                    E7,
                    E8,
                    E9,
                    E10,
                    Sum7<
                        E11,
                        E12,
                        E13,
                        E14,
                        E15,
                        E16,
                        ReadValueError<ReadVersionInformationError>,
                        Sum0,
                    >,
                >,
            >,
        >,
    ) -> nitori_hetero::Sum![V1ConnectionErrorOf<L>, VS::Error] {
        // Value errors and parameter slots have the same canonical order.
        type VersionSlot<VS> =
            <Part<VS> as ParameterOffset<TransportParameterSpace, VersionInformation>>::LocalIndex;
        match Uninject::<ReadValueError<ReadVersionInformationError>, VersionSlot<VS>>::uninject(
            source.0,
        ) {
            Err(v1_err) => {
                nitori_hetero::sum::Sum2::V0(V1ConnectionError::ReadTransportParameters {
                    source: ReadParametersError::InvalidValue {
                        id,
                        source: PartsError(v1_err).into(),
                    },
                })
            }
            Ok(source) => nitori_hetero::sum::Sum2::V1(
                crate::VersionNegotiationError::ReadVersionInformation { id, source }.into(),
            ),
        }
    }
}

impl<VS: VersionSuite, L, S, Is> AcceptedZeroRttParametersPart<L, S, (Is,)> for Part<VS>
where
    L: StreamResetsOf,
    S: ZeroRttLimitSlots<Is>,
{
    fn check_accepted(remembered: &S, received: &S) -> Result<(), V1ConnectionErrorOf<L>> {
        <v1::Part as AcceptedZeroRttParametersPart<L, S, (Is,)>>::check_accepted(
            remembered, received,
        )
    }
}

impl<VS> FrameSetPart for Part<VS> {
    type Run<D> = <v1::Part as FrameSetPart>::Run<D>;
    type Kind = <v1::Part as FrameSetPart>::Kind;
    type TypeValue = <v1::Part as FrameSetPart>::TypeValue;
    type FieldsError = <v1::Part as FrameSetPart>::FieldsError;

    const FRAME_TYPE_VALUES: &'static sakuya_wire_v1::frame::set::FrameTypeValues =
        <v1::Part as FrameSetPart>::FRAME_TYPE_VALUES;

    fn type_value_of(value: VarInt) -> Option<Self::TypeValue> {
        <v1::Part as FrameSetPart>::type_value_of(value)
    }

    fn kind_of(type_value: Self::TypeValue) -> Self::Kind {
        <v1::Part as FrameSetPart>::kind_of(type_value)
    }

    fn run_kind<D>(run: &Self::Run<D>) -> Self::Kind {
        <v1::Part as FrameSetPart>::run_kind(run)
    }

    fn read_run<S: Buf + SplitTo>(
        source: &mut S,
        type_value: Self::TypeValue,
    ) -> Result<Self::Run<S>, Self::FieldsError> {
        <v1::Part as FrameSetPart>::read_run(source, type_value)
    }
}

impl<VS: VersionSuite, L: StreamResetsOf> FrameFieldsErrorPart<L> for Part<VS> {
    fn fields_error(error: Self::FieldsError) -> V1ConnectionErrorOf<L> {
        <v1::Part as FrameFieldsErrorPart<L>>::fields_error(error)
    }
}

impl<VS> SendIntentPart for Part<VS> {
    type SendIntents = <v1::Part as SendIntentPart>::SendIntents;
    type FrameSources = <v1::Part as SendIntentPart>::FrameSources;
}

impl<VS, K: PacketKind> FrameSourcePart<K> for Part<VS> {
    fn item(intent: &Self::SendIntents) -> Option<FrameSourceItemsOf<'static, Self>> {
        <v1::Part as FrameSourcePart<K>>::item(intent)
    }
}

/// Side-specific version negotiation parameters for [`VnConnectionArgs`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VnNegotiationArgs<VS: VersionSuite> {
    /// Client-side version negotiation configuration.
    Client(VS::ClientArgs),
    /// Server-side version negotiation configuration and the client's first
    /// Initial packet version.
    Server {
        /// Version of the client's first Initial packet.
        original: VS::Version,
        /// Server version negotiation policy arguments.
        args: VS::ServerArgs,
        /// Available Versions advertised by the server (RFC 9368 §3).
        fully_deployed: FullyDeployedVersions,
    },
}

/// Connection construction inputs for [`Part<VS>`].
///
/// Use [`VnConnectionArgs::client`] or [`VnConnectionArgs::server`] to enforce
/// at compile time that the negotiation arguments match the connection side.
pub struct VnConnectionArgs<T: Choices, P: LogicalPathKeys, VS: VersionSuite>
where
    VS::Version: VersionProtection<T::Crypto>,
{
    base: ConnectionArgs<T, P, VS::Version>,
    negotiation: VnNegotiationArgs<VS>,
}

impl<T: Choices, P: LogicalPathKeys, VS: VersionSuite> VnConnectionArgs<T, P, VS>
where
    VS::Version: VersionProtection<T::Crypto>,
{
    /// Constructs client connection arguments for [`Part<VS>`].
    pub fn client(base: ConnectionArgs<T, P, VS::Version>, args: VS::ClientArgs) -> Self
    where
        T::Side: ClientSide,
    {
        Self {
            base,
            negotiation: VnNegotiationArgs::Client(args),
        }
    }

    /// Constructs server connection arguments for [`Part<VS>`].
    pub fn server(
        base: ConnectionArgs<T, P, VS::Version>,
        original: VS::Version,
        args: VS::ServerArgs,
        fully_deployed: FullyDeployedVersions,
    ) -> Self
    where
        T::Side: ServerSide,
    {
        Self {
            base,
            negotiation: VnNegotiationArgs::Server {
                original,
                args,
                fully_deployed,
            },
        }
    }
}

/// The versions a client offers: those its first flight is compatible with.
pub(crate) fn offered_versions<VS: VersionSuite>(args: &VS::ClientArgs) -> SmallVec<[Version; 4]> {
    VS::compatible_targets(VS::original_version(args), args)
        .into_iter()
        .map(|version| version.version())
        .collect()
}

enum InitialVersions<V> {
    Client {
        original: V,
        targets: SmallVec<[V; 4]>,
        reacted: bool,
    },
    Server {
        original: V,
    },
}

impl<VS: VersionSuite> VnNegotiationArgs<VS> {
    fn initial_versions(&self) -> InitialVersions<VS::Version> {
        match self {
            Self::Client(args) => {
                let original = VS::original_version(args);
                InitialVersions::Client {
                    original,
                    targets: VS::compatible_targets(original, args),
                    reacted: VS::reacted_to_vn(args),
                }
            }
            Self::Server { original, .. } => InitialVersions::Server {
                original: *original,
            },
        }
    }
}

/// The root's version 1 inputs and the versions needed for Initial keys.
pub struct VnRootStart<T: Choices, VS: VersionSuite>
where
    VS::Version: VersionProtection<T::Crypto>,
{
    base: v1::RootStart<T, VS::Version>,
    initial: InitialVersions<VS::Version>,
}

/// The negotiation settings for one connection. Clones share the original
/// role-specific arguments without requiring the policy to be clonable.
pub struct Negotiation<VS: VersionSuite>(pub(crate) Arc<VnNegotiationArgs<VS>>);

impl<VS: VersionSuite> Clone for Negotiation<VS> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

/// The open node's version 1 inputs and negotiation policy.
pub struct VnOpenStart<T: Choices, VS: VersionSuite> {
    base: v1::OpenStart<T>,
    negotiation: Negotiation<VS>,
}

/// One-time start state for [`Part<VS>`].
pub type VnConnectionStart<T, VS> = NodeStarts<
    VnRootStart<T, VS>,
    VnOpenStart<T, VS>,
    v1::InitialPathStart<T, <VS as VersionSuite>::Version>,
    Option<sakuya_wire_v1::connection_id::ConnectionId>,
    v1::link::FirstLinkStart,
>;

impl<T: Choices, P: LogicalPathKeys, VS: VersionSuite>
    IntoDriverInputs<VnConnectionStart<T, VS>, DriverConnectionArgs<T, P>>
    for VnConnectionArgs<T, P, VS>
where
    VS::Version: VersionProtection<T::Crypto>,
{
    fn into_driver_inputs(self) -> (VnConnectionStart<T, VS>, DriverConnectionArgs<T, P>) {
        let (base_start, mut driver_args) = self.base.into_driver_inputs();
        driver_args.start_versions = match &self.negotiation {
            VnNegotiationArgs::Client(args) => StartVersions::Offered(offered_versions::<VS>(args)),
            VnNegotiationArgs::Server { .. } => StartVersions::AtExchange,
        };
        (
            NodeStarts {
                root: VnRootStart {
                    base: base_start.root,
                    initial: self.negotiation.initial_versions(),
                },
                open: VnOpenStart {
                    base: base_start.open,
                    negotiation: Negotiation(Arc::new(self.negotiation)),
                },
                initial_path: base_start.initial_path,
                initial_send_side: base_start.initial_send_side,
                initial_link: base_start.initial_link,
            },
            driver_args,
        )
    }
}

impl<T: Choices, P: LogicalPathKeys, VS: VersionSuite> PartStart<T, P> for Part<VS>
where
    VS::Version: VersionProtection<T::Crypto>,
{
    type Input = VnConnectionArgs<T, P, VS>;
    type Start = VnConnectionStart<T, VS>;
    type RootStart = VnRootStart<T, VS>;
    type OpenStart = VnOpenStart<T, VS>;
    type InitialPathStart = v1::InitialPathStart<T, VS::Version>;
    type InitialSendSideStart = Option<sakuya_wire_v1::connection_id::ConnectionId>;
    type InitialLinkStart = v1::link::FirstLinkStart;
    type DriverArgs = DriverConnectionArgs<T, P>;
}

/// The part stands in for version 1 as the connection's base part, and so
/// keeps the connection handle's records outside the tree.
impl<T, P, VS> PartKeeps<T, P> for Part<VS>
where
    T: Choices,
    P: ConnectionErrorsOf + 'static,
{
    type Remains = ConnectionHandleRemainsOf<T, P>;
}

impl<T, P, VS, Q> RetainPart<T, P, Q> for Part<VS>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    Q: Composition<Root = kind::Connection<T, P>>
        + Lend<kind::Connection<T, P>, RetainHandleNeeds<T, P>>,
{
    fn retain(driver: &mut Driver<Q>) -> Retained<ConnectionHandleRemainsOf<T, P>> {
        retain_handle_records(driver)
    }
}

impl<T, P, VS> HasBaseStart<T, P> for Part<VS>
where
    T: Choices,
    P: ProtocolList,
    VS: VersionSuite,
    VS::Version: VersionProtection<T::Crypto>,
    InitialKeysOf<T::Crypto, P>: From<NegotiatedInitialKeys<T::Crypto, VS>>,
    ProtocolOf<P>: Protocol<Version = VnVersionSpec<VS>>,
{
    fn root_start_mut(start: &mut Self::RootStart) -> &mut v1::RootStart<T, VS::Version> {
        &mut start.base
    }

    fn open_start_mut(start: &mut Self::OpenStart) -> &mut v1::OpenStart<T> {
        &mut start.base
    }

    fn handshake_parameters(start: &mut Self::OpenStart) -> VersionParameters<P> {
        start.negotiation.clone()
    }

    fn initial_path_start_mut(
        start: &mut Self::InitialPathStart,
    ) -> &mut v1::InitialPathStart<T, VS::Version> {
        start
    }

    fn initial_send_side_start_mut(
        start: &mut Option<sakuya_wire_v1::connection_id::ConnectionId>,
    ) -> &mut Option<sakuya_wire_v1::connection_id::ConnectionId> {
        start
    }

    fn initial_link_start_mut(
        start: &mut v1::link::FirstLinkStart,
    ) -> &mut v1::link::FirstLinkStart {
        start
    }

    fn build_initial_keys(
        start: &mut VnRootStart<T, VS>,
        own: &DriverConnectionArgs<T, P>,
    ) -> InitialKeysOf<T::Crypto, P> {
        let prederived: Option<InitialKeys<T::Crypto, VS::Version>> =
            start.base.initial_keys.take();
        match &start.initial {
            InitialVersions::Client {
                original,
                targets,
                reacted,
            } => {
                debug_assert_eq!(<T::Side as CommonSide>::ROLE, Role::Client);
                NegotiatedInitialKeys::new_client(
                    &own.state.crypto,
                    &own.common.client_dcid,
                    *original,
                    targets,
                    *reacted,
                )
            }
            InitialVersions::Server { original } => {
                debug_assert_eq!(<T::Side as CommonSide>::ROLE, Role::Server);
                match prederived {
                    Some(keys) => NegotiatedInitialKeys::from_server_initial_keys(*original, keys),
                    None => NegotiatedInitialKeys::new_server(
                        &own.state.crypto,
                        &own.common.client_dcid,
                        *original,
                    ),
                }
            }
        }
    }
}
