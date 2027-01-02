//! Compile-time and structural smoke test for an external parallel root part.

#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "1024"]

use core::{fmt, marker::PhantomData};
use std::sync::{Arc, Mutex, MutexGuard};

use bytes::{Buf, BytesMut};
use nitori_bytes::SplitTo;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{
    call::Composition,
    driver::{Driver, Lend},
    id::Numbered,
};
use nitori_hetero::sum::Sum;
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::{ConnectionComposition, PartKeeps, RetainPart, Retained},
    dispatch::FrameFieldsErrorPart,
    error::{
        ConnectionErrorOf, ConnectionErrorPart, ConnectionErrorsOf, ErrorPrependMode,
        ShiftErrorWithinSegment, SumErrorSlotShift, TransportParameterValueErrorPart,
    },
    frame_source::{FrameSourceItemsOf, FrameSourcePart, PacketKind},
    kind,
    part::{BasePartIndex, BaseTransportParameterPosition},
    protocol::{Empty, InitialKeysOf, ProtocolList, ProtocolStep, StreamResetsOf, VersionOf},
    send_strategy::{SendIntentPart, SendStrategyTypes, ranked::RankedSendStrategy},
    share::LogicalPathKeys,
    start::{PartStart, PartStarts},
    v1::{
        self, Choices, ConnectionArgs, ConnectionStart, DriverConnectionArgs, HasBaseStart,
        MakerChoices,
        application_handles::connection::{
            ConnectionHandleRemainsOf, RetainHandleNeeds, retain_handle_records,
        },
        close::TransportClose,
        common_choices::{CommonHostChoices, CommonSide, V1Choices},
        crypto::send::OffsetMapCryptoSendBuffer,
        events::SharedEventsPart,
        input::LogicalPathDatagramReceiver,
        parameters::{
            AcceptedZeroRttParametersPart, BaseParametersPart, PartSlots, ZeroRttLimitSlots,
        },
        state_choices::{StateHostChoices, StateMakerChoices},
        streams::owned::OwnedStreamSetFamily,
    },
};
use sakuya_datagram_routing_v1::{
    claim::{finish::ReleaseUnclaimed, queue::DatagramDeliveryQueueState},
    route::reset::{PeerStatelessResetTokens, StatelessResetTokens},
};
use sakuya_link::ReceivedDatagram;
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_test_support::{
    common::{self, TestClock, TestLink},
    connection_driver::{ClientChoices, ServerChoices},
};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{Alternative, In, List, PartsError};
use sakuya_wire_v1::{
    frame::set::FrameSetPart,
    header::V1,
    parameters::ParametersPart,
    transport_error::TransportErrorCode,
    transport_parameters::{
        TransportParameterSpace,
        integer::{AckDelayExponent, InitialMaxData, MaxIdleTimeout},
        preferred_address::PreferredAddress,
    },
};

/// A datagram queue shared through a mutex.
pub struct SendReceiver(
    Mutex<
        DatagramDeliveryQueueState<
            ReceivedDatagram<BytesMut, TestLink>,
            TestLink,
            ReleaseUnclaimed,
        >,
    >,
);

impl LogicalPathDatagramReceiver<TestLink> for SendReceiver {
    type Handoff = ReleaseUnclaimed;
    type Locked<'a>
        = MutexGuard<
        'a,
        DatagramDeliveryQueueState<
            ReceivedDatagram<BytesMut, TestLink>,
            TestLink,
            ReleaseUnclaimed,
        >,
    >
    where
        Self: 'a;

    fn lock(&mut self) -> Self::Locked<'_> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// A reset token registry that discards registrations.
#[derive(Clone, Debug)]
pub struct SendResetTokenRegistry;

impl<Peer, Target> StatelessResetTokens<Peer, Target> for SendResetTokenRegistry {
    type Registration = ();

    fn new() -> Self {
        Self
    }

    fn read<R>(
        &self,
        _peer: &Peer,
        _read: impl FnOnce(&PeerStatelessResetTokens<Target>) -> R,
    ) -> Option<R> {
        None
    }

    fn update<R>(
        &self,
        _peer: &Peer,
        update: impl FnOnce(&mut PeerStatelessResetTokens<Target>) -> R,
    ) -> R {
        let mut group = PeerStatelessResetTokens::new();
        update(&mut group)
    }

    fn hold(&self, _peer: Peer, _target: Arc<Target>) -> Self::Registration {}
}

macro_rules! send_choices {
    ($name:ident, $side:ty) => {
        /// Thread-safe connection choices for the selected side.
        pub struct $name;

        impl ConnectionChoices for $name {
            type Clock = TestClock;
            type Link = TestLink;
        }

        impl V1Choices for $name {
            type Side = $side;
            type Host = Self;
        }

        impl StateMakerChoices for $name {
            type Crypto = AwsLcBackend;
            type ResetTokenRegistry = SendResetTokenRegistry;
            type ConnectionIdIssuer = common::TestConnectionIdIssuer;
        }

        impl MakerChoices for $name {
            type Receiver = SendReceiver;
        }

        impl CommonHostChoices<$name> for $name {
            type ApplicationError = common::AppClose;
            type SendStrategy<I: SendStrategyTypes> = RankedSendStrategy<I>;
            type ImmediateClosePolicy = common::TestImmediateClosePolicy;
            type Events<L> = common::events::RecordingEvents;
            type Streams = OwnedStreamSetFamily;
        }

        impl StateHostChoices<$name> for $name {
            type CryptoSendBuffer = OffsetMapCryptoSendBuffer;
            type ConnectionIdFactory = common::TestConnectionIdFactory;
            type MigrationPolicy = common::TestMigrationPolicy;
        }
    };
}

send_choices!(SendClientChoices, <ClientChoices as V1Choices>::Side);
send_choices!(SendServerChoices, <ServerChoices as V1Choices>::Side);

/// The extra part's transport error.
#[derive(Debug, PartialEq, Eq)]
pub struct DummyError;

impl fmt::Display for DummyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("dummy parallel root error")
    }
}

impl std::error::Error for DummyError {}

impl TransportClose for DummyError {
    fn code(&self) -> TransportErrorCode {
        TransportErrorCode::INTERNAL_ERROR
    }

    fn frame_type(&self) -> Option<VarInt> {
        None
    }
}

/// Prepends two error slots to the remaining parts' errors.
pub struct TwoSlotErrorPrepend<Second>(PhantomData<fn() -> Second>);

impl<Own, Second> ErrorPrependMode<Own> for TwoSlotErrorPrepend<Second> {
    type Prepend<Rest: Sum> = <Rest::Prepended<Second> as Sum>::Prepended<Own>;
    type ShiftIndex<Rest: SumErrorSlotShift, I: ShiftErrorWithinSegment + 'static> =
        Rest::ShiftTwo<I>;

    fn inject_value<Rest: Sum>(own: Own) -> Self::Prepend<Rest> {
        Self::inject_own::<Rest>(own)
    }

    fn inject_own<Rest: Sum>(own: Own) -> Self::Prepend<Rest> {
        <Rest::Prepended<Second>>::inject_head(own)
    }

    fn inject_rest<Rest: Sum>(rest: Rest) -> Self::Prepend<Rest> {
        rest.inject_tail().inject_tail()
    }
}

/// A root part for exercising error slot placement.
#[derive(Debug, Numbered)]
pub struct DummyRoot<M = ()>(PhantomData<fn() -> M>);

macro_rules! dummy_root_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! {
            $($state)*
            [base {}
                []
                [(|args| (args, nitori_hetero::list![]))]
            ]
        }
    };
    ([$($gen:ty),+] [$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! {
            $($state)*
            [base {}
                []
                [(|args| (args, nitori_hetero::list![]))]
            ]
        }
    };
}

#[allow(unused_imports)]
use dummy_root_entry as DummyRoot;

impl<M> ProtocolStep<Empty> for DummyRoot<M> {
    type Output = v1::V1Protocol;
}

impl<M> SharedEventsPart for DummyRoot<M> {
    type SharedEvent = !;
}

impl<M> ParametersPart<TransportParameterSpace> for DummyRoot<M> {
    type Parameters = <v1::Part as ParametersPart<TransportParameterSpace>>::Parameters;
}

impl<M> BaseParametersPart for DummyRoot<M> {
    fn lift_base_slots(base: PartSlots<v1::Part>) -> PartSlots<Self> {
        base
    }
}

impl<M, L: StreamResetsOf> ConnectionErrorPart<L> for DummyRoot<M> {
    type ConnectionError = v1::error::V1ConnectionErrorOf<L>;
    type ErrorPrepend = TwoSlotErrorPrepend<DummyError>;
}

macro_rules! delegate_param_value_errors {
    (empty $sum:path) => {};
    (segment $root:tt::sum::$sum:ident; $rest:ident $tail:ident;
        $(($item:ident $value:ident $variant:ident))+
    ) => {
        impl<M, L: StreamResetsOf, $($item,)+ $rest: sakuya_wire::parts::FullSum>
            TransportParameterValueErrorPart<$root::sum::$sum<$($item,)+ $rest>, L>
            for DummyRoot<M>
        where
            v1::Part: TransportParameterValueErrorPart<$root::sum::$sum<$($item,)+ $rest>, L>
                + ConnectionErrorPart<L, ConnectionError = v1::error::V1ConnectionErrorOf<L>, ErrorPrepend = sakuya_connection::error::SingleConnectionError>,
        {
            fn value_error(
                id: VarInt,
                source: PartsError<$root::sum::$sum<$($item,)+ $rest>>,
            ) -> v1::error::V1ConnectionErrorOf<L> {
                <v1::Part as TransportParameterValueErrorPart<
                    $root::sum::$sum<$($item,)+ $rest>,
                    L,
                >>::value_error(id, source)
            }
        }
    };
}

sakuya_wire::parts::for_sum_shapes!(delegate_param_value_errors);

impl<M, L, S, Is> AcceptedZeroRttParametersPart<L, S, (Is,)> for DummyRoot<M>
where
    L: StreamResetsOf,
    S: ZeroRttLimitSlots<Is>,
{
    fn check_accepted(
        remembered: &S,
        received: &S,
    ) -> Result<(), v1::error::V1ConnectionErrorOf<L>> {
        <v1::Part as AcceptedZeroRttParametersPart<L, S, (Is,)>>::check_accepted(
            remembered, received,
        )
    }
}

impl<M> FrameSetPart for DummyRoot<M> {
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

impl<M, L: StreamResetsOf> FrameFieldsErrorPart<L> for DummyRoot<M> {
    fn fields_error(error: Self::FieldsError) -> v1::error::V1ConnectionErrorOf<L> {
        <v1::Part as FrameFieldsErrorPart<L>>::fields_error(error)
    }
}

impl<M> SendIntentPart for DummyRoot<M> {
    type SendIntents = <v1::Part as SendIntentPart>::SendIntents;
    type FrameSources = <v1::Part as SendIntentPart>::FrameSources;
}

impl<M, K: PacketKind> FrameSourcePart<K> for DummyRoot<M> {
    fn item(intent: &Self::SendIntents) -> Option<FrameSourceItemsOf<'static, Self>> {
        <v1::Part as FrameSourcePart<K>>::item(intent)
    }
}

impl<M, T: Choices, P: LogicalPathKeys> PartStart<T, P> for DummyRoot<M> {
    type Input = ConnectionArgs<T, P>;
    type Start = ConnectionStart<T>;
    type RootStart = v1::RootStart<T>;
    type OpenStart = v1::OpenStart<T>;
    type InitialPathStart = v1::InitialPathStart<T>;
    type InitialSendSideStart = Option<sakuya_wire_v1::connection_id::ConnectionId>;
    type InitialLinkStart = v1::link::FirstLinkStart;
    type DriverArgs = DriverConnectionArgs<T, P>;
}

impl<M, T, P> PartKeeps<T, P> for DummyRoot<M>
where
    T: Choices,
    P: ConnectionErrorsOf + 'static,
{
    type Remains = ConnectionHandleRemainsOf<T, P>;
}

impl<M, T, P, Q> RetainPart<T, P, Q> for DummyRoot<M>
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

impl<M, T, P> HasBaseStart<T, P> for DummyRoot<M>
where
    T: Choices,
    P: ProtocolList,
    VersionOf<P>: VersionProtection<T::Crypto>,
    InitialKeysOf<T::Crypto, P>: From<v1::keys::InitialKeys<T::Crypto, V1>>,
    sakuya_connection::protocol::ProtocolOf<P>:
        sakuya_connection::protocol::Protocol<Version = v1::V1VersionSpec>,
{
    fn handshake_parameters(_: &mut v1::OpenStart<T>) {}

    fn root_start_mut(start: &mut v1::RootStart<T>) -> &mut v1::RootStart<T> {
        start
    }

    fn open_start_mut(start: &mut v1::OpenStart<T>) -> &mut v1::OpenStart<T> {
        start
    }

    fn initial_path_start_mut(start: &mut v1::InitialPathStart<T>) -> &mut v1::InitialPathStart<T> {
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
        start: &mut v1::RootStart<T>,
        own: &DriverConnectionArgs<T, P>,
    ) -> InitialKeysOf<T::Crypto, P> {
        start.initial_keys.take().unwrap_or_else(|| {
            v1::keys::InitialKeys::new_for(
                V1,
                &own.state.crypto,
                &own.common.client_dcid,
                <T::Side as CommonSide>::ROLE,
            )
        })
    }
}

/// The test server composition.
pub struct DummyServer;
/// The generic client composition.
pub struct DummyGenericClient;

sakuya_connection::composition!(impl Send for DummyServer: server SendServerChoices, [DummyRoot]);
sakuya_connection::composition!(impl Send for DummyGenericClient: client SendClientChoices, [DummyRoot<()>]);

#[test]
fn parallel_root_compositions_wire_base_indices_and_two_slot_errors() {
    fn assert_composition<
        C: ConnectionComposition<Choices = T, Protocol = P> + v1::handshake::HandshakeConnection,
        T: Choices,
        P: LogicalPathKeys + PartStarts<T, P>,
    >() {
    }
    fn assert_base_params<P>()
    where
        P: BaseTransportParameterPosition<AckDelayExponent>
            + BaseTransportParameterPosition<InitialMaxData>
            + BaseTransportParameterPosition<MaxIdleTimeout>
            + BaseTransportParameterPosition<PreferredAddress>,
    {
    }

    assert_composition::<DummyServer, SendServerChoices, List![DummyRoot]>();
    assert_composition::<DummyGenericClient, SendClientChoices, List![DummyRoot<()>]>();
    assert_base_params::<List![DummyRoot]>();
    assert_base_params::<List![DummyRoot<()>]>();

    let err: ConnectionErrorOf<List![DummyRoot]> = PartsError(
        <<List![DummyRoot] as ConnectionErrorsOf>::ConnectionErrors as Alternative<
            DummyError,
            In<1>,
        >>::inject(DummyError),
    );
    assert_eq!(err.code(), TransportErrorCode::INTERNAL_ERROR);

    let v1_err: ConnectionErrorOf<List![DummyRoot]> = PartsError(
        <<List![DummyRoot] as ConnectionErrorsOf>::ConnectionErrors as Alternative<
            v1::error::V1ConnectionErrorOf<List![DummyRoot]>,
            BasePartIndex,
        >>::inject(v1::error::ConnectionError::ReadFrameFields {
            source: sakuya_wire_v1::frame::codec::ReadFieldsError::MaxData {
                source: nitori_io::error::IncompleteError::new(1, 0).unwrap(),
            },
        }),
    );
    assert_eq!(v1_err.code(), TransportErrorCode::FRAME_ENCODING_ERROR);
}
