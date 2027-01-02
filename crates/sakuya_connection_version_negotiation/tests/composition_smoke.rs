//! Compile-time and construction smoke tests for `sakuya_connection::composition!`
//! using [`Part<OnlyV1>`].

#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "1024"]

use core::{fmt, num::NonZeroUsize, time::Duration};
use std::sync::{Arc, Mutex, MutexGuard};

use bytes::{Buf, Bytes, BytesMut};
use kasen_handshake::message::MessageLimits;
use nitori_bytes::SplitTo;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{driver::Driver, id::Numbered};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::{ConnectionComposition, PartKeeps, RetainPart, Retained},
    connection_id::sequence_map::SequenceMapDestinationConnectionIdStrategyConfig,
    dispatch::FrameFieldsErrorPart,
    error::{ConnectionErrorPart, ConnectionErrorsOf, SecondConnectionErrorIndex},
    frame_source::{FrameSourcePart, PacketKind},
    send_strategy::{SendIntentPart, SendStrategyTypes, ranked::RankedSendStrategy},
    share::{LogicalPathKeys, SoleLogicalPath},
    start::PartStart,
    v1::{
        self, Choices,
        amplification::{AddressValidation, AntiAmplificationFactor},
        close::TransportClose,
        common_choices::{CommonHostChoices, V1Choices},
        connection_ids::FirstLocalConnectionId,
        crypto::{CryptoReceiveCapacities, send::OffsetMapCryptoSendBuffer},
        events::SharedEventsPart,
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        input::{InitialPathReceiver, LogicalPathDatagramReceiver},
        link::LinkFacts,
        new_token::ServerOnlyStart,
        retry::ContinueOnRetry,
        state_choices::{StateHostChoices, StateMakerChoices},
        streams::owned::OwnedStreamSetFamily,
    },
};
use sakuya_connection_version_negotiation::{
    self as vn, OnlyV1, OnlyV1ClientArgs, OnlyV1ServerArgs, VersionNegotiationError,
    VnConnectionArgs,
};
use sakuya_datagram_routing_v1::{
    claim::{finish::ReleaseUnclaimed, queue::DatagramDeliveryQueueState},
    route::reset::{PeerStatelessResetTokens, StatelessResetTokens},
};
use sakuya_link::{BindingId, LinkId, ReceivedDatagram};
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_recovery_v1::{loss::LossThresholds, receive_journals::MaxAckRanges};
use sakuya_test_support::common::{
    self, TestClock, TestLink, UncompletedClientHandshake, UncompletedServerHandshake,
};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{Alternative, In, List, List0, Next, Sum0};
use sakuya_wire_v1::{
    connection_id::{ConnectionId, NonEmptyCid, StatelessResetToken},
    encryption_level::EncryptionLevel,
    frame::set::{FrameKind, FrameSetPart, FrameTypeValues},
    header::{LongHeaderVersion as _, V1},
    parameters::{KeyedParameter, ParameterOffset, ParametersPart},
    role::Role,
    stream_count::StreamCount,
    transport_error::TransportErrorCode,
    transport_parameters::{
        TransportParameterSpace, TransportParameters,
        integer::{
            ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
            InitialMaxStreamDataBidiRemote, InitialMaxStreamsBidi, MaxIdleTimeout,
        },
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

impl SendReceiver {
    fn new() -> Self {
        Self(Mutex::new(
            DatagramDeliveryQueueState::new(64 * 1024).expect("valid queue capacity"),
        ))
    }
}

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

        impl v1::MakerChoices for $name {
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

send_choices!(
    SendClientChoices,
    v1::Client<UncompletedClientHandshake, common::TestTokenSink, ContinueOnRetry>
);
send_choices!(
    SendServerChoices,
    v1::Server<UncompletedServerHandshake, common::TestNewTokenIssuer>
);

fn cid(bytes: &[u8; 8]) -> ConnectionId {
    ConnectionId::new(bytes).expect("eight bytes")
}

fn first_local(bytes: &[u8; 8], token: u8) -> FirstLocalConnectionId {
    FirstLocalConnectionId::Issued {
        id: NonEmptyCid::new(cid(bytes)).expect("not empty"),
        reset_token: StatelessResetToken::from([token; 16]),
    }
}

fn base_args<T, P, V>(
    side: <T::Side as v1::Side>::Start,
    crypto_receive: CryptoReceiveCapacities,
    first_local_connection_id: FirstLocalConnectionId,
) -> v1::ConnectionArgs<T, P, V>
where
    T: Choices<
            Crypto = AwsLcBackend,
            Link = TestLink,
            Receiver = SendReceiver,
            ResetTokenRegistry = SendResetTokenRegistry,
            ConnectionIdIssuer = common::TestConnectionIdIssuer,
            Host: v1::HostChoices<
                T,
                ConnectionIdFactory = common::TestConnectionIdFactory,
                ImmediateClosePolicy = common::TestImmediateClosePolicy,
                ResumedParametersPolicy = v1::parameters::UseConfiguredParameters,
                ApplicationError = common::AppClose,
            >,
        >,
    P: LogicalPathKeys,
    V: VersionProtection<AwsLcBackend>,
    v1::recovery::RecoveryConfigOf<T, P>: Default,
{
    let mut parameters = TransportParameters::<Vec<u8>>::new();
    parameters.set(MaxIdleTimeout::new(VarInt::from_u32(30_000)));
    parameters.set(InitialMaxData::new(VarInt::from_u32(65_536)));
    parameters.set(InitialMaxStreamDataBidiLocal::new(VarInt::from_u32(16_384)));
    parameters.set(InitialMaxStreamDataBidiRemote::new(VarInt::from_u32(
        16_384,
    )));
    parameters.set(InitialMaxStreamsBidi::new(
        StreamCount::new(4).expect("a stream count"),
    ));
    parameters.set(ActiveConnectionIdLimit::new(VarInt::from_u32(4)).expect("at least 2"));

    v1::ConnectionArgs {
        common: v1::common_args::CommonConnectionArgs {
            client_dcid: cid(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]),
            original_destination_connection_id: None,
            anti_amplification: AntiAmplificationFactor::new(3).expect("3 is a factor"),
            transport_parameters: parameters.known,
            first_link: LinkFacts {
                validation: AddressValidation::NotValidated,
            },
            resumed_parameters_policy: v1::parameters::UseConfiguredParameters,
            stream_set: Default::default(),
            events: Default::default(),
        },
        state: v1::state_args::StateConnectionArgs {
            crypto: AwsLcBackend,
            recovery: Default::default(),
            loss_thresholds: LossThresholds::recommended(Duration::from_millis(1)).unwrap(),
            max_ack_ranges: MaxAckRanges::DEFAULT,
            key_update: Default::default(),
            crypto_receive,
            connection_id_factory: SequenceMapDestinationConnectionIdStrategyConfig::new(8),
            reset_token_registry: SendResetTokenRegistry,
            local_connection_id_issuer: common::local_connection_id_issuer(
                &first_local_connection_id,
            ),
            first_local_connection_id,
        },
        side,
        first_flight: FirstFlight::Datagrams(Vec::new()),
        initial_receiver: InitialPathReceiver::new(SendReceiver::new()),
        initial_destination_registration: None,
        max_datagrams_per_poll: NonZeroUsize::new(16).expect("not zero"),
        max_held_inputs: 16,
        max_held_input_bytes: 64 << 10,
        max_datagrams_per_send: NonZeroUsize::new(16).expect("not zero"),
        immediate_close_policy: common::TestImmediateClosePolicy,
    }
}

macro_rules! define_empty_extension {
    ($mod_name:ident, $part_driver:ident, $entry_macro:ident) => {
        /// An extension with no frames or reactions.
        pub mod $mod_name {
            use super::*;

            /// Identifies this extension in the protocol.
            #[derive(Debug, Numbered)]
            pub struct Part;

            pub use crate::$entry_macro as Part;

            /// The transport error type for this extension.
            #[derive(Debug, PartialEq, Eq)]
            pub struct EmptyError;

            impl fmt::Display for EmptyError {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("empty test extension error")
                }
            }

            impl core::error::Error for EmptyError {}

            impl TransportClose for EmptyError {
                fn code(&self) -> TransportErrorCode {
                    TransportErrorCode::INTERNAL_ERROR
                }

                fn frame_type(&self) -> Option<VarInt> {
                    None
                }
            }

            impl<T, P> PartKeeps<T, P> for Part {
                type Remains = ();
            }

            impl<T, P, Q: nitori_driver::call::Composition> RetainPart<T, P, Q> for Part {
                fn retain(_: &mut Driver<Q>) -> Retained<()> {
                    Retained::new()
                }
            }

            impl<L> ConnectionErrorPart<L> for Part {
                type ConnectionError = EmptyError;
            }

            impl<Prev: sakuya_connection::protocol::Protocol>
                sakuya_connection::protocol::ProtocolStep<Prev> for Part
            {
                type Output = Prev;
            }

            impl SharedEventsPart for Part {
                type SharedEvent = !;
            }

            impl ParametersPart<TransportParameterSpace> for Part {
                type Parameters = List0;
            }

            impl<P: KeyedParameter<Space = TransportParameterSpace>>
                ParameterOffset<TransportParameterSpace, P> for Part
            {
                type Offset = List0;
                type LocalIndex = In<0>;
            }

            impl SendIntentPart for Part {
                type SendIntents = Sum0;
                type FrameSources = List0;
            }

            impl<K: PacketKind> FrameSourcePart<K> for Part {
                fn item(intent: &Sum0) -> Option<Sum0> {
                    match *intent {}
                }
            }

            impl<T, P> PartStart<T, P> for Part {}

            /// This extension defines no frame kinds.
            #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
            pub enum EmptyFrameKind {}

            impl FrameKind for EmptyFrameKind {
                fn can_appear_in(self, _: EncryptionLevel) -> bool {
                    match self {}
                }

                fn is_ack_eliciting(self) -> bool {
                    match self {}
                }

                fn counts_in_flight(self) -> bool {
                    match self {}
                }

                fn is_probing(self) -> bool {
                    match self {}
                }

                fn receivable_by(self, _: Role) -> bool {
                    match self {}
                }
            }

            impl FrameSetPart for Part {
                type Run<D> = Sum0;
                type Kind = EmptyFrameKind;
                type TypeValue = Sum0;
                type FieldsError = EmptyError;

                const FRAME_TYPE_VALUES: &'static FrameTypeValues = &FrameTypeValues::new(&[]);

                fn type_value_of(_: VarInt) -> Option<Sum0> {
                    None
                }

                fn kind_of(type_value: Sum0) -> EmptyFrameKind {
                    match type_value {}
                }

                fn run_kind<D>(run: &Sum0) -> EmptyFrameKind {
                    match *run {}
                }

                fn read_run<S: Buf + SplitTo>(
                    _: &mut S,
                    type_value: Sum0,
                ) -> Result<Sum0, EmptyError> {
                    match type_value {}
                }
            }

            impl<L> FrameFieldsErrorPart<L> for Part {
                fn fields_error(error: EmptyError) -> EmptyError {
                    error
                }
            }

            /// The driver part for the empty extension.
            pub struct $part_driver;

            impl Numbered for $part_driver {
                type Number = <Part as Numbered>::Number;
            }

            nitori_driver::part! {
                pub impl<L> nitori_driver::component::Part<L> for $part_driver {
                    type Args = ();
                    type Contributions = List![];
                    components [];
                }
            }

            /// Exports the part declarations for composition.
            #[allow(unused_imports, reason = "read by composition!")]
            pub mod driver_declarations {
                #[nitori_driver::reexport_declarations(part)]
                pub use super::$part_driver;
            }
        }
    };
}

/// Adds extension 0 to the test composition.
#[macro_export]
macro_rules! __ext0_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! { $($state)* [ext { use $crate::ext0::driver_declarations::*; } [Ext0DriverPart] [empty] []] }
    };
}
/// Adds extension 1 to the test composition.
#[macro_export]
macro_rules! __ext1_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! { $($state)* [ext { use $crate::ext1::driver_declarations::*; } [Ext1DriverPart] [empty] []] }
    };
}
/// Adds extension 2 to the test composition.
#[macro_export]
macro_rules! __ext2_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! { $($state)* [ext { use $crate::ext2::driver_declarations::*; } [Ext2DriverPart] [empty] []] }
    };
}
/// Adds extension 3 to the test composition.
#[macro_export]
macro_rules! __ext3_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! { $($state)* [ext { use $crate::ext3::driver_declarations::*; } [Ext3DriverPart] [empty] []] }
    };
}
/// Adds extension 4 to the test composition.
#[macro_export]
macro_rules! __ext4_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! { $($state)* [ext { use $crate::ext4::driver_declarations::*; } [Ext4DriverPart] [empty] []] }
    };
}
/// Adds extension 5 to the test composition.
#[macro_export]
macro_rules! __ext5_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! { $($state)* [ext { use $crate::ext5::driver_declarations::*; } [Ext5DriverPart] [empty] []] }
    };
}

define_empty_extension!(ext0, Ext0DriverPart, __ext0_part_entry);
define_empty_extension!(ext1, Ext1DriverPart, __ext1_part_entry);
define_empty_extension!(ext2, Ext2DriverPart, __ext2_part_entry);
define_empty_extension!(ext3, Ext3DriverPart, __ext3_part_entry);
define_empty_extension!(ext4, Ext4DriverPart, __ext4_part_entry);
define_empty_extension!(ext5, Ext5DriverPart, __ext5_part_entry);

/// The server composed with six empty extensions.
pub struct SixExtServer;
/// The client composed with six empty extensions.
pub struct SixExtClient;

sakuya_connection::composition!(
    impl Send for SixExtServer: server SendServerChoices,
    [vn::Part<OnlyV1>, ext0::Part, ext1::Part, ext2::Part, ext3::Part, ext4::Part, ext5::Part]
);
sakuya_connection::composition!(
    impl Send for SixExtClient: client SendClientChoices,
    [vn::Part<OnlyV1>, ext0::Part, ext1::Part, ext2::Part, ext3::Part, ext4::Part, ext5::Part]
);

#[test]
fn part_only_v1_with_six_tail_extensions_compiles_and_resolves_second_error_slot() {
    type Parts = List![
        vn::Part<OnlyV1>,
        ext0::Part,
        ext1::Part,
        ext2::Part,
        ext3::Part,
        ext4::Part,
        ext5::Part,
    ];

    // With 6 trailing 1-error extensions (`Sum6`), prepending two slots moves the
    // second slot (`VersionNegotiationError`) to `Next<In<0>>` rather than `In<1>`.
    fn assert_second_slot_index_is_next_in0(
        _: core::marker::PhantomData<SecondConnectionErrorIndex<Parts>>,
    ) {
        let _: core::marker::PhantomData<Next<In<0>>> =
            core::marker::PhantomData::<SecondConnectionErrorIndex<Parts>>;
    }
    assert_second_slot_index_is_next_in0(core::marker::PhantomData);

    // Decode an unaligned version_information value through the root and
    // all six extensions, crossing the sum segment boundary on injection.
    let mut malformed = &[0x11_u8, 6, 0, 0, 0, 1, 0, 1][..];
    let read = sakuya_wire_v1::transport_parameters::codec::read_transport_parameters(
        &mut malformed,
        Role::Server,
        core::marker::PhantomData::<Parts>,
    )
    .unwrap_err();
    let error = v1::advancing::read_transport_parameters_error::<Parts, In<0>>(read);
    let slot = <<Parts as ConnectionErrorsOf>::ConnectionErrors as Alternative<
        VersionNegotiationError,
        Next<In<0>>,
    >>::get(&error.0)
    .expect("the decoding error belongs to the second slot");
    assert_eq!(slot.code(), TransportErrorCode::TRANSPORT_PARAMETER_ERROR);
    assert_eq!(
        slot,
        &VersionNegotiationError::ReadVersionInformation {
            id: VarInt::from_u32(0x11),
            source: sakuya_wire_v1::parameters::ReadValueError::Content {
                source:
                    sakuya_wire_version_negotiation::ReadVersionInformationError::UnalignedLength {
                        length: 6
                    }
            }
        }
    );

    let vn_err = VersionNegotiationError::NoCompatibleVersion {
        original: V1.version(),
    };
    let sum = <<Parts as ConnectionErrorsOf>::ConnectionErrors as Alternative<
        VersionNegotiationError,
        SecondConnectionErrorIndex<Parts>,
    >>::inject(vn_err.clone());
    assert_eq!(
        <<Parts as ConnectionErrorsOf>::ConnectionErrors as Alternative<
            VersionNegotiationError,
            SecondConnectionErrorIndex<Parts>,
        >>::get(&sum),
        Some(&vn_err)
    );

    let link_id = LinkId::new::<()>(0, common::no_address(), &BindingId::new());
    let server_base = base_args::<SendServerChoices, Parts, V1>(
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        CryptoReceiveCapacities::server(MessageLimits::default(), false, 16 * 1024 + 4, 4096)
            .unwrap(),
        first_local(&[0x5e, 0x5e, 0x5e, 0x5e, 0x01, 0x02, 0x03, 0x04], 0x5e),
    );
    let _server = <SixExtServer as ConnectionComposition>::connection(
        TestClock,
        nitori_hetero::list![
            VnConnectionArgs::server(
                server_base,
                V1,
                OnlyV1ServerArgs,
                vn::FullyDeployedVersions::new(vec![V1.version()]).unwrap()
            ),
            (),
            (),
            (),
            (),
            (),
            ()
        ],
        SoleLogicalPath,
        TestLink(link_id.clone()),
    );

    let client_base = base_args::<SendClientChoices, Parts, V1>(
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        CryptoReceiveCapacities::client(
            MessageLimits::default(),
            16 * 1024 + 4,
            64 * 1024 + 4,
            16 * 1024 + 4,
        )
        .unwrap(),
        first_local(&[0xc1, 0xc1, 0xc1, 0xc1, 0x01, 0x02, 0x03, 0x04], 0xc1),
    );
    let _client = <SixExtClient as ConnectionComposition>::connection(
        TestClock,
        nitori_hetero::list![
            VnConnectionArgs::client(client_base, OnlyV1ClientArgs::default()),
            (),
            (),
            (),
            (),
            (),
            ()
        ],
        SoleLogicalPath,
        TestLink(link_id),
    );
}
