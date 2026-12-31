//! Choices on public hosts outside the package that defines the macros.
use core::{marker::PhantomData, ops::RangeInclusive, time::Duration};

use bytes::Bytes;
use kasen_handshake::extension::alpn::ProtocolName;
use sakuya_connection::{
    clock::{ConnectionChoices, InstantOf},
    connection_id::{
        factory::{
            ConnectionIdFactory, DestinationConnectionIdFactory, LocalConnectionIdFactory,
            LocalConnectionIdStart, SequenceMapConnectionIdFactory,
        },
        reset_token::ResetTokenRegistrar,
    },
    layer::LogicalPathKey,
    send_strategy::{SendStrategyTypes, ranked::RankedSendStrategy},
    v1::{
        close::{ApplicationClose, PassThroughImmediateClosePolicy},
        common_choices::CommonHostChoices,
        crypto::{
            FragmentedCryptoReceiveBuffer,
            send::{CryptoSendBuffer, OffsetMapCryptoSendBuffer},
        },
        events::{
            ConnectionClosed, ConnectionEvents, ConnectionState, DropReason, EventsStart,
            KeyChange, LostPacket, NoEvents, RecoveryMetrics,
        },
        migration::Rfc9000MigrationPolicy,
        parameters::{ResumedParametersDecision, ResumedParametersPolicy, UseConfiguredParameters},
        path_availability::{
            CloseWithoutPath, NoViablePathContext, NoViablePathDecision, NoViablePathPolicy,
            RemainingLinkPath,
        },
        state_choices::{StateHostChoices, StateMakerChoices},
        streams::{locked::LockedStreamSetFamily, owned::OwnedStreamSetFamily},
    },
};
use sakuya_link::EcnMarking;
use sakuya_receive_buffer_paged::PagedReceiveBuffer;
use sakuya_recovery_v1::{
    ack_obligation::{AckDue, AckObligation, Rfc9000AckObligation},
    factory::{CubicRecoveryFactory, NewRenoRecoveryFactory},
    send_journals::{DequeSendJournals, PacketSendAttempt, SendJournals, SentPacketRecord},
};
use sakuya_var_int::VarInt;
use sakuya_wire::version::Version;
use sakuya_wire_v1::{application_error::ApplicationErrorCode, packet_number::PacketNumber};

use sakuya_connection_defaults::{extension_choices, host_choices};

#[derive(Debug)]
struct TestAppError;

impl ApplicationClose for TestAppError {
    fn code(&self) -> ApplicationErrorCode {
        ApplicationErrorCode::default()
    }
}

#[derive(Clone)]
struct CustomResumedPolicy;

impl<P> ResumedParametersPolicy<P> for CustomResumedPolicy {
    fn decide(
        &mut self,
        _: &P,
        _: &P,
        _: Option<&ProtocolName<Bytes>>,
    ) -> ResumedParametersDecision {
        ResumedParametersDecision::Reject
    }
}

#[derive(Clone)]
struct CustomClosePolicy;

struct CustomSendStrategy<I>(PhantomData<fn() -> I>);

impl<I> Default for CustomSendStrategy<I> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

struct CustomEvents;

impl<I> ConnectionEvents<I> for CustomEvents {
    const ENABLED: bool = false;
    type Config = ();
    type Shared = NoEvents;

    fn new(_: &(), _: &EventsStart) -> Self {
        Self
    }
    fn enabled(&self) -> bool {
        false
    }
    fn shared(&self) -> NoEvents {
        NoEvents
    }
    fn connection_started(&mut self, _: I) {}
    fn packet_dropped(
        &mut self,
        _: I,
        _: Option<sakuya_wire_v1::encryption_level::EncryptionLevel>,
        _: &DropReason,
    ) {
    }
    fn packet_lost(&mut self, _: I, _: &LostPacket) {}
    fn recovery_metrics(&mut self, _: I, _: &RecoveryMetrics) {}
    fn connection_closed(&mut self, _: I, _: &ConnectionClosed) {}
    fn connection_state(&mut self, _: I, _: ConnectionState) {}
    fn key_updated(&mut self, _: I, _: KeyChange) {}
    fn key_discarded(&mut self, _: I, _: KeyChange) {}
    fn version_information(&mut self, _: I, _: &[Version], _: Version) {}
    fn alpn_information(&mut self, _: I, _: Option<&[u8]>) {}
    fn preferred_address_connect_failed(
        &mut self,
        _: I,
        _: core::net::SocketAddr,
        _: &dyn core::fmt::Display,
    ) {
    }
    fn preferred_address_issue_failed(
        &mut self,
        _: I,
        _: sakuya_connection::connection_id::local::ConnectionIdGenerationError,
    ) {
    }
}

#[derive(Default)]
struct CustomCryptoSendBuffer(OffsetMapCryptoSendBuffer);

impl CryptoSendBuffer for CustomCryptoSendBuffer {
    fn append(&mut self, data: Bytes) {
        self.0.append(data);
    }
    fn written_end(&self) -> VarInt {
        self.0.written_end()
    }
    fn first_unsent(&self) -> Option<VarInt> {
        self.0.first_unsent()
    }
    fn take_unsent(&mut self, max_len: usize) -> Option<(VarInt, Bytes)> {
        self.0.take_unsent(max_len)
    }
    fn acknowledged(&mut self, offset: VarInt, len: usize) {
        self.0.acknowledged(offset, len);
    }
    fn lost(&mut self, offset: VarInt, len: usize) {
        self.0.lost(offset, len);
    }
}

struct CustomAckObligation;

impl<I> AckObligation<I> for CustomAckObligation {
    fn new(_: Option<Duration>) -> Self {
        Self
    }
    fn record(&mut self, _: PacketNumber, _: I, _: bool, _: bool, _: Option<PacketNumber>) {}
    fn due(&self) -> AckDue<I> {
        AckDue::NotDue
    }
    fn wants_piggyback(&self) -> bool {
        false
    }
    fn ack_written(&mut self, _: PacketNumber) -> AckDue<I> {
        AckDue::NotDue
    }
    fn ack_lost(&mut self, _: AckDue<I>) {}
    fn on_deadline(&mut self, _: I) {}
}

struct CustomSendAttempt<S, Sealed>(PhantomData<fn() -> (S, Sealed)>);

impl<S, Sealed> PacketSendAttempt for CustomSendAttempt<S, Sealed> {
    type Summary = S;
    type Sealed = Sealed;

    fn packet_number(&self) -> PacketNumber {
        PacketNumber::ZERO
    }
    fn record_frame(&mut self, _: S, _: bool, _: bool) {}
    fn seal(self, _: usize, _: bool, _: EcnMarking) -> Option<Sealed> {
        None
    }
}

struct CustomSendJournals<S, P>(PhantomData<fn() -> (S, P)>);

impl<S, P> Default for CustomSendJournals<S, P> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<S, I, P> SendJournals<S, I, P> for CustomSendJournals<S, P> {
    type Attempt<'a>
        = CustomSendAttempt<S, ()>
    where
        Self: 'a;
    type SealedPacket = ();
    type Acknowledged<'a>
        = core::iter::Empty<SentPacketRecord<I, S, P>>
    where
        Self: 'a;
    type LinkPathPackets<'a>
        = core::iter::Empty<SentPacketRecord<I, S, P>>
    where
        Self: 'a;

    fn start_attempt(&mut self, _: P) -> Self::Attempt<'_> {
        CustomSendAttempt(PhantomData)
    }
    fn next_packet_number(&self) -> PacketNumber {
        PacketNumber::ZERO
    }
    fn sent(&mut self, _: (), _: I) -> &SentPacketRecord<I, S, P> {
        unreachable!()
    }
    fn send_result_unknown(&mut self, _: (), _: I) -> &SentPacketRecord<I, S, P> {
        unreachable!()
    }
    fn take_acknowledged(&mut self, _: &RangeInclusive<PacketNumber>) -> Self::Acknowledged<'_> {
        core::iter::empty()
    }
    fn declare_lost(&mut self, _: PacketNumber, _: I) -> Option<&SentPacketRecord<I, S, P>> {
        None
    }
    fn take_link_path(&mut self, _: &P) -> Self::LinkPathPackets<'_> {
        core::iter::empty()
    }
    fn hand_back_oldest_ack_eliciting_content(&mut self) -> Option<&SentPacketRecord<I, S, P>> {
        None
    }
    fn discard_expired(&mut self, _: I) {}
}

struct CustomCidFactory(SequenceMapConnectionIdFactory);

impl ConnectionIdFactory for CustomCidFactory {
    type Config = <SequenceMapConnectionIdFactory as ConnectionIdFactory>::Config;

    fn new(config: &Self::Config) -> Self {
        Self(SequenceMapConnectionIdFactory::new(config))
    }
}

impl<Id, I, R> LocalConnectionIdFactory<Id, I, R> for CustomCidFactory
where
    SequenceMapConnectionIdFactory: LocalConnectionIdFactory<Id, I, R>,
{
    type Local = <SequenceMapConnectionIdFactory as LocalConnectionIdFactory<Id, I, R>>::Local;

    fn create_local(&mut self, start: LocalConnectionIdStart<R>) -> Self::Local {
        self.0.create_local(start)
    }
}

impl<Id, I, R: ResetTokenRegistrar> DestinationConnectionIdFactory<Id, I, R> for CustomCidFactory
where
    SequenceMapConnectionIdFactory: DestinationConnectionIdFactory<Id, I, R>,
{
    type Destination =
        <SequenceMapConnectionIdFactory as DestinationConnectionIdFactory<Id, I, R>>::Destination;

    fn create_destination(
        &mut self,
        active_limit: sakuya_wire_v1::transport_parameters::integer::ActiveConnectionIdLimit,
    ) -> Self::Destination {
        self.0.create_destination(active_limit)
    }
}

#[derive(Default)]
struct CustomNoViablePathPolicy;

impl<K, Id, I: Ord + Copy> NoViablePathPolicy<K, Id, I> for CustomNoViablePathPolicy {
    fn on_no_viable_path<'a>(
        &mut self,
        context: NoViablePathContext<
            'a,
            K,
            Id,
            I,
            impl Iterator<Item = RemainingLinkPath<'a, K, Id, I>>,
        >,
    ) -> NoViablePathDecision<I> {
        CloseWithoutPath.on_no_viable_path(context)
    }
}

#[derive(Default)]
struct CustomMigrationPolicy;

// ---- Hosts ----

#[test]
fn macro_paths_and_parameters_do_not_capture_host_names() {
    use sakuya_connection_defaults as choices;

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct I;
    impl ApplicationClose for I {
        fn code(&self) -> ApplicationErrorCode {
            ApplicationErrorCode::default()
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct L;
    impl ApplicationClose for L {
        fn code(&self) -> ApplicationErrorCode {
            ApplicationErrorCode::default()
        }
    }

    struct T;
    choices::host_choices!(impl for T {
        common {
            type ApplicationError = I;
        }
    });
    struct U;
    choices::host_choices!(impl for U {
        common {
            type ApplicationError = L;
        }
    });
    let _ = (T, U);
}

struct Host;
extension_choices!(impl for Host {});

struct CoreDefaultHost;
host_choices!(impl for CoreDefaultHost {
    common {
        type ApplicationError = TestAppError;
    }
});

struct StateOnlyHost;
host_choices!(impl for StateOnlyHost {});

impl<T: ConnectionChoices + ?Sized> CommonHostChoices<T> for StateOnlyHost {
    type ApplicationError = TestAppError;
}

struct FullOverrideHost;
host_choices!(impl for FullOverrideHost {
    state {
        type MigrationPolicy = CustomMigrationPolicy;
        type NoViablePathPolicy<K> = CustomNoViablePathPolicy;
        type ConnectionIdFactory = CustomCidFactory;
        type SendJournals<S, P> = CustomSendJournals<S, P>;
        type AckObligation = CustomAckObligation;
        type Recovery<V> = NewRenoRecoveryFactory<V>;
        type CryptoSendBuffer = CustomCryptoSendBuffer;
        type CryptoReceiveBuffer = FragmentedCryptoReceiveBuffer;
    }
    common {
        type Events<L> = CustomEvents;
        type Streams = OwnedStreamSetFamily;
        type SendStrategy<I> = CustomSendStrategy<I>;
        type ResumedParametersPolicy = CustomResumedPolicy;
        type ImmediateClosePolicy = CustomClosePolicy;
        type ApplicationError = TestAppError;
    }
});

struct ExplicitBoundGatHost;
host_choices!(impl for ExplicitBoundGatHost {
    common {
        type ApplicationError = TestAppError;
        type SendStrategy<I: SendStrategyTypes> = CustomSendStrategy<I>;
        type Events<L> = CustomEvents;
    }
    state {
        type Recovery<V: Clone + Eq + core::fmt::Debug + 'static> = NewRenoRecoveryFactory<V>;
        type SendJournals<S: 'static, P: Clone + Eq + core::fmt::Debug + 'static> =
            CustomSendJournals<S, P>;
        type NoViablePathPolicy<K: LogicalPathKey> = CustomNoViablePathPolicy;
    }
});

#[test]
fn host_choices_defaults_and_overrides_match_core_traits() {
    #[expect(dead_code, reason = "compile-time trait projection assertion")]
    trait AssertCommonDefaults<T: ConnectionChoices + ?Sized, I: SendStrategyTypes>:
        CommonHostChoices<
            T,
            ApplicationError = TestAppError,
            ImmediateClosePolicy = PassThroughImmediateClosePolicy,
            ResumedParametersPolicy = UseConfiguredParameters,
            SendStrategy<I> = RankedSendStrategy<I>,
            Streams = LockedStreamSetFamily,
            Events<()> = NoEvents,
        >
    {
    }
    impl<T: ConnectionChoices + ?Sized, I: SendStrategyTypes> AssertCommonDefaults<T, I>
        for CoreDefaultHost
    {
    }
    impl<T: ConnectionChoices + ?Sized, I: SendStrategyTypes> AssertCommonDefaults<T, I>
        for StateOnlyHost
    {
    }

    #[expect(dead_code, reason = "compile-time trait projection assertion")]
    trait AssertStateDefaults<T: StateMakerChoices + ?Sized>:
        StateHostChoices<
            T,
            CryptoReceiveBuffer = PagedReceiveBuffer<4096>,
            CryptoSendBuffer = OffsetMapCryptoSendBuffer,
            Recovery<u32> = CubicRecoveryFactory<u32>,
            AckObligation = Rfc9000AckObligation<InstantOf<T>>,
            SendJournals<(), u32> = DequeSendJournals<InstantOf<T>, (), u32>,
            ConnectionIdFactory = SequenceMapConnectionIdFactory,
            NoViablePathPolicy<()> = CloseWithoutPath,
            MigrationPolicy = Rfc9000MigrationPolicy,
        >
    {
    }
    impl<T: StateMakerChoices + ?Sized> AssertStateDefaults<T> for CoreDefaultHost {}
    impl<T: StateMakerChoices + ?Sized> AssertStateDefaults<T> for StateOnlyHost {}

    #[expect(dead_code, reason = "compile-time trait projection assertion")]
    trait AssertCommonOverrides<T: ConnectionChoices + ?Sized, I: SendStrategyTypes>:
        CommonHostChoices<
            T,
            ApplicationError = TestAppError,
            ImmediateClosePolicy = CustomClosePolicy,
            ResumedParametersPolicy = CustomResumedPolicy,
            SendStrategy<I> = CustomSendStrategy<I>,
            Streams = OwnedStreamSetFamily,
            Events<()> = CustomEvents,
        >
    {
    }
    impl<T: ConnectionChoices + ?Sized, I: SendStrategyTypes> AssertCommonOverrides<T, I>
        for FullOverrideHost
    {
    }

    #[expect(dead_code, reason = "compile-time trait projection assertion")]
    trait AssertStateOverrides<T: StateMakerChoices + ?Sized>:
        StateHostChoices<
            T,
            CryptoReceiveBuffer = FragmentedCryptoReceiveBuffer,
            CryptoSendBuffer = CustomCryptoSendBuffer,
            Recovery<u32> = NewRenoRecoveryFactory<u32>,
            AckObligation = CustomAckObligation,
            SendJournals<(), u32> = CustomSendJournals<(), u32>,
            ConnectionIdFactory = CustomCidFactory,
            NoViablePathPolicy<()> = CustomNoViablePathPolicy,
            MigrationPolicy = CustomMigrationPolicy,
        >
    {
    }
    impl<T: StateMakerChoices + ?Sized> AssertStateOverrides<T> for FullOverrideHost {}

    #[expect(dead_code, reason = "compile-time trait projection assertion")]
    trait AssertExplicitBoundGat<T: StateMakerChoices + ?Sized, I: SendStrategyTypes>:
        CommonHostChoices<
            T,
            ApplicationError = TestAppError,
            SendStrategy<I> = CustomSendStrategy<I>,
            Events<()> = CustomEvents,
        > + StateHostChoices<
            T,
            Recovery<u32> = NewRenoRecoveryFactory<u32>,
            SendJournals<(), u32> = CustomSendJournals<(), u32>,
            NoViablePathPolicy<()> = CustomNoViablePathPolicy,
        >
    {
    }
    impl<T: StateMakerChoices + ?Sized, I: SendStrategyTypes> AssertExplicitBoundGat<T, I>
        for ExplicitBoundGatHost
    {
    }
    let _ = core::any::type_name::<Host>();
}

// ---- Optional extension tests ----

#[cfg(feature = "datagram")]
#[test]
fn datagram_queue_override_is_local_to_its_host() {
    use sakuya_connection_datagram::{
        DatagramChoices, locked::LockedDatagramQueuesFamily, owned::OwnedDatagramQueuesFamily,
    };
    struct Locked;
    extension_choices!(impl for Locked {
        datagram { type DatagramQueues = LockedDatagramQueuesFamily; }
    });
    struct HostDatagram;
    host_choices!(impl for HostDatagram {
        datagram {
            type ResumedParametersPolicy = CustomResumedPolicy;
            type DatagramQueues = LockedDatagramQueuesFamily;
        }
    });
    fn owned<H: DatagramChoices<DatagramQueues = OwnedDatagramQueuesFamily>>() {}
    fn locked<
        H: DatagramChoices<
                DatagramQueues = LockedDatagramQueuesFamily,
                ResumedParametersPolicy = UseConfiguredParameters,
            >,
    >() {
    }
    fn custom<
        H: DatagramChoices<
                DatagramQueues = LockedDatagramQueuesFamily,
                ResumedParametersPolicy = CustomResumedPolicy,
            >,
    >() {
    }
    owned::<Host>();
    owned::<CoreDefaultHost>();
    locked::<Locked>();
    custom::<HostDatagram>();
}

#[cfg(feature = "reset_stream_at")]
#[test]
fn reset_stream_at_defaults_and_override() {
    use sakuya_connection_reset_stream_at::ResetStreamAtChoices;

    struct CustomReset;
    extension_choices!(impl for CustomReset {
        reset_stream_at { type ResumedParametersPolicy = CustomResumedPolicy; }
    });
    struct HostReset;
    host_choices!(impl for HostReset {
        reset_stream_at { type ResumedParametersPolicy = CustomResumedPolicy; }
    });

    fn default<H: ResetStreamAtChoices<ResumedParametersPolicy = UseConfiguredParameters>>() {}
    fn custom<H: ResetStreamAtChoices<ResumedParametersPolicy = CustomResumedPolicy>>() {}
    default::<Host>();
    default::<CoreDefaultHost>();
    custom::<CustomReset>();
    custom::<HostReset>();
}

#[cfg(feature = "multipath")]
mod multipath_tests {
    use super::*;
    use core::ops::{Add, Sub};
    use sakuya_connection_multipath::{
        MultipathChoices,
        paths::{
            budget::{Demand, OnePathAtATime, PathLimitPolicy},
            unanswered_abandon::{
                RetainUnansweredPath, UnansweredPathAbandonContext, UnansweredPathAbandonDecision,
                UnansweredPathAbandonPolicy,
            },
        },
    };
    use sakuya_wire_multipath::path_id::PathId;

    struct CustomPathLimit;
    impl PathLimitPolicy for CustomPathLimit {
        fn increase(&mut self, _: Demand, current: PathId, _: PathId) -> PathId {
            current
        }
    }

    struct CustomAbandonPolicy<I>(PhantomData<fn() -> I>);
    impl<I> Default for CustomAbandonPolicy<I> {
        fn default() -> Self {
            Self(PhantomData)
        }
    }
    impl<I> UnansweredPathAbandonPolicy<I> for CustomAbandonPolicy<I> {
        fn on_unanswered_path_abandon(
            &mut self,
            _: UnansweredPathAbandonContext<I>,
        ) -> UnansweredPathAbandonDecision<I> {
            UnansweredPathAbandonDecision::Retain
        }
    }

    #[test]
    fn multipath_defaults_and_gat_overrides() {
        struct MpExt;
        extension_choices!(impl for MpExt {
            multipath {
                type UnansweredPathAbandonPolicy<I> = CustomAbandonPolicy<I>;
                type PathLimitPolicy = CustomPathLimit;
            }
        });

        struct MpHost;
        host_choices!(impl for MpHost {
            multipath {
                type PathLimitPolicy = CustomPathLimit;
                type UnansweredPathAbandonPolicy<I> = CustomAbandonPolicy<I>;
            }
            common {
                type ApplicationError = TestAppError;
            }
        });

        struct MpExplicitBoundHost;
        host_choices!(impl for MpExplicitBoundHost {
            multipath {
                type UnansweredPathAbandonPolicy<
                    I: Ord
                        + Copy
                        + Add<Duration, Output = I>
                        + Sub<Output = Duration>
                        + core::fmt::Debug
                        + 'static,
                > = CustomAbandonPolicy<I>;
            }
        });

        fn assert_defaults<
            H: MultipathChoices<
                    PathLimitPolicy = OnePathAtATime,
                    UnansweredPathAbandonPolicy<Duration> = RetainUnansweredPath,
                >,
        >() {
        }
        fn assert_custom<
            H: MultipathChoices<
                    PathLimitPolicy = CustomPathLimit,
                    UnansweredPathAbandonPolicy<Duration> = CustomAbandonPolicy<Duration>,
                >,
        >() {
        }
        fn assert_explicit_bound<
            H: MultipathChoices<
                    PathLimitPolicy = OnePathAtATime,
                    UnansweredPathAbandonPolicy<Duration> = CustomAbandonPolicy<Duration>,
                >,
        >() {
        }

        assert_defaults::<Host>();
        assert_defaults::<CoreDefaultHost>();
        assert_custom::<MpExt>();
        assert_custom::<MpHost>();
        assert_explicit_bound::<MpExplicitBoundHost>();
    }
}

#[cfg(all(
    feature = "datagram",
    feature = "reset_stream_at",
    feature = "multipath"
))]
#[test]
fn all_groups_out_of_order_for_both_macros() {
    use sakuya_connection_datagram::{DatagramChoices, locked::LockedDatagramQueuesFamily};
    use sakuya_connection_multipath::{
        MultipathChoices,
        paths::{budget::OnePathAtATime, unanswered_abandon::RetainUnansweredPath},
    };
    use sakuya_connection_reset_stream_at::ResetStreamAtChoices;

    struct AllHost;
    host_choices!(impl for AllHost {
        multipath { type PathLimitPolicy = OnePathAtATime; }
        reset_stream_at { type ResumedParametersPolicy = CustomResumedPolicy; }
        state { type Recovery<V> = NewRenoRecoveryFactory<V>; }
        datagram { type DatagramQueues = LockedDatagramQueuesFamily; }
        common {
            type Events<L> = CustomEvents;
            type ApplicationError = TestAppError;
        }
    });

    struct AllExt;
    extension_choices!(impl for AllExt {
        multipath { type PathLimitPolicy = OnePathAtATime; }
        datagram { type ResumedParametersPolicy = CustomResumedPolicy; }
        reset_stream_at { type ResumedParametersPolicy = CustomResumedPolicy; }
    });
    impl<T: ConnectionChoices + ?Sized> CommonHostChoices<T> for AllExt {
        type ApplicationError = TestAppError;
    }
    impl<T: StateMakerChoices + ?Sized> StateHostChoices<T> for AllExt {}

    fn check_all<
        H: DatagramChoices<DatagramQueues = LockedDatagramQueuesFamily>
            + ResetStreamAtChoices<ResumedParametersPolicy = CustomResumedPolicy>
            + MultipathChoices<
                PathLimitPolicy = OnePathAtATime,
                UnansweredPathAbandonPolicy<Duration> = RetainUnansweredPath,
            >,
    >() {
    }
    check_all::<AllHost>();

    fn check_ext<
        H: DatagramChoices<ResumedParametersPolicy = CustomResumedPolicy>
            + ResetStreamAtChoices<ResumedParametersPolicy = CustomResumedPolicy>
            + MultipathChoices<PathLimitPolicy = OnePathAtATime>,
    >() {
    }
    check_ext::<AllExt>();
}

#[test]
fn gat_trailing_commas_and_double_open_angle_bounds_parse() {
    trait Nested {
        type Inner;
    }
    impl<X> Nested for X {
        type Inner = X;
    }

    trait AcceptNested<X> {}
    impl<A, B> AcceptNested<B> for A {}

    struct TrailingCommaHost;
    host_choices!(impl for TrailingCommaHost {
        common {
            type ApplicationError = TestAppError;
            type Events<L,> = CustomEvents;
        }
        state {
            type Recovery<V,> = NewRenoRecoveryFactory<V>;
            type SendJournals<S, P,> = CustomSendJournals<S, P>;
        }
    });

    struct DoubleAngleBoundHost;
    host_choices!(impl for DoubleAngleBoundHost {
        common {
            type ApplicationError = TestAppError;
        }
        state {
            type Recovery<
                V: Clone + Eq + core::fmt::Debug + AcceptNested<<V as Nested>::Inner> + 'static,
            > = NewRenoRecoveryFactory<V>;
        }
    });

    #[expect(dead_code, reason = "compile-time trait projection assertion")]
    trait AssertTrailingComma<T: StateMakerChoices + ?Sized>:
        CommonHostChoices<T, Events<()> = CustomEvents>
        + StateHostChoices<
            T,
            Recovery<u32> = NewRenoRecoveryFactory<u32>,
            SendJournals<(), u32> = CustomSendJournals<(), u32>,
        >
    {
    }
    impl<T: StateMakerChoices + ?Sized> AssertTrailingComma<T> for TrailingCommaHost {}

    #[expect(dead_code, reason = "compile-time trait projection assertion")]
    trait AssertDoubleAngle<T: StateMakerChoices + ?Sized>:
        StateHostChoices<T, Recovery<u32> = NewRenoRecoveryFactory<u32>>
    {
    }
    impl<T: StateMakerChoices + ?Sized> AssertDoubleAngle<T> for DoubleAngleBoundHost {}
}

#[cfg(feature = "grease_quic_bit")]
#[test]
fn grease_policy_is_available_from_both_macros() {
    use sakuya_connection_grease_quic_bit::{GreaseQuicBitChoices, RandomQuicBitPolicy};
    struct Explicit;
    struct Implicit;
    sakuya_connection_defaults::extension_choices!(impl for Explicit{grease_quic_bit{type QuicBitPolicy=RandomQuicBitPolicy;}});
    sakuya_connection_defaults::host_choices!(impl for Implicit{});
    fn check<T: GreaseQuicBitChoices<QuicBitPolicy = RandomQuicBitPolicy>>() {}
    check::<Explicit>();
    check::<Implicit>();
}
