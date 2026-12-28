//! What the test targets that run a real client and a real server over
//! routed in-memory links share: an external part that stands for the host
//! (the claims of paths need the authority of a part outside the
//! connection), the issuer of routed connection IDs, the choices of the
//! pair, and the arguments of version 1.

use core::{fmt, marker::PhantomData};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    sync::Arc,
};

use crate::{
    CLIENT_DCID, Routing, TestClock, TestLink, TestReceiver, cid, common,
    fixtures::{Datagram, Posting, RECEIVE_AREA_BYTES, Target},
    ms,
};
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{
    call::Composition,
    driver::{Driver, ExternalAuthority},
    id::Numbered,
    nitori_hetero::{List, sum::Sum0},
    part,
};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::{PartKeeps, RetainPart, Retained},
    connection_id::local::{ConnectionIdGenerationError, ConnectionIdIssuer, IssuedConnectionId},
    dispatch::FrameFieldsErrorPart,
    error::{ConnectionErrorPart, ConnectionErrorsOf},
    frame_source::{FrameSourcePart, PacketKind},
    protocol::{Protocol, ProtocolStep},
    send_strategy::SendIntentPart,
    start::{PartStart, PartStarts},
    v1::{
        self, Choices,
        amplification::{AddressValidation, AntiAmplificationFactor},
        close::TransportClose,
        connection_ids::{FirstLocalConnectionId, LocalConnectionIdIssuer, delivery::PathDelivery},
        crypto::CryptoReceiveCapacities,
        events::SharedEventsPart,
        first_flight::FirstFlight,
        input::InitialPathReceiver,
        link::LinkFacts,
        streams::{StreamSetFamily, owned::OwnedStreamSetFamily},
    },
};
use sakuya_connection_multipath::MultipathChoices;
use sakuya_datagram_routing_v1::{
    claim::{
        finish::ReleaseUnclaimed,
        queue::{
            DatagramDeliveryQueue as _, RefCellDatagramDeliveryPoster, RefCellDatagramDeliveryQueue,
        },
    },
    route::{
        association::{MatchAssociation, PacketForms, RouteMatcher},
        index::{HashMapRouteEntryRegistration, HashMapRouteIndex, RouteIndex as _},
    },
};
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_recovery_v1::{loss::LossThresholds, receive_journals::MaxAckRanges};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{In, List0};
use sakuya_wire::version::Version;
use sakuya_wire_v1::{
    connection_id::{ConnectionId, NonEmptyCid, StatelessResetToken},
    encryption_level::EncryptionLevel,
    frame::set::{FrameKind, FrameSetPart, FrameTypeValues},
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

/// The external part the tests claim paths with.
pub mod mock_ext {
    use super::*;
    use bytes::Buf;
    use nitori_bytes::SplitTo;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct MockAuth;

    #[derive(Debug, Numbered)]
    pub struct Part;

    impl ExternalAuthority for Part {
        type Authority = MockAuth;
    }

    pub use crate::__mock_ext_part_entry as Part;

    #[derive(Debug)]
    pub struct MockExtError;

    impl fmt::Display for MockExtError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("mock extension error")
        }
    }

    impl core::error::Error for MockExtError {}

    impl TransportClose for MockExtError {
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

    impl<T, P, Q: Composition> RetainPart<T, P, Q> for Part {
        fn retain(_: &mut Driver<Q>) -> Retained<()> {
            Retained::new()
        }
    }

    impl<L> ConnectionErrorPart<L> for Part {
        type ConnectionError = MockExtError;
    }

    pub struct WithMockExt<Prev>(PhantomData<fn() -> Prev>);

    impl<Prev: Protocol> Protocol for WithMockExt<Prev> {
        type Version = Prev::Version;
        type StreamResets = Prev::StreamResets;
        type LogicalPath = Prev::LogicalPath;
        type OneRttProtection = Prev::OneRttProtection;
        type ApplicationAck = Prev::ApplicationAck;
        type ConnectionIdFrames = Prev::ConnectionIdFrames;
        type QuicBit = Prev::QuicBit;
    }

    impl<Prev: Protocol> ProtocolStep<Prev> for Part {
        type Output = WithMockExt<Prev>;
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
        type FieldsError = MockExtError;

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

        fn read_run<S: Buf + SplitTo>(_: &mut S, type_value: Sum0) -> Result<Sum0, MockExtError> {
            match type_value {}
        }
    }

    impl<L> FrameFieldsErrorPart<L> for Part {
        fn fields_error(error: MockExtError) -> MockExtError {
            error
        }
    }

    pub struct MockExtDriverPart<T, P>(PhantomData<fn() -> (T, P)>);

    impl<T, P> Numbered for MockExtDriverPart<T, P> {
        type Number = <Part as Numbered>::Number;
    }

    part! {
        pub impl<T, P, L> nitori_driver::component::Part<L> for MockExtDriverPart<T, P>
        where
            T: Choices,
            P: sakuya_connection::share::LogicalPathKeys
                + PartStarts<T, P>
                + ConnectionErrorsOf
                + 'static,
        {
            type Args = ();
            type Contributions = List![];
            components [];
        }
    }

    #[allow(
        unused_imports,
        reason = "driver declarations are read by composition!"
    )]
    pub mod driver_declarations {
        #[nitori_driver::reexport_declarations(part)]
        pub use super::MockExtDriverPart;
    }
}

pub type RouteRegistration =
    HashMapRouteEntryRegistration<Target, common::TestLocal, std::hash::RandomState>;

pub struct RoutedIssuer {
    supplied: RefCell<std::vec::IntoIter<RoutedReceiver>>,
    index: HashMapRouteIndex<Target, common::TestLocal, std::hash::RandomState>,
    initial_poster: RefCellDatagramDeliveryPoster<Datagram, TestLink, ReleaseUnclaimed>,
    regs: Vec<RouteRegistration>,
    prefix: u8,
    next: u8,
    /// The versions of the long headers its connection IDs' entries match.
    versions: Vec<Version>,
    /// The length of the connection IDs the paths' deliveries issue.
    delivered_length: usize,
}

impl RoutedIssuer {
    /// An issuer whose connection IDs are all eight bytes long.
    pub(crate) fn new<R>(
        routing: &Routing<R>,
        initial_poster: RefCellDatagramDeliveryPoster<Datagram, TestLink, ReleaseUnclaimed>,
        prefix: u8,
    ) -> LocalConnectionIdIssuer<Self> {
        Self::with_delivered_length(routing, initial_poster, prefix, 8)
    }

    /// An issuer whose connection IDs are eight bytes long but those the
    /// deliveries of the paths ask for, which are `delivered_length` long.
    pub(crate) fn with_delivered_length<R>(
        routing: &Routing<R>,
        initial_poster: RefCellDatagramDeliveryPoster<Datagram, TestLink, ReleaseUnclaimed>,
        prefix: u8,
        delivered_length: usize,
    ) -> LocalConnectionIdIssuer<Self> {
        Self::with_receivers(
            routing,
            initial_poster,
            prefix,
            delivered_length,
            Vec::new(),
        )
    }

    pub(crate) fn with_receivers<R>(
        routing: &Routing<R>,
        initial_poster: RefCellDatagramDeliveryPoster<Datagram, TestLink, ReleaseUnclaimed>,
        prefix: u8,
        delivered_length: usize,
        supplied: Vec<RoutedReceiver>,
    ) -> LocalConnectionIdIssuer<Self> {
        LocalConnectionIdIssuer::new(
            Self {
                supplied: RefCell::new(supplied.into_iter()),
                index: routing.router.index().clone(),
                initial_poster,
                regs: Vec::new(),
                prefix,
                next: 0,
                versions: routing.versions.clone(),
                delivered_length,
            },
            Some(()),
        )
    }

    #[allow(
        clippy::arc_with_non_send_sync,
        reason = "the in-memory routing domain runs on the test thread"
    )]
    fn issue_to(
        &mut self,
        poster: RefCellDatagramDeliveryPoster<Datagram, TestLink, ReleaseUnclaimed>,
        length: usize,
    ) -> Result<IssuedConnectionId<()>, ConnectionIdGenerationError> {
        self.next = self
            .next
            .checked_add(1)
            .ok_or(ConnectionIdGenerationError::Exhausted)?;
        let mut bytes = vec![0; length];
        bytes[..2].copy_from_slice(&[self.prefix, self.next]);
        let id = NonEmptyCid::new(ConnectionId::new(&bytes).expect("a valid length"))
            .expect("non-empty CID");
        let token = StatelessResetToken::new([self.prefix.wrapping_add(self.next); 16]);
        let reg = self.index.register(
            RouteMatcher::for_versions(
                MatchAssociation::LocalCid(id),
                PacketForms::ALL,
                self.versions.iter().copied(),
            ),
            Arc::new(Posting(poster)) as Arc<Target>,
        );
        self.regs.push(reg);
        Ok(IssuedConnectionId {
            id,
            token,
            registration: (),
        })
    }
}

impl ConnectionIdIssuer for RoutedIssuer {
    type Registration = ();

    fn issue(&mut self) -> Result<IssuedConnectionId<()>, ConnectionIdGenerationError> {
        let poster = self.initial_poster.clone();
        self.issue_to(poster, 8)
    }
}

pub struct RoutedReceiver {
    pub queue: RefCell<TestReceiver>,
    pub probe: Option<RegistrationProbe>,
}

pub struct RegistrationProbe {
    pub minimum: usize,
    pub cached: bytes::Bytes,
    pub first_id: Rc<Cell<Option<NonEmptyCid>>>,
}

impl RoutedReceiver {
    fn plain(queue: TestReceiver) -> Self {
        Self {
            queue: RefCell::new(queue),
            probe: None,
        }
    }
}

impl v1::input::LogicalPathDatagramReceiver<TestLink> for RoutedReceiver {
    type Handoff = ReleaseUnclaimed;
    type Locked<'a> =
        <TestReceiver as v1::input::LogicalPathDatagramReceiver<TestLink>>::Locked<'a>;

    fn lock(&mut self) -> Self::Locked<'_> {
        sakuya_datagram_routing_v1::claim::queue::DatagramDeliveryQueue::lock(self.queue.get_mut())
    }
}

pub struct RoutedDelivery {
    poster: RefCellDatagramDeliveryPoster<Datagram, TestLink, ReleaseUnclaimed>,
    first_id: Option<Rc<Cell<Option<NonEmptyCid>>>>,
}

impl PathDelivery<RoutedReceiver, RoutedIssuer> for RoutedDelivery {
    fn new_receiver(issuer: &RoutedIssuer) -> Option<RoutedReceiver> {
        Some(issuer.supplied.borrow_mut().next().unwrap_or_else(|| {
            RoutedReceiver::plain(
                RefCellDatagramDeliveryQueue::new(RECEIVE_AREA_BYTES)
                    .expect("valid queue capacity"),
            )
        }))
    }

    fn for_receiver(receiver: &RoutedReceiver) -> Self {
        let mut queue = receiver.queue.borrow_mut();
        let first_id = receiver.probe.as_ref().map(|probe| {
            // This is the last point before the path can register a CID.
            // A successful check leaves the live queue unchanged.
            let mut area = queue.lock();
            assert!(!area.ensure_byte_capacity(probe.minimum).unwrap());
            assert_eq!(area.front().unwrap().bytes(), probe.cached.as_ref());
            probe.first_id.clone()
        });
        Self {
            poster: queue.poster(),
            first_id,
        }
    }

    fn issue(
        &self,
        issuer: &mut RoutedIssuer,
    ) -> Result<IssuedConnectionId<()>, ConnectionIdGenerationError> {
        let issued = issuer.issue_to(self.poster.clone(), issuer.delivered_length)?;
        if let Some(first) = &self.first_id
            && first.get().is_none()
        {
            first.set(Some(issued.id));
        }
        Ok(issued)
    }
}

/// The choices [`ExtChoices`] names and holds none of.
type Named<S, Ev, St> = fn() -> (S, Ev, St);

/// Choices for a side or its marker `S`, with event receiver `Ev` and stream
/// sets of the kind `St`.
pub struct ExtChoices<S, Ev = common::events::RecordingEvents, St = OwnedStreamSetFamily>(
    PhantomData<Named<S, Ev, St>>,
);

/// Keep the full server configuration type out of the choices repeated
/// throughout the generated drivers. Only the associated side needs it.
pub struct ServerRole;

impl<
    Ev: v1::events::ConnectionEvents<core::time::Duration> + 'static,
    St: StreamSetFamily + 'static,
> v1::common_choices::V1Choices for ExtChoices<ServerRole, Ev, St>
{
    type Side = v1::Server<crate::fixtures::ServerConfiguration, common::TestNewTokenIssuer>;
    type Host = Self;
}

impl<
    S: 'static,
    Ev: v1::events::ConnectionEvents<core::time::Duration> + 'static,
    St: StreamSetFamily + 'static,
> ConnectionChoices for ExtChoices<S, Ev, St>
{
    type Clock = TestClock;
    type Link = TestLink;
}

impl<
    S: v1::Side + 'static,
    Ev: v1::events::ConnectionEvents<core::time::Duration> + 'static,
    St: StreamSetFamily + 'static,
> v1::common_choices::V1Choices for ExtChoices<S, Ev, St>
{
    type Side = S;
    type Host = Self;
}

impl<
    S: 'static,
    Ev: v1::events::ConnectionEvents<core::time::Duration> + 'static,
    St: StreamSetFamily + 'static,
> v1::state_choices::StateMakerChoices for ExtChoices<S, Ev, St>
{
    type Crypto = AwsLcBackend;
    type ResetTokenRegistry = common::TestResetTokenRegistry;
    type ConnectionIdIssuer = RoutedIssuer;
}

impl<
    S: 'static,
    Ev: v1::events::ConnectionEvents<core::time::Duration> + 'static,
    St: StreamSetFamily + 'static,
> v1::MakerChoices for ExtChoices<S, Ev, St>
{
    type Receiver = RoutedReceiver;
    type PathDelivery = RoutedDelivery;
}

impl<
    S: 'static,
    Ev: v1::events::ConnectionEvents<core::time::Duration> + 'static,
    St: StreamSetFamily + 'static,
> v1::common_choices::CommonHostChoices<Self> for ExtChoices<S, Ev, St>
{
    type ApplicationError = common::AppClose;
    type SendStrategy<I: sakuya_connection::send_strategy::SendStrategyTypes> =
        sakuya_connection::send_strategy::ranked::RankedSendStrategy<I>;
    type ImmediateClosePolicy = common::TestImmediateClosePolicy;
    type Events<L> = Ev;
    type Streams = St;
}

impl<
    S: 'static,
    Ev: v1::events::ConnectionEvents<core::time::Duration> + 'static,
    St: StreamSetFamily + 'static,
> v1::state_choices::StateHostChoices<Self> for ExtChoices<S, Ev, St>
{
    type CryptoSendBuffer = sakuya_connection::v1::crypto::send::OffsetMapCryptoSendBuffer;
    type NoViablePathPolicy<K: sakuya_connection::layer::LogicalPathKey> =
        sakuya_connection::v1::path_availability::CloseWithoutPath;
    type ConnectionIdFactory = common::TestConnectionIdFactory;
    type MigrationPolicy = common::TestMigrationPolicy;
}

impl<
    S: 'static,
    Ev: v1::events::ConnectionEvents<core::time::Duration> + 'static,
    St: StreamSetFamily + 'static,
> MultipathChoices for ExtChoices<S, Ev, St>
{
}

#[allow(clippy::too_many_arguments)]
pub fn ext_args<T, P: sakuya_connection::share::LogicalPathKeys, V>(
    side: <T::Side as v1::Side>::Start,
    validation: AddressValidation,
    crypto_receive: CryptoReceiveCapacities,
    first_flight: FirstFlight<T, V>,
    receiver: TestReceiver,
    routing: &Routing<impl Sized>,
    issuer: LocalConnectionIdIssuer<RoutedIssuer>,
    first_local_connection_id: FirstLocalConnectionId,
) -> v1::ConnectionArgs<T, P, V>
where
    T: Choices<
            Crypto = AwsLcBackend,
            Link = TestLink,
            Receiver = RoutedReceiver,
            ResetTokenRegistry = common::TestResetTokenRegistry,
            ConnectionIdIssuer = RoutedIssuer,
            Host: v1::HostChoices<
                T,
                ConnectionIdFactory = common::TestConnectionIdFactory,
                ImmediateClosePolicy = common::TestImmediateClosePolicy,
                ResumedParametersPolicy = v1::parameters::UseConfiguredParameters,
                ApplicationError = common::AppClose,
            >,
        >,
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
        StreamCount::new(4).expect("stream count"),
    ));
    parameters.set(ActiveConnectionIdLimit::new(VarInt::from_u32(4)).expect("at least 2"));
    v1::ConnectionArgs {
        common: v1::common_args::CommonConnectionArgs {
            client_dcid: cid(&CLIENT_DCID),
            original_destination_connection_id: None,
            anti_amplification: AntiAmplificationFactor::new(3).expect("3 is a factor"),
            transport_parameters: parameters.known,
            first_link: LinkFacts { validation },
            resumed_parameters_policy: v1::parameters::UseConfiguredParameters,
            stream_set: Default::default(),
            events: Default::default(),
        },
        state: v1::state_args::StateConnectionArgs {
            crypto: AwsLcBackend,
            recovery: Default::default(),
            loss_thresholds: LossThresholds::recommended(ms(1)).expect("1ms thresholds"),
            max_ack_ranges: MaxAckRanges::DEFAULT,
            key_update: Default::default(),
            crypto_receive,
            connection_id_factory:
                sakuya_connection::connection_id::sequence_map::SequenceMapDestinationConnectionIdStrategyConfig::new(8),
            reset_token_registry: routing.reset_tokens.clone(),
            local_connection_id_issuer: issuer,
            first_local_connection_id,
        },
        side,
        first_flight,
        initial_receiver: InitialPathReceiver::new(RoutedReceiver::plain(receiver)),
        initial_destination_registration: None,
        max_datagrams_per_poll: core::num::NonZeroUsize::new(16).expect("not zero"),
        max_held_inputs: 16,
        max_held_input_bytes: 64 << 10,
        max_datagrams_per_send: core::num::NonZeroUsize::new(16).expect("not zero"),
        immediate_close_policy: common::TestImmediateClosePolicy,
    }
}

#[doc(hidden)]
#[macro_export]
macro_rules! __mock_ext_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! { $($state)* [ext {
            use $crate::ext_fixture::mock_ext::driver_declarations::*;
        } [MockExtDriverPart<Choices, Protocol>] [empty] []] }
    };
}
