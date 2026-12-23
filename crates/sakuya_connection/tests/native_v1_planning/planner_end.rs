//! Regression tests for planner cleanup when `SendStrategyCore` ends.

use core::{
    cell::RefCell,
    fmt,
    marker::PhantomData,
    task::{Context, Poll},
    time::Duration,
};
use std::thread_local;

use bytes::Buf;
use nitori_bytes::SplitTo;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{
    call::Composition,
    capability::{Contribute, Contribution, EachRun},
    component::Part as DriverPart,
    driver::Driver,
    id::Numbered,
    need::{Pos, View},
    nitori_hetero::{List, list, list::Append as _, list::List0, position::In, sum::Sum0},
    request::NodeRequest,
};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::{ConnectionDriver, PartKeeps, RetainPart, Retained},
    dispatch::FrameFieldsErrorPart,
    error::ConnectionErrorPart,
    frame_source::{FrameSourcePart, PacketKind},
    kind::{
        self, BeforeDraining, Connection, ConnectionRequest, LinkPath, LinkPathStart, LogicalPath,
        Open, PathEntry, Recovery, SendSide,
    },
    part::BasePartIndex,
    protocol::{Protocol, ProtocolStep},
    role::{ActiveLinkPath, LinkPathInitialRole, derive_link_path_role, driver::LinkPathExpiry},
    send_strategy::{
        AnyActiveLinkPath, DatagramLimits, DriverContent, InjectSendIntent, LinkPathRoleKind,
        LinkPathSendPlanner, Observe, PacketOverheads, PlanChange, PlannedDatagram, SendIntentPart,
        SendIntentsOf, SendStrategy, SendStrategyTypes, SharedSendStrategy,
        congestion_window::{AnswerCongestionWindow, LinkPathCongestionWindow},
        ranked::{
            RankedIntent, RankedLinkPathSendPlanner, RankedSendIntake, RankedSendPublisher,
            RankedSendStrategy,
        },
    },
    share::SoleLogicalPath,
    start::{PartStart, PartStarts},
    v1::{
        self,
        advancing::cancel_driver::HandshakeCancellation,
        amplification::{AddressValidation, AntiAmplificationFactor},
        close::TransportClose,
        common_choices::{CommonHostChoices, V1Choices},
        driver_declarations::EndedIntentFeedback,
        events::SharedEventsPart,
        first_flight::FirstFlight,
        new_token::ServerOnlyStart,
        send::AckIntent,
        state_choices::{StateHostChoices, StateMakerChoices},
    },
};
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_var_int::VarInt;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::set::{FrameKind, FrameSetPart, FrameTypeValues},
    parameters::{KeyedParameter, ParameterOffset, ParametersPart},
    role::Role,
    transport_error::TransportErrorCode,
    transport_parameters::TransportParameterSpace,
};

use super::*;

thread_local! {
    static ENDED_COUNTS: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
    static UNFULFILLED: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

fn reset_probe() {
    ENDED_COUNTS.with(|counts| counts.borrow_mut().clear());
    UNFULFILLED.with(|log| log.borrow_mut().clear());
}

fn ended_counts() -> Vec<usize> {
    ENDED_COUNTS.with(|counts| counts.borrow().clone())
}

fn take_unfulfilled() -> Vec<String> {
    UNFULFILLED.with(|log| core::mem::take(&mut *log.borrow_mut()))
}

fn record_unfulfilled(intent: String) {
    UNFULFILLED.with(|log| log.borrow_mut().push(intent));
}

mod unfulfilled_probe {
    use super::*;

    #[derive(Debug, Numbered)]
    pub struct Part;

    #[derive(Debug)]
    pub struct EmptyError;

    impl fmt::Display for EmptyError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("empty probe extension error")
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

    impl<T, P, Q: Composition> RetainPart<T, P, Q> for Part {
        fn retain(_: &mut Driver<Q>) -> Retained<()> {
            Retained::new()
        }
    }

    impl<L> ConnectionErrorPart<L> for Part {
        type ConnectionError = EmptyError;
    }

    impl<Prev: Protocol> ProtocolStep<Prev> for Part {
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
        type LocalIndex = sakuya_wire::parts::In<0>;
    }

    impl SendIntentPart for Part {
        type SendIntents = Sum0;
        type FrameSources = List0;

        fn intent_item(intent: &Sum0) -> Sum0 {
            match *intent {}
        }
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

        fn read_run<S: Buf + SplitTo>(_: &mut S, type_value: Sum0) -> Result<Sum0, EmptyError> {
            match type_value {}
        }
    }

    impl<L> FrameFieldsErrorPart<L> for Part {
        fn fields_error(error: EmptyError) -> EmptyError {
            error
        }
    }

    pub struct RecordUnfulfilled<P>(PhantomData<fn() -> P>);

    #[nitori_driver::export_needs(export)]
    impl<P> Contribute<EndedIntentFeedback> for RecordUnfulfilled<P> {
        type Needs = List0;
    }

    impl<P> EachRun<EndedIntentFeedback, &P::SendIntents> for RecordUnfulfilled<P>
    where
        P: SendIntentsOf<SendIntents: fmt::Debug>,
    {
        fn each_run<I: Pos>(_: View<'_, Self::Needs, I>, intent: &mut &P::SendIntents) {
            record_unfulfilled(format!("{intent:?}"));
        }
    }

    pub struct ProbeDriverPart<P>(PhantomData<fn() -> P>);

    impl<P> Numbered for ProbeDriverPart<P> {
        type Number = <Part as Numbered>::Number;
    }

    nitori_driver::part! {
        pub impl<P: 'static, L> DriverPart<L> for ProbeDriverPart<P>
        where
            P: SendIntentsOf<SendIntents: fmt::Debug + 'static>,
        {
            type Args = ();
            type Contributions = List![
                Contribution<EndedIntentFeedback, RecordUnfulfilled<P>>,
            ];
            components [];
        }
    }

    #[allow(
        unused_imports,
        reason = "driver declarations are read by composition!"
    )]
    pub mod driver_declarations {
        #[nitori_driver::reexport_declarations(part)]
        pub use super::ProbeDriverPart;
        #[nitori_driver::reexport_declarations(Contribute)]
        pub use super::RecordUnfulfilled;
    }
}

pub struct RecordingEndStrategy<I: SendStrategyTypes> {
    inner: RankedSendStrategy<I>,
    link_paths: usize,
}

impl<I: SendStrategyTypes> Default for RecordingEndStrategy<I> {
    fn default() -> Self {
        Self {
            inner: RankedSendStrategy::new(),
            link_paths: 0,
        }
    }
}

impl<I> SendStrategy<I> for RecordingEndStrategy<I>
where
    I: SendStrategyTypes,
    I::SendIntents: RankedIntent + fmt::Debug + InjectSendIntent<AckIntent, (BasePartIndex, In<0>)>,
    I::LinkPathIdentifier: Clone + PartialEq,
{
    type Destination = AnyActiveLinkPath;
    type LinkPathSendPlanner = RecordingEndPlanner<I>;
    type Publisher = RankedSendPublisher<I>;

    fn add_link_path(
        &mut self,
        id: I::LinkPathIdentifier,
        role: LinkPathRoleKind,
    ) -> RecordingEndPlanner<I> {
        let index = self.link_paths;
        self.link_paths += 1;
        ENDED_COUNTS.with(|counts| {
            let mut counts = counts.borrow_mut();
            if counts.len() <= index {
                counts.resize(index + 1, 0);
            }
        });
        RecordingEndPlanner {
            inner: self.inner.add_link_path(id, role),
            index,
        }
    }

    fn send_keys_available(&mut self, level: EncryptionLevel) -> PlanChange {
        self.inner.send_keys_available(level)
    }

    fn handshake_confirmed(&mut self) -> PlanChange {
        self.inner.handshake_confirmed()
    }

    fn no_more_active_link_paths(
        &mut self,
        reason: sakuya_stream_v1::connection::CloseReason<I::CloseCause>,
    ) {
        self.inner.no_more_active_link_paths(reason);
    }
}

impl<I> AnswerCongestionWindow<I> for RecordingEndStrategy<I>
where
    I: SendStrategyTypes,
    I::SendIntents: RankedIntent + fmt::Debug + InjectSendIntent<AckIntent, (BasePartIndex, In<0>)>,
    I::LinkPathIdentifier: Clone + PartialEq,
{
    fn congestion_window(
        &self,
        destination: &AnyActiveLinkPath,
        link_paths: impl Iterator<Item = LinkPathCongestionWindow<I::LinkPathIdentifier>>,
    ) -> Option<usize> {
        self.inner.congestion_window(destination, link_paths)
    }
}

impl<I> SharedSendStrategy<I> for RecordingEndStrategy<I>
where
    I: SendStrategyTypes,
    I::SendIntents: RankedIntent + fmt::Debug + InjectSendIntent<AckIntent, (BasePartIndex, In<0>)>,
    I::LinkPathIdentifier: Clone + PartialEq,
{
    type Intake = RankedSendIntake<I>;

    fn intake(&mut self) -> RankedSendIntake<I> {
        self.inner.intake()
    }
}

pub struct RecordingEndPlanner<I: SendStrategyTypes> {
    inner: RankedLinkPathSendPlanner<I>,
    index: usize,
}

impl<I: SendStrategyTypes> Observe<DatagramLimits> for RecordingEndPlanner<I> {
    fn observe(&mut self, change: DatagramLimits) -> PlanChange {
        self.inner.observe(change)
    }
}

impl<I: SendStrategyTypes> Observe<PacketOverheads> for RecordingEndPlanner<I> {
    fn observe(&mut self, change: PacketOverheads) -> PlanChange {
        self.inner.observe(change)
    }
}

impl<I> LinkPathSendPlanner<I> for RecordingEndPlanner<I>
where
    I: SendStrategyTypes,
    I::SendIntents: RankedIntent + fmt::Debug + InjectSendIntent<AckIntent, (BasePartIndex, In<0>)>,
    I::LinkPathIdentifier: Clone + PartialEq,
{
    type Core = RecordingEndStrategy<I>;
    type Publisher = RankedSendPublisher<I>;
    type Plan<'a>
        = <RankedLinkPathSendPlanner<I> as LinkPathSendPlanner<I>>::Plan<'a>
    where
        Self: 'a;

    fn poll_plan<'a>(
        &'a mut self,
        core: &'a mut Self::Core,
        published: &mut RankedSendPublisher<I>,
        driver: &'a DriverContent<I::SendIntents>,
        cx: &mut Context<'_>,
    ) -> Poll<PlannedDatagram<Self::Plan<'a>>> {
        self.inner.poll_plan(&mut core.inner, published, driver, cx)
    }

    fn intents_changed(&mut self, published: &mut RankedSendPublisher<I>) -> PlanChange {
        self.inner.intents_changed(published)
    }

    fn role_changed(
        &mut self,
        core: &mut Self::Core,
        role: LinkPathRoleKind,
        ended: &mut impl Extend<I::SendIntents>,
    ) -> PlanChange {
        self.inner.role_changed(&mut core.inner, role, ended)
    }

    fn ended(self, core: &mut Self::Core, ended: &mut impl Extend<I::SendIntents>) {
        ENDED_COUNTS.with(|counts| {
            let mut counts = counts.borrow_mut();
            if counts.len() <= self.index {
                counts.resize(self.index + 1, 0);
            }
            counts[self.index] += 1;
        });
        ended.extend([I::SendIntents::inject(AckIntent::new(
            PacketNumberSpaceKind::Initial,
            10 + self.index,
        ))]);
        self.inner.ended(&mut core.inner, ended);
    }
}

macro_rules! server_choices {
    ($name:ident, $strategy:ty) => {
        pub struct $name;

        impl ConnectionChoices for $name {
            type Clock = TestClock;
            type Link = TestLink;
        }

        impl V1Choices for $name {
            type Side = v1::Server<ServerConfiguration, common::TestNewTokenIssuer>;
            type Host = Self;
        }

        impl StateMakerChoices for $name {
            type Crypto = AwsLcBackend;
            type ResetTokenRegistry = common::TestResetTokenRegistry;
            type ConnectionIdIssuer = common::TestConnectionIdIssuer;
        }

        impl v1::MakerChoices for $name {
            type Receiver = TestReceiver;
        }

        impl CommonHostChoices<Self> for $name {
            type ApplicationError = common::AppClose;
            type SendStrategy<I: SendStrategyTypes> = $strategy;
            type ImmediateClosePolicy = common::TestImmediateClosePolicy;
            type Events<L> = common::events::RecordingEvents;
        }

        impl StateHostChoices<Self> for $name {
            type Recovery<V: Clone + Eq + fmt::Debug + 'static> =
                sakuya_recovery_v1::factory::NewRenoRecoveryFactory<V>;
            type ConnectionIdFactory = common::TestConnectionIdFactory;
            type MigrationPolicy = common::TestMigrationPolicy;
        }
    };
}

server_choices!(EndChoices, RecordingEndStrategy<I>);

#[allow(
    clippy::type_complexity,
    clippy::too_many_arguments,
    reason = "the composition generates constructors and concrete loan types"
)]
mod custom_driver {
    use super::unfulfilled_probe::{Part as ProbePart, driver_declarations::*};
    use super::{EndChoices, TestClock, TestLinkId};
    use nitori_driver::nitori_hetero::list::Append as _;
    use sakuya_connection::{
        clock::ConnectionChoices,
        connection_driver::{ConnectionComposition, ConnectionDriver},
        start::{ConnectionArgsOf, PartStarts},
        v1::{self, driver_declarations::*},
    };

    pub type Protocol = sakuya_wire::parts::List![v1::Part, ProbePart];
    pub type Choices = EndChoices;
    pub struct Q;

    impl ConnectionComposition for Q {
        type Choices = Choices;
        type Protocol = Protocol;
        type Driver = Self;

        fn connection(
            clock: <Choices as ConnectionChoices>::Clock,
            connection: ConnectionArgsOf<Choices, Protocol>,
            path: sakuya_connection::share::PathKey<Protocol>,
            link: <Choices as ConnectionChoices>::Link,
        ) -> v1::handshake::Started<Self> {
            let (starts, args) =
                <Protocol as PartStarts<Choices, Protocol>>::split_inputs(connection);
            ConnectionDriver::<Self>::start(clock, starts, args.append(()), path, link)
        }

        fn drop_driver(
            driver: core::mem::ManuallyDrop<nitori_driver::driver::Driver<Self::Driver>>,
        ) {
            drop(core::mem::ManuallyDrop::into_inner(driver));
        }
    }

    sakuya_connection::__v1_native_calls! {
        for [Q, Choices, Protocol, TestClock, TestLinkId];
        side server [NewTokenSource<super::common::TestNewTokenIssuer>];
        extensions before [];
        after [[ProbeDriverPart<Protocol>] [ProbePart] [empty]];
        retained [NoAdditionalFeedback];
        contributions [];
        extra_parts [];
        scoped {}
    }
}

type EndParts = custom_driver::Protocol;
type EndRoot = Connection<EndChoices, EndParts>;
type EndPath = LogicalPath<EndChoices, EndParts>;
type EndLinkNode = LinkPath<EndChoices, EndParts>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObservedLinkPathRole {
    Active,
    Candidate,
    Settling(Duration),
    Closing(Duration),
    Draining(Duration),
}

struct EndServer {
    driver: ConnectionDriver<custom_driver::Q>,
    _handshake: sakuya_connection::v1::handshake::Handshake<custom_driver::Q>,
    routing: Routing,
    link: TestLinkId,
    outer: Outer,
}

impl EndServer {
    fn new() -> Self {
        common::reset_links();
        common::reset_migration();
        events::reset();
        reset_probe();
        advance_to(ms(0));
        let link = link();
        common::set_link_ceiling(&link, MIN_DATAGRAM_SIZE);
        let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
        let mut inputs = args::<EndChoices, EndParts>(
            ServerOnlyStart::new(common::TestNewTokenIssuer),
            AddressValidation::Validated,
            server_capacities(),
            FirstFlight::Datagrams(Vec::new()),
            receiver,
            &routing,
            first_local(&SERVER_CID, 0x5e),
        );
        inputs.common.anti_amplification = AntiAmplificationFactor::new(2).unwrap();
        let (starts, driver_args) =
            <EndParts as PartStarts<EndChoices, EndParts>>::split_inputs(list![inputs, ()]);
        let driver_args = driver_args.append(());
        let sakuya_connection::v1::handshake::Started {
            mut driver,
            handshake,
        } = ConnectionDriver::<custom_driver::Q>::start(
            TestClock,
            starts,
            driver_args,
            SoleLogicalPath,
            TestLink(link.clone()),
        );
        let open = kind::Open::<EndChoices, EndParts>::at();
        driver
            .operate(&open, |mut view| {
                ViewField::<HandshakeCancellation>::field_mut(&mut view).cancel()
            })
            .unwrap()
            .unwrap();
        Self {
            driver,
            _handshake: handshake,
            routing,
            link,
            outer: Outer::new(),
        }
    }

    fn poll(
        &mut self,
        at: Duration,
    ) -> Poll<sakuya_stream_v1::connection::CloseReason<v1::CloseCauseOf<EndChoices, EndParts>>>
    {
        advance_to(at);
        self.outer.poll(&mut self.driver)
    }

    fn receive(&mut self, at: Duration, packet: Bytes) {
        advance_to(at);
        self.routing.deliver(packet, &self.link);
        assert!(self.poll(at).is_pending());
    }

    fn add_candidate(&mut self, candidate: TestLinkId) {
        common::set_link_ceiling(&candidate, MIN_DATAGRAM_SIZE);
        let here = KeyAddress::<EndRoot, EndRoot>::here();
        self.driver
            .operate(&here, |view| {
                view.requests.push(NodeRequest::new(
                    here.clone(),
                    ConnectionRequest::AddLinkPath {
                        path: SoleLogicalPath,
                        link: candidate.clone(),
                        start: LinkPathStart {
                            link: TestLink(candidate),
                            role: LinkPathInitialRole::Candidate {
                                activate_on_validation: false,
                            },
                            peer_switched_local_id: false,
                            amplification_prepayment: 0,
                            validation: None,
                            peer_address_may_change: false,
                        },
                    },
                ));
            })
            .unwrap()
            .unwrap();
    }

    fn role(&mut self, link: &TestLinkId) -> Option<ObservedLinkPathRole> {
        let address = EndPath::below(
            SoleLogicalPath,
            KeyAddress::child::<EndLinkNode, _>(link.clone()),
        );
        let (end_time, is_settling) = self
            .driver
            .operate(&address, |view| {
                let expiry = ViewField::<LinkPathExpiry<Duration>>::field(&view);
                (expiry.end_time(), expiry.is_settling())
            })
            .unwrap()?;
        let recovery_at = EndPath::below(
            SoleLogicalPath,
            KeyAddress::below::<EndLinkNode, _, _>(
                link.clone(),
                KeyAddress::child::<Recovery<EndChoices, EndParts>, _>(()),
            ),
        );
        let has_recovery = self.driver.operate(&recovery_at, |_| ()).unwrap().is_some();
        let send_side =
            KeyAddress::<EndRoot, EndRoot>::below::<PathEntry<EndChoices, EndParts>, _, _>(
                SoleLogicalPath,
                KeyAddress::child::<SendSide<EndChoices, EndParts>, _>(()),
            );
        let active_link = self
            .driver
            .operate(&send_side, |view| {
                ViewField::<ActiveLinkPath<TestLinkId>>::into_field(view)
                    .link()
                    .cloned()
            })
            .unwrap();
        let has_send_side = active_link.is_some();
        let active_link = active_link.flatten();
        let open_alive = self
            .driver
            .operate(&Open::<EndChoices, EndParts>::at(), |_| ())
            .unwrap()
            .is_some();
        let before_draining =
            KeyAddress::<EndRoot, EndRoot>::child::<BeforeDraining<EndChoices, EndParts>, _>(());
        let before_draining_alive = self
            .driver
            .operate(&before_draining, |_| ())
            .unwrap()
            .is_some();
        let kind = derive_link_path_role(
            link,
            active_link.as_ref(),
            has_send_side,
            has_recovery,
            is_settling,
            open_alive,
            before_draining_alive,
        );
        Some(match kind {
            LinkPathRoleKind::Active => ObservedLinkPathRole::Active,
            LinkPathRoleKind::Candidate => ObservedLinkPathRole::Candidate,
            LinkPathRoleKind::Settling => {
                ObservedLinkPathRole::Settling(end_time.expect("settling has a deadline"))
            }
            LinkPathRoleKind::Closing => {
                ObservedLinkPathRole::Closing(end_time.expect("closing has a deadline"))
            }
            LinkPathRoleKind::Draining => {
                ObservedLinkPathRole::Draining(end_time.expect("draining has a deadline"))
            }
        })
    }
}

const TRANSPORT_NO_ERROR: &[u8] = &[0x1c, 0x00, 0x00, 0x00];

#[test]
fn ending_the_connection_above_ends_each_live_planner_once_and_delivers_unfulfilled_intents() {
    let mut server = EndServer::new();
    server.receive(ms(5), initial(0, PING));
    assert_eq!(common::take_sent().len(), 1);
    let candidate = link();
    server.add_candidate(candidate);
    assert!(server.poll(ms(6)).is_pending());
    assert_eq!(ended_counts(), [0, 0]);
    assert!(take_unfulfilled().is_empty());

    assert!(server.poll(ms(30_005)).is_ready());
    assert_eq!(ended_counts(), [1, 1]);
    let unfulfilled = take_unfulfilled();
    assert_eq!(unfulfilled.len(), 2, "{unfulfilled:?}");
    assert!(unfulfilled.iter().any(|item| item.contains("shortest: 10")));
    assert!(unfulfilled.iter().any(|item| item.contains("shortest: 11")));

    drop(server.driver);
    assert_eq!(ended_counts(), [1, 1]);
    assert!(take_unfulfilled().is_empty());
}

#[test]
fn dropping_the_driver_ends_each_live_planner_once_and_delivers_unfulfilled_intents() {
    let mut server = EndServer::new();
    server.receive(ms(5), initial(0, PING));
    assert_eq!(common::take_sent().len(), 1);
    let candidate = link();
    server.add_candidate(candidate);
    assert!(server.poll(ms(6)).is_pending());
    assert_eq!(ended_counts(), [0, 0]);
    assert!(take_unfulfilled().is_empty());

    drop(server.driver);
    assert_eq!(ended_counts(), [1, 1]);
    let unfulfilled = take_unfulfilled();
    assert_eq!(unfulfilled.len(), 2, "{unfulfilled:?}");
    assert!(unfulfilled.iter().any(|item| item.contains("shortest: 10")));
    assert!(unfulfilled.iter().any(|item| item.contains("shortest: 11")));
}

#[test]
fn entering_draining_keeps_link_path_planners_unended_through_drain_expiry() {
    let mut server = EndServer::new();
    server.receive(ms(5), initial(0, PING));
    assert_eq!(common::take_sent().len(), 1);
    let candidate = link();
    server.add_candidate(candidate.clone());
    assert!(server.poll(ms(6)).is_pending());

    server.receive(ms(7), initial(1, TRANSPORT_NO_ERROR));
    let Some(ObservedLinkPathRole::Draining(end)) = server.role(&server.link.clone()) else {
        panic!("expected active link path to enter draining");
    };
    assert_eq!(
        server.role(&candidate),
        Some(ObservedLinkPathRole::Draining(end))
    );
    assert_eq!(ended_counts(), [0, 0]);
    assert!(take_unfulfilled().is_empty());

    assert!(server.poll(end).is_ready());
    assert_eq!(ended_counts(), [0, 0]);
    assert!(take_unfulfilled().is_empty());
}

#[test]
fn ending_a_single_link_path_ends_only_its_planner_once() {
    let mut server = EndServer::new();
    server.receive(ms(5), initial(0, PING));
    assert_eq!(common::take_sent().len(), 1);
    let candidate = link();
    server.add_candidate(candidate.clone());
    assert!(server.poll(ms(6)).is_pending());
    assert_eq!(ended_counts(), [0, 0]);

    common::end_link(&candidate);
    assert!(server.poll(ms(10)).is_pending());
    assert_eq!(server.role(&candidate), None);
    assert_eq!(
        server.role(&server.link.clone()),
        Some(ObservedLinkPathRole::Active)
    );
    assert_eq!(ended_counts(), [0, 1]);
    let unfulfilled = take_unfulfilled();
    assert_eq!(unfulfilled.len(), 1, "{unfulfilled:?}");
    assert!(unfulfilled[0].contains("shortest: 11"));

    drop(server.driver);
    assert_eq!(ended_counts(), [1, 1]);
    let remaining = take_unfulfilled();
    assert_eq!(remaining.len(), 1, "{remaining:?}");
    assert!(remaining[0].contains("shortest: 10"));
}

#[path = "planner_end/ranked.rs"]
mod ranked;
