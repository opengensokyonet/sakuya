//! Shared trait bounds for reusable generic `[v1::Part]` test compositions.

use core::fmt::Debug;

use bytes::Bytes;
use kasen_handshake::{
    client::engine::ClientHandshakeSteps,
    extension::alpn::ProtocolName,
    schedule::Exporter,
    server::{
        engine::{ReadFirstClientHelloError, ServerHandshakeSteps},
        targets::SelectedTarget,
    },
};
use nitori_crypto::Random;
use nitori_hetero::List;
use nitori_io::SplitTo;
use sakuya_connection::{
    clock::{ConnectionChoices, InstantOf},
    send_strategy::{DatagramLimits, Observe, PacketOverheads, SendStrategy, SendStrategyTypes},
    share::{LinkPathIdentifierOf, SoleLogicalPath},
    v1::{
        self, CloseCauseOf, Side,
        address_token::{AddressTokenSink, ConnectionNewTokenIssuer},
        application_handles::connection::{ClientHandshakeFacts, ServerHandshakeFacts},
        close::ImmediateClosePolicy,
        common_choices::{
            Client, CommonHostChoices, CommonSide, Server, SharedEventsOf, V1Choices,
        },
        events::PacketEvents,
        handshake_done::{ClientOnlyStart, ClientOnlyState, HandshakeDoneSource},
        keys::{ZeroRttReceiving, ZeroRttSending},
        link_connector::LinkConnector,
        migration::MigrationPolicy,
        new_token::{NewTokenSource, NoNewTokens, ServerOnlyStart},
        recovery::{CongestionPartOf, OtherCongestionParts},
        retry::ClientRetryPolicy,
        send::SendTypes,
        send_planning::{ComponentIntake, ComponentPublishing, StrategyPublisherFor},
        state_choices::{StateHostChoices, StateMakerChoices, StateSide},
        streams::{StreamSet, StreamSetFamily, native_set::StreamSetPositions, send::StreamIntent},
    },
};
use sakuya_link::Link;
use sakuya_recovery_v1::factory::{LendCongestion, RecoveryFactory};
use sakuya_stream_sets::resets::StreamResetsOfParts;

/// The protocol part list shared by ordinary QUIC version 1 test compositions.
pub type Protocol = List![v1::Part];

/// Bundles the `'static` and higher-ranked `LendCongestion` bounds on a plain trait
/// with explicit `Sent` and `Loss` state parameters so callers get full implied bounds.
pub trait FamilyRecovery<
    I,
    V: Clone + Eq + Debug + 'static,
    L: Link,
    Sent: 'static,
    Loss: Clone + 'static,
>:
    RecoveryFactory<L, Via = V, CongestionPart: 'static>
    + for<'a> LendCongestion<
        I,
        OtherCongestionParts<'a, SoleLogicalPath, V, Self::CongestionPart>,
        Part = Self::CongestionPart,
        SentState = Sent,
        LossState = Loss,
    > + 'static
{
}

impl<R, I, V, L, Sent, Loss> FamilyRecovery<I, V, L, Sent, Loss> for R
where
    V: Clone + Eq + Debug + 'static,
    L: Link,
    Sent: 'static,
    Loss: Clone + 'static,
    R: RecoveryFactory<L, Via = V, CongestionPart: 'static>
        + for<'a> LendCongestion<
            I,
            OtherCongestionParts<'a, SoleLogicalPath, V, R::CongestionPart>,
            Part = R::CongestionPart,
            SentState = Sent,
            LossState = Loss,
        > + 'static,
{
}

/// Bundles `SendStrategy` and its `'static` associated type bounds on a plain trait.
pub trait FamilySendStrategy<I: SendStrategyTypes, P, IntentSlot>:
    SendStrategy<
        I,
        LinkPathSendPlanner: Observe<DatagramLimits> + Observe<PacketOverheads> + 'static,
        Publisher: StrategyPublisherFor<StreamIntent<P>, IntentSlot> + 'static,
    > + 'static
{
}

impl<S, I, P, IntentSlot> FamilySendStrategy<I, P, IntentSlot> for S
where
    I: SendStrategyTypes,
    S: SendStrategy<
            I,
            LinkPathSendPlanner: Observe<DatagramLimits> + Observe<PacketOverheads> + 'static,
            Publisher: StrategyPublisherFor<StreamIntent<P>, IntentSlot> + 'static,
        > + 'static,
{
}

/// Common bounds satisfied by both client and server ordinary `[v1::Part]` choices.
pub trait V1Family:
    v1::Choices<
        Clock: 'static,
        Crypto: Random,
        Link: Link<Payload: SplitTo + AsRef<[u8]> + AsMut<[u8]> + Into<Bytes>>,
        Host = Self::FamilyHost,
    > + ConnectionChoices
    + Sized
    + 'static
{
    /// The host choices type for this family.
    type FamilyHost: CommonHostChoices<
            Self,
            Events<Protocol>: PacketEvents<InstantOf<Self>, Protocol> + 'static,
            ImmediateClosePolicy: ImmediateClosePolicy<CloseCauseOf<Self, Protocol>>,
            SendStrategy<SendTypes<Self, Protocol>>: FamilySendStrategy<
                SendTypes<Self, Protocol>,
                <Self::FamilyStreams as StreamSetFamily>::SendParameters,
                <Protocol as StreamSetPositions>::Intent,
            >,
            Streams = Self::FamilyStreams,
        > + StateHostChoices<
            Self,
            Recovery<LinkPathIdentifierOf<Self, Protocol>> = Self::RecoveryFactory,
            MigrationPolicy: MigrationPolicy<
                <Self::Link as Link>::Local,
                <Self::Link as Link>::Peer,
                InstantOf<Self>,
            >,
        >;
    /// The stream set family for this choices family.
    type FamilyStreams: StreamSetFamily<
            Set<
                CloseCauseOf<Self, Protocol>,
                SendTypes<Self, Protocol>,
                StreamResetsOfParts<Protocol>,
                SharedEventsOf<Self, Protocol>,
            > = Self::FamilyStreamSet,
        > + ComponentPublishing<
            SendTypes<Self, Protocol>,
            StreamIntent<<Self::FamilyStreams as StreamSetFamily>::SendParameters>,
        > + ComponentIntake<
            SendTypes<Self, Protocol>,
            StreamIntent<<Self::FamilyStreams as StreamSetFamily>::SendParameters>,
            <Protocol as StreamSetPositions>::Intent,
        >;
    /// The concrete stream set type for this choices family.
    type FamilyStreamSet: StreamSet<
            CloseCauseOf<Self, Protocol>,
            SendTypes<Self, Protocol>,
            StreamResetsOfParts<Protocol>,
            Config = <Self::FamilyStreams as StreamSetFamily>::Config,
            Events = SharedEventsOf<Self, Protocol>,
            Intake = <Self::FamilyStreams as ComponentPublishing<
                SendTypes<Self, Protocol>,
                StreamIntent<<Self::FamilyStreams as StreamSetFamily>::SendParameters>,
            >>::Intake,
            SendParameters = <Self::FamilyStreams as StreamSetFamily>::SendParameters,
        > + 'static;
    /// The recovery factory for ordinary v1 link paths.
    type RecoveryFactory: FamilyRecovery<
            InstantOf<Self>,
            LinkPathIdentifierOf<Self, Protocol>,
            Self::Link,
            Self::CongestionSentState,
            Self::CongestionLossState,
        >;
    /// Per-packet sent state kept by the congestion controller.
    type CongestionSentState: 'static;
    /// Per-batch loss state kept by the congestion controller.
    type CongestionLossState: Clone + 'static;
}

impl<T, H, St, Set, R, Sent, Loss> V1Family for T
where
    Sent: 'static,
    Loss: Clone + 'static,
    T: v1::Choices<
            Clock: 'static,
            Crypto: Random,
            Link: Link<Payload: SplitTo + AsRef<[u8]> + AsMut<[u8]> + Into<Bytes>>,
            Host = H,
        >
        + ConnectionChoices
        + Sized
        + 'static,
    St: StreamSetFamily<
            Set<
                CloseCauseOf<T, Protocol>,
                SendTypes<T, Protocol>,
                StreamResetsOfParts<Protocol>,
                SharedEventsOf<T, Protocol>,
            > = Set,
        > + ComponentPublishing<
            SendTypes<T, Protocol>,
            StreamIntent<<St as StreamSetFamily>::SendParameters>,
        > + ComponentIntake<
            SendTypes<T, Protocol>,
            StreamIntent<<St as StreamSetFamily>::SendParameters>,
            <Protocol as StreamSetPositions>::Intent,
        >,
    Set: StreamSet<
            CloseCauseOf<T, Protocol>,
            SendTypes<T, Protocol>,
            StreamResetsOfParts<Protocol>,
            Config = <St as StreamSetFamily>::Config,
            Events = SharedEventsOf<T, Protocol>,
            Intake = <St as ComponentPublishing<
                SendTypes<T, Protocol>,
                StreamIntent<<St as StreamSetFamily>::SendParameters>,
            >>::Intake,
            SendParameters = <St as StreamSetFamily>::SendParameters,
        > + 'static,
    H: CommonHostChoices<
            T,
            Events<Protocol>: PacketEvents<InstantOf<T>, Protocol> + 'static,
            ImmediateClosePolicy: ImmediateClosePolicy<CloseCauseOf<T, Protocol>>,
            SendStrategy<SendTypes<T, Protocol>>: FamilySendStrategy<
                SendTypes<T, Protocol>,
                <St as StreamSetFamily>::SendParameters,
                <Protocol as StreamSetPositions>::Intent,
            >,
            Streams = St,
        > + StateHostChoices<
            T,
            Recovery<LinkPathIdentifierOf<T, Protocol>> = R,
            MigrationPolicy: MigrationPolicy<
                <T::Link as Link>::Local,
                <T::Link as Link>::Peer,
                InstantOf<T>,
            >,
        >,
    R: FamilyRecovery<
            InstantOf<T>,
            LinkPathIdentifierOf<T, Protocol>,
            <T as ConnectionChoices>::Link,
            Sent,
            Loss,
        >,
    R: for<'a> LendCongestion<
            InstantOf<T>,
            sakuya_connection::v1::recovery::OthersOf<'a, T, Protocol>,
            Part = CongestionPartOf<T, Protocol>,
            SentState = Sent,
            LossState = Loss,
        >,
{
    type FamilyHost = H;
    type FamilyStreams = St;
    type FamilyStreamSet = Set;
    type RecoveryFactory = R;
    type CongestionSentState = Sent;
    type CongestionLossState = Loss;
}

/// Bounds for ordinary `[v1::Part]` client choices.
pub trait ClientFamily:
    V1Family
    + V1Choices<Side = Client<Self::Tls, Self::TokenSink, Self::RetryPolicy, Self::LinkConnector>>
    + V1Choices<
        Side: CommonSide<
            Exporter = Exporter<<Self::Tls as ClientHandshakeSteps>::Crypto>,
            HandshakeFacts = ClientHandshakeFacts,
            LayerSelection = Option<ProtocolName<Bytes>>,
            AlertError = <Self::Tls as ClientHandshakeSteps>::AlertError,
        > + Side<
            Tls = Self::Tls,
            Own = ClientOnlyState<Self::TokenSink, Self::RetryPolicy, Self::LinkConnector>,
            Start = ClientOnlyStart<Self::TokenSink, Self::RetryPolicy, Self::LinkConnector>,
        > + StateSide<
            NewTokens = NoNewTokens,
            OwnZeroRttKeys<<Self as StateMakerChoices>::Crypto, InstantOf<Self>> = ZeroRttSending<
                <Self as StateMakerChoices>::Crypto,
            >,
        >,
    >
{
    /// The client handshake step implementation.
    type Tls: ClientHandshakeSteps<AlertError: 'static, Crypto: 'static> + 'static;
    /// The client address token sink.
    type TokenSink: AddressTokenSink + 'static;
    /// The client retry policy.
    type RetryPolicy: ClientRetryPolicy + 'static;
    /// The client link connector.
    type LinkConnector: LinkConnector<Self::Link> + 'static;
}

impl<T, Tls, Tk, Rp, Lc> ClientFamily for T
where
    Tls: ClientHandshakeSteps<AlertError: 'static, Crypto: 'static> + 'static,
    Tk: AddressTokenSink + 'static,
    Rp: ClientRetryPolicy + 'static,
    T: V1Family + V1Choices<Side = Client<Tls, Tk, Rp, Lc>>,
    Lc: LinkConnector<T::Link> + 'static,
    Client<Tls, Tk, Rp, Lc>: CommonSide<
            Exporter = Exporter<<Tls as ClientHandshakeSteps>::Crypto>,
            HandshakeFacts = ClientHandshakeFacts,
            LayerSelection = Option<ProtocolName<Bytes>>,
            AlertError = <Tls as ClientHandshakeSteps>::AlertError,
        > + Side<Tls = Tls, Own = ClientOnlyState<Tk, Rp, Lc>, Start = ClientOnlyStart<Tk, Rp, Lc>>
        + StateSide<
            NewTokens = NoNewTokens,
            OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>> = ZeroRttSending<
                <T as StateMakerChoices>::Crypto,
            >,
        >,
{
    type Tls = Tls;
    type TokenSink = Tk;
    type RetryPolicy = Rp;
    type LinkConnector = Lc;
}

/// Bounds for ordinary `[v1::Part]` server choices.
pub trait ServerFamily:
    V1Family
    + V1Choices<Side = Server<Self::Tls, Self::Issuer>>
    + V1Choices<
        Side: CommonSide<
            Exporter = Exporter<<Self::Tls as ServerHandshakeSteps>::Crypto>,
            HandshakeFacts = ServerHandshakeFacts<<Self::Tls as ServerHandshakeSteps>::Target>,
            LayerSelection = SelectedTarget<<Self::Tls as ServerHandshakeSteps>::Target>,
            AlertError = <Self::Tls as ServerHandshakeSteps>::AlertError,
        > + Side<
            Tls = Self::Tls,
            Own = HandshakeDoneSource,
            Start = ServerOnlyStart<Self::Issuer>,
        > + StateSide<
            NewTokens = NewTokenSource<Self::Issuer>,
            OwnZeroRttKeys<<Self as StateMakerChoices>::Crypto, InstantOf<Self>> = ZeroRttReceiving<
                <Self as StateMakerChoices>::Crypto,
                InstantOf<Self>,
            >,
        >,
    >
{
    /// The server handshake step implementation.
    type Tls: ServerHandshakeSteps<
            AlertError: From<ReadFirstClientHelloError> + 'static,
            Crypto: 'static,
            Target: 'static,
        > + 'static;
    /// The server address token issuer.
    type Issuer: ConnectionNewTokenIssuer<<Self::Link as Link>::Peer> + 'static;
}

impl<T, Tls, Ti> ServerFamily for T
where
    Tls: ServerHandshakeSteps<
            AlertError: From<ReadFirstClientHelloError> + 'static,
            Crypto: 'static,
            Target: 'static,
        > + 'static,
    T: V1Family + V1Choices<Side = Server<Tls, Ti>>,
    Ti: ConnectionNewTokenIssuer<<T::Link as Link>::Peer> + 'static,
    Server<Tls, Ti>: CommonSide<
            Exporter = Exporter<<Tls as ServerHandshakeSteps>::Crypto>,
            HandshakeFacts = ServerHandshakeFacts<<Tls as ServerHandshakeSteps>::Target>,
            LayerSelection = SelectedTarget<<Tls as ServerHandshakeSteps>::Target>,
            AlertError = <Tls as ServerHandshakeSteps>::AlertError,
        > + Side<Tls = Tls, Own = HandshakeDoneSource, Start = ServerOnlyStart<Ti>>
        + StateSide<
            NewTokens = NewTokenSource<Ti>,
            OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>> = ZeroRttReceiving<
                <T as StateMakerChoices>::Crypto,
                InstantOf<T>,
            >,
        >,
{
    type Tls = Tls;
    type Issuer = Ti;
}
