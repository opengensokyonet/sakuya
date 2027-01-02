//! Shared generic `[v1::Part]` client driver composition for tests.

#![cfg_attr(all(feature = "active", not(test)), feature(impl_trait_in_assoc_type))]
#![cfg_attr(all(feature = "active", not(test)), recursion_limit = "512")]

#[cfg(all(feature = "active", not(test)))]
mod active {
    #![allow(
        clippy::type_complexity,
        clippy::too_many_arguments,
        unused_imports,
        unreachable_pub,
        missing_docs,
        reason = "the composition generates its loans, calls and imports"
    )]

    use core::marker::PhantomData;

    use nitori_driver::{
        capability::Capability,
        id::{False, Numbered},
        need::{EmptyPos, Members as _},
        nitori_hetero::{
            list::{Append as _, HeadTail, List0, NonEmpty as _},
            list_pat,
        },
        react::{Reaction, ReactionChoice},
        structure::KeyAddress,
    };
    use sakuya_connection::{
        clock::{ConnectionChoices, LinkIdOf},
        connection_driver::ConnectionComposition,
        kind,
        start::{ConnectionArgsOf, PartStarts},
        v1::{
            ClientSide, common_choices::V1Choices, driver_declarations::*,
            packet_service::PacketOperations as PacketOperationsTrait,
        },
    };
    pub use sakuya_v1_test_compositions::{ClientFamily, Protocol};

    /// The full choice of client and observations for one test setup.
    #[doc(hidden)]
    pub trait ClientFixture: Sized + 'static {
        /// The connection choices, including the TLS types and the host.
        type Client: ClientFamily;
        /// Register both receive observations for this client.
        type Observe: ReactionChoice;
        /// Called during confirmation, before the handshake node ends.
        fn confirmed(state: &HandshakeConfirmation);
        /// Called before subsequent stream processing can change the observed state.
        fn closed(reason: &CloseReasonRecord<CloseCauseOf<Self::Client, Protocol>>);
    }

    impl<C: ClientFamily> ClientFixture for C {
        type Client = Self;
        type Observe = False;

        fn confirmed(_: &HandshakeConfirmation) {}
        fn closed(_: &CloseReasonRecord<CloseCauseOf<Self, Protocol>>) {}
    }

    /// The shared generic composition marker for version 1 test clients.
    pub type Composition<Choices> = ClientComposition<<Choices as ClientFixture>::Client, Choices>;

    // Name the connection type once instead of projecting it through every
    // generated loan. The fixture determines it uniquely.
    /// Pairs the client choices with the fixture that observes the connection.
    pub struct ClientComposition<Choices: ClientFamily, Fixture: ClientFixture<Client = Choices>>(
        PhantomData<fn() -> (Choices, Fixture)>,
    );

    /// Assigns a part number shared by all receive observers.
    #[derive(Numbered)]
    pub struct ReceiveTag;
    /// Installs the confirmation and closure reactions selected by the fixture.
    pub struct ObserveReceive<C, T>(PhantomData<fn() -> (C, T)>);
    impl<C, T> Numbered for ObserveReceive<C, T> {
        type Number = <ReceiveTag as Numbered>::Number;
    }

    nitori_driver::part! {
        impl<C: ClientFamily, T: ClientFixture<Client = C>, L>
            nitori_driver::component::Part<L> for ObserveReceive<C, T>
        {
            type Args = ();
            components [];
            reactions [kind::Connection<C, Protocol>: [
                HandshakeConfirmed => ObserveConfirmation<T> if T::Observe,
                CloseReasonWritten => ObserveClose<C, T> if T::Observe,
            ]];
        }
    }

    /// Reports handshake confirmation to the client fixture.
    pub struct ObserveConfirmation<T>(PhantomData<fn() -> T>);
    #[nitori_driver::export_needs]
    impl<T: ClientFixture> Reaction<HandshakeConfirmed> for ObserveConfirmation<T> {
        type Needs = List![
            Cap<HandshakePhase>,
            Under<DatagramAcceptance, Ref<HandshakeNotice>>,
        ];
        fn run<I: Pos>(list_pat![state, handshakes]: View<'_, Self::Needs, I>, _: ()) {
            assert!(handshakes.iter().next().is_some());
            T::confirmed(&state);
        }
    }

    /// Reports the connection's close reason to the client fixture.
    pub struct ObserveClose<C, T>(PhantomData<fn() -> (C, T)>);
    #[nitori_driver::export_needs]
    impl<C: ClientFamily, T: ClientFixture<Client = C>> Reaction<CloseReasonWritten>
        for ObserveClose<C, T>
    {
        type Needs = Ref<CloseReasonRecord<CloseCauseOf<C, Protocol>>>;
        fn run<I: Pos>(reason: View<'_, Self::Needs, I>, _: ()) {
            T::closed(reason);
        }
    }

    sakuya_connection::__v1_native_calls! {
        @gen [
            [Choices: ClientFamily, Fixture: ClientFixture<Client = Choices>,]
            [, Choices: ClientFamily, Fixture: ClientFixture<Client = Choices>]
            [<Choices, Fixture>] [, Choices, Fixture]
        ];
        for [
            ClientComposition<Choices, Fixture>,
            Choices,
            Protocol,
            <Choices as ConnectionChoices>::Clock,
            LinkIdOf<Choices>
        ];
        side client [ClientOnlyState<
            <<Choices as V1Choices>::Side as ClientSide>::TokenSink,
            <<Choices as V1Choices>::Side as ClientSide>::RetryPolicy,
        >];
        extensions before [];
        after [];
        retained [NoAdditionalFeedback];
        contributions [];
        extra_parts [ObserveReceive<Choices, Fixture>];
        scoped {
            install_handshake_keys [InstallTestHandshakeKeys] on [kind::Connection<Choices, Protocol>] needs [SequentialNeeds<List![
                Mut<HandshakeKeys<<Choices as StateMakerChoices>::Crypto, VersionOf<Protocol>>>,
                Fire<KeysInstalled<Handshake>>,
            ]>];
            [EnqueueInitialPath] on [kind::Connection<Choices, Protocol>] needs [List![
                Requests<NodeRequest<
                    kind::Connection<Choices, Protocol>, kind::Connection<Choices, Protocol>,
                >>,
                Requests<NodeRequest<
                    kind::Connection<Choices, Protocol>, kind::LinkPath<Choices, Protocol>,
                >>,
            ]];
            [UpdateHandshakeOutput] on [kind::Connection<Choices, Protocol>] needs [
                SequentialNeeds<List![
                    Under<DatagramAcceptance, Mut<CryptoSender<CryptoSendBufferOf<Choices>>>>,
                    Fire<CryptoOutputChanged>,
                    Mut<HandshakeKeys<<Choices as StateMakerChoices>::Crypto, VersionOf<Protocol>>>,
                    Fire<SendKeysChanged>,
                ]>
            ];
            [ApplyApplicationClose] on [kind::Connection<Choices, Protocol>] needs [
                Cap<CloseFromAnyNode<Choices, Protocol>>
            ];
            [ClosingPathPlan] on [kind::LogicalPath<Choices, Protocol>] needs [SequentialNeeds<List![
                List![
                    Under<DatagramAcceptance, Ref<HandshakeCancellation>>,
                    Under<DatagramAcceptance, Ref<LinkPathSendingLimits>>,
                    Under<PathEntryKey<Protocol>, Ref<ActiveLinkPath<LinkIdOf<Choices>>>>,
                ],
                EachChild<
                    PacketNumbers,
                    PendingProbePings,
                    SequentialNeeds<List![
                        Mut<ClosePacket>,
                        Fire<ClosePacketChanged>,
                    ]>,
                >,
            ]>];

            change_role [ChangeRole] on [kind::LinkPath<Choices, Protocol>] needs [
                SequentialNeeds<List![
                    List![
                        OwnKey<LinkIdOf<Choices>>,
                        Under<PathEntryKey<Protocol>, Mut<ActiveLinkPath<LinkIdOf<Choices>>>>,
                        Mut<LinkPathExpiry<InstantOf<Choices>>>,
                    ],
                    Fire<ActiveLinkPathChanged>,
                    Fire<LinkPathExpiryChanged>,
                ]>
            ];
            [QueuePaths] on [kind::Connection<Choices, Protocol>] needs [
                Requests<NodeRequest<
                    kind::Connection<Choices, Protocol>, kind::Connection<Choices, Protocol>,
                >>
            ];
            [LearnPeerParameters] on [kind::Open<Choices, Protocol>] needs [SequentialNeeds<List![
                Mut<PeerTransportParameters<TransportParameterSlots<Protocol>>>,
                Fire<PeerTransportParametersKnown>,
            ]>];
            [ConfirmHandshake] on [kind::Connection<Choices, Protocol>] needs [SequentialNeeds<List![
                Cap<HandshakeConfirmation>,
                Fire<HandshakeConfirmed>,
                Requests<NodeRequest<kind::Connection<Choices, Protocol>, kind::Connection<Choices, Protocol>>>,
            ]>];
            [RecordClose] on [kind::Connection<Choices, Protocol>] needs [SequentialNeeds<List![
                Mut<CloseReasonRecord<CloseCauseOf<Choices, Protocol>>>,
                Fire<CloseReasonWritten>,
            ]>];
            [InspectLinkPath] on [kind::LinkPath<Choices, Protocol>] needs [List![
                OwnKey<LinkIdOf<Choices>>,
                Under<PathEntryKey<Protocol>, Ref<ActiveLinkPath<LinkIdOf<Choices>>>>,
                Ref<LinkPathExpiry<InstantOf<Choices>>>,
                Under<PendingProbePings, Ref<RecoveryRtt<RttOf<Choices, Protocol>>>>,
                Under<DatagramAcceptance, Ref<HandshakeCancellation>>,
                Under<DatagramAcceptance, Ref<LinkPathSendingLimits>>,
                Under<PendingProbePings, Ref<PathValidationOf<Choices>>>,
                Ref<LinkPathMigrationOf<Choices>>,
            ]];
            [InspectConnectionIds] on [kind::SendSide<Choices, Protocol>] needs [
                Ref<PathDestinationConnectionIdsOf<Choices>>
            ];
            [InspectInitialLocalParameters] on [kind::Handshake<Choices, Protocol>] needs [List![
                Ref<FirstLocalConnectionId>,
                Mut<LocalConnectionIdIssuer<<Choices as StateMakerChoices>::ConnectionIdIssuer>>,
                Ref<LocalTransportParameters<Part>>,
            ]];
        }
        @host [host]
    }

    sakuya_v1_test_compositions::call_loan! {
        /// Borrows what receiving on a logical path borrows.
        pub struct ReceiveBatch;
        impl [Choices: ClientFamily, Fixture: ClientFixture<Client = Choices>]
            for ClientComposition<Choices, Fixture>, kind::LogicalPath<Choices, Protocol>,
            ReceiveLogicalPathWithNeeds<
                Choices, Protocol, BasePartIndex, BasePartIndex,
                <PacketOperations<Choices, Fixture> as PacketOperationsTrait>::Receive,
            >;
    }

    impl<Choices: ClientFamily, Fixture: ClientFixture<Client = Choices>> ConnectionComposition
        for ClientComposition<Choices, Fixture>
    {
        type Choices = Choices;
        type Protocol = Protocol;
        type Driver = Self;

        fn connection(
            clock: <Choices as ConnectionChoices>::Clock,
            connection: ConnectionArgsOf<Choices, Protocol>,
            path: sakuya_connection::share::PathKey<Protocol>,
            link: <Choices as ConnectionChoices>::Link,
        ) -> sakuya_connection::v1::handshake::Started<Self> {
            let (starts, args) =
                <Protocol as PartStarts<Choices, Protocol>>::split_inputs(connection);
            let args = args.append(()).append(());
            sakuya_connection::connection_driver::Connection::<Self>::start(
                clock, starts, args, path, link,
            )
        }
    }

    sakuya_connection::stream_access!(
        impl [S: ClientFamily, R: ClientFixture<Client = S>] for ClientComposition<S, R>
    );

    /// Constructs a new client connection driver for composition `C` backed by `Composition<Choices>`.
    #[doc(hidden)]
    pub fn connection_for<C>(
        clock: <C::Choices as ConnectionChoices>::Clock,
        connection: ConnectionArgsOf<C::Choices, Protocol>,
        path: sakuya_connection::share::PathKey<Protocol>,
        link: <C::Choices as ConnectionChoices>::Link,
    ) -> sakuya_connection::v1::handshake::Started<C>
    where
        C: ConnectionComposition<Protocol = Protocol>,
        C::Choices: ClientFamily,
        C::Driver:
            nitori_driver::call::Composition<Clock = <C::Choices as ConnectionChoices>::Clock>,
        kind::Connection<C::Choices, Protocol>:
            nitori_driver::structure::KindFor<nitori_driver::call::PartsOf<C::Driver>>,
        Protocol:
            sakuya_connection::connection_driver::PartsRetain<C::Choices, Protocol, C::Driver>,
        nitori_driver::component::ArgsOf<nitori_driver::call::PartsOf<C::Driver>>: From<
            nitori_driver::component::ArgsOf<nitori_driver::call::PartsOf<Composition<C::Choices>>>,
        >,
    {
        let (starts, args) =
            <Protocol as PartStarts<C::Choices, Protocol>>::split_inputs(connection);
        let args = args.append(()).append(());
        sakuya_connection::connection_driver::Connection::<C>::start(
            clock,
            starts,
            args.into(),
            path,
            link,
        )
    }

    /// Constructs a new client connection driver from concrete `Choices`.
    pub fn connection<Choices: ClientFamily>(
        clock: <Choices as ConnectionChoices>::Clock,
        connection: ConnectionArgsOf<Choices, Protocol>,
        path: sakuya_connection::share::PathKey<Protocol>,
        link: <Choices as ConnectionChoices>::Link,
    ) -> sakuya_connection::v1::handshake::Started<Composition<Choices>> {
        connection_for::<Composition<Choices>>(clock, connection, path, link)
    }
}

#[cfg(all(feature = "active", not(test)))]
pub use sakuya_v1_test_compositions::call_loan;

#[cfg(all(feature = "active", not(test)))]
pub use active::{
    ApplyApplicationClose, ChangeRole, ClientFamily, ClientFixture, ClosingPathPlan, Composition,
    ConfirmHandshake, EnqueueInitialPath, InspectConnectionIds, InspectInitialLocalParameters,
    InspectLinkPath, LearnPeerParameters, Protocol, QueuePaths, ReceiveBatch, RecordClose,
    UpdateHandshakeOutput, connection, connection_for,
};
