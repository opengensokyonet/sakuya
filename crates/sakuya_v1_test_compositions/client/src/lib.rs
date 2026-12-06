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
        need::{EmptyPos, Members as _},
        nitori_hetero::{
            list::{Append as _, HeadTail, List0, NonEmpty as _},
            list_pat,
        },
        structure::KeyAddress,
    };
    use sakuya_connection::{
        clock::{ConnectionChoices, LinkIdOf},
        connection_driver::ConnectionDriver,
        kind,
        share::ConnectionArgsOf,
        v1::{
            common_choices::{ClientSideTypes, V1Choices},
            driver_declarations::*,
        },
    };
    pub use sakuya_v1_test_compositions::{ClientFamily, Protocol};

    /// The shared generic composition marker for ordinary `[v1::Part]` clients.
    pub struct Composition<Choices: ClientFamily>(PhantomData<fn() -> Choices>);

    sakuya_connection::__v1_native_calls! {
        @gen [[Choices: ClientFamily,] [, Choices: ClientFamily] [<Choices>] [, Choices]];
        for [
            Composition<Choices>,
            Choices,
            Protocol,
            <Choices as ConnectionChoices>::Clock,
            LinkIdOf<Choices>
        ];
        side client [ClientOnlyState<
            <<Choices as V1Choices>::Side as ClientSideTypes>::TokenSink,
            <<Choices as V1Choices>::Side as ClientSideTypes>::RetryPolicy,
            <<Choices as V1Choices>::Side as ClientSideTypes>::LinkConnector,
        >];
        extensions before [];
        after [];
        retained [NoAdditionalFeedback];
        contributions [];
        extra_parts [];
        scoped {
            change_role [ChangeRole] on [kind::LinkPath<Choices, Protocol>] needs [
                SequentialNeeds<List![
                    Mut<LinkPathRole<InstantOf<Choices>>>,
                    Fire<LinkPathRoleChanged>,
                ]>
            ];
            [QueuePaths] on [kind::Connection<Choices, Protocol>] needs [
                Requests<NodeRequest<
                    kind::Connection<Choices, Protocol>, kind::Connection<Choices, Protocol>,
                >>
            ];
            [LearnPeerParameters] on [kind::Connection<Choices, Protocol>] needs [SequentialNeeds<List![
                Mut<PeerTransportParameters<TransportParameterSlots<Protocol>>>,
                Fire<PeerTransportParametersKnown>,
            ]>];
            [ConfirmHandshake] on [kind::Connection<Choices, Protocol>] needs [SequentialNeeds<List![
                Mut<HandshakeConfirmation>,
                Fire<HandshakeConfirmed>,
            ]>];
            [RecordClose] on [kind::Connection<Choices, Protocol>] needs [SequentialNeeds<List![
                Mut<CloseReasonRecord<CloseCauseOf<Choices, Protocol>>>,
                Fire<CloseReasonWritten>,
            ]>];
            [InspectLinkPath] on [kind::LinkPath<Choices, Protocol>] needs [List![
                Ref<LinkPathRole<InstantOf<Choices>>>,
                Ref<PathValidationOf<Choices>>,
                Ref<LinkPathMigrationOf<Choices>>,
            ]];
            [InspectConnectionIds] on [kind::LogicalPath<Choices, Protocol>] needs [
                Ref<ConnectionIdsOf<Choices>>
            ];
            [InspectInitialLocalParameters] on [kind::Connection<Choices, Protocol>] needs [List![
                Ref<FirstLocalConnectionId>,
                Mut<LocalConnectionIdIssuer<<Choices as StateMakerChoices>::ConnectionIdIssuer>>,
                Ref<LocalTransportParameters<Part>>,
            ]];
        }
        @host [host]
    }

    /// Constructs a new client connection driver from concrete `Choices`.
    pub fn connection<Choices: ClientFamily>(
        clock: <Choices as ConnectionChoices>::Clock,
        connection: ConnectionArgsOf<Choices, Protocol>,
        path: PathKey<Protocol>,
        link: <Choices as ConnectionChoices>::Link,
    ) -> ConnectionDriver<Composition<Choices>> {
        let HeadTail { head, tail: rest } = connection.pop_head();
        let (start, head) = head.into_driver_inputs();
        let List0 = rest;
        let starts = List0.append(start);
        let args = List0.append(head).append(());
        ConnectionDriver::<Composition<Choices>>::new(clock, starts, args, path, link)
    }
}

#[cfg(all(feature = "active", not(test)))]
pub use active::{
    ChangeRole, ClientFamily, Composition, ConfirmHandshake, InspectConnectionIds,
    InspectInitialLocalParameters, InspectLinkPath, LearnPeerParameters, Protocol, QueuePaths,
    RecordClose, connection,
};
