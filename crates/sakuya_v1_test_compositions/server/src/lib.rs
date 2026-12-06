//! Shared generic `[v1::Part]` server driver composition for tests.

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
            common_choices::{ServerSideTypes, V1Choices},
            component_events::CryptoOutputChanged,
            driver_declarations::*,
            keys::OneRttKeys,
            new_token::NewTokenSource,
            send_planning::SendKeysChanged,
        },
    };
    pub use sakuya_v1_test_compositions::{Protocol, ServerFamily};

    /// The shared generic composition marker for ordinary `[v1::Part]` servers.
    pub struct Composition<Choices: ServerFamily>(PhantomData<fn() -> Choices>);

    sakuya_connection::__v1_native_calls! {
        @gen [[Choices: ServerFamily,] [, Choices: ServerFamily] [<Choices>] [, Choices]];
        for [
            Composition<Choices>,
            Choices,
            Protocol,
            <Choices as ConnectionChoices>::Clock,
            LinkIdOf<Choices>
        ];
        side server [NewTokenSource<
            <<Choices as V1Choices>::Side as ServerSideTypes>::Issuer
        >];
        extensions before [];
        after [];
        retained [NoAdditionalFeedback];
        contributions [];
        extra_parts [];
        scoped {
            install_handshake_keys [InstallHandshakeKeys] on [kind::Connection<Choices, Protocol>] needs [
                SequentialNeeds<List![
                    Mut<HandshakeKeys<<Choices as StateMakerChoices>::Crypto>>,
                    Fire<SendKeysChanged>,
                ]>
            ];
            install_application_keys [InstallApplicationKeys] on [kind::Connection<Choices, Protocol>] needs [
                SequentialNeeds<List![
                    Mut<OneRttKeys<<Choices as StateMakerChoices>::Crypto, InstantOf<Choices>>>,
                    Fire<SendKeysChanged>,
                ]>
            ];
            report_confirmation [ReportConfirmation] on [kind::Connection<Choices, Protocol>] needs [
                SequentialNeeds<List![
                    Mut<HandshakeConfirmation>,
                    Fire<HandshakeConfirmed>,
                ]>
            ];
            write_crypto [WriteCrypto] on [kind::Connection<Choices, Protocol>] needs [
                SequentialNeeds<List![
                    Mut<CryptoSender<CryptoSendBufferOf<Choices>>>,
                    Fire<CryptoOutputChanged>,
                ]>
            ];
            refresh_probe [RefreshProbe] on [kind::Recovery<Choices, Protocol>] needs [
                SequentialNeeds<List![
                    Ref<RecoveryPeerLimits>,
                    Fire<ProbeTimeoutInputsChanged>,
                ]>
            ];
            discard_initial [DiscardInitial] on [kind::Connection<Choices, Protocol>] needs [
                SequentialNeeds<List![
                    List![
                        Mut<InitialKeys<<Choices as StateMakerChoices>::Crypto>>,
                        Mut<CryptoSender<CryptoSendBufferOf<Choices>>>,
                        Mut<ConnectionEventSink<EventsOf<Choices, Protocol>>>,
                    ],
                    Fire<KeysDiscarded<Initial>>,
                    Fire<CryptoOutputChanged>,
                ]>
            ];
        }
        @host [host]
    }

    /// Constructs a new server connection driver from concrete `Choices`.
    pub fn connection<Choices: ServerFamily>(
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
    Composition, DiscardInitial, InstallApplicationKeys, InstallHandshakeKeys, Protocol,
    RefreshProbe, ReportConfirmation, ServerFamily, WriteCrypto, connection,
};
