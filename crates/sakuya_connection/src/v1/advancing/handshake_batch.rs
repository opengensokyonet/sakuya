//! The short borrows used to advance a handshake in a declared composition.

use core::marker::PhantomData;

use nitori_driver::{
    capability::{Capability, CompositionContributions, ContributionsOf},
    export_needs,
    need::{Cap, Clock, Fire, Members, Mut, Pos, Ref, Requests, SequentialNeeds, Under, View},
    nitori_hetero::{List, list_pat},
    request::NodeRequest,
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    kind,
    protocol::{InitialKeysOf, OneRttKeyOf, ProtocolList, QuicBitState, VersionOf},
    role::ActiveLinkPath,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, EventsOf, MakerChoices, Part, Side,
        application_handles::connection::{ConnectionHandleStateOf, ExporterOf},
        close::{
            CloseReasonRecord,
            roles_driver::{CloseDisposition, CloseFromAnyNode},
        },
        close_request::DatagramAcceptance,
        common_choices::V1Choices,
        component_events::{
            CryptoOutputChanged, HandshakeConfirmed, HandshakeDonePendingChanged, KeysDiscarded,
            KeysInstalled, LocalTransportParametersSent, NewTokenPendingChanged,
            PeerTransportParametersKnown, ZeroRttRejected,
            level::{Handshake, OneRtt, ZeroRtt},
        },
        confirmation::HandshakeNotice,
        connection_ids::{
            FirstLocalConnectionId, InitialDestinationConnectionIds, PeerHandshakeConnectionId,
            PeerOf,
        },
        crypto::{CryptoReceiver, send::CryptoSender},
        events::{ConnectionEventSink, ConnectionEvents, ConnectionState},
        input::{LogicalPathInput, PathReceiveSettings},
        keys::{HandshakeKeys, InitialKeySlot, OneRttKeys, PacketProtectionBackend},
        parameters::{
            LocalParameterWriters, LocalTransportParameters, ParameterParts,
            ParameterWriterCoverage, PeerTransportParameters, ResumingParameters,
            WritingParameters,
        },
        recovery::timeout_driver::RecoveryPeerLimits,
        send_planning::core_driver::SendKeysChanged,
        state_choices::{CryptoReceiveBufferOf, CryptoSendBufferOf, StateMakerChoices, StateSide},
    },
};

use super::{
    ConnectionExporter,
    phases::{
        ApplicationKeyFields, ClientKeyFields, EarlyKeyFields, HandshakeCompletionFields,
        HandshakeEventFields, HandshakeInputs, HandshakeKeyFields, HandshakeRequests,
        InitialKeyFields, LocalParametersFields, ParameterInputs, PeerIdFields,
        PeerParametersFields, ResumptionInputs, WrittenParameters,
    },
};

/// Write the parameters of every contributing part in composition order.
#[doc(hidden)]
pub trait HandshakeParameterWriter<P: ParameterParts> {
    /// Record each part's local parameters.
    fn write(&mut self, writing: &mut WritingParameters<P>);
}

/// Combine the resumption decisions of every contributing part in composition order.
#[doc(hidden)]
pub trait HandshakeParameterResumer {
    /// Check each contributing part's remembered parameters.
    fn resume(&mut self, resuming: &mut ResumingParameters<'_>);
}

/// The needs of a handshake poll, with a composition's parameter contributions.
#[doc(hidden)]
#[allow(
    clippy::type_complexity,
    reason = "the marker carries the protocol, composition and each handshake phase type"
)]
pub struct HandshakeBatch<T, P, Q, Own, Early, Tokens, Writers, Resumers>(
    PhantomData<fn() -> (T, P, Q, Own, Early, Tokens, Writers, Resumers)>,
);

// Declare the loan order and its accessors together so the notification
// methods identify their reaction by name.
macro_rules! handshake_branches {
    (
        parameter_writers => [$($writer:tt)+];
        parameter_resumers => [$($resumer:tt)+];
        $($name:ident => [$($needs:tt)+];)+
    ) => {
        // The positions of the Cap objects in the two leading branches.
        type WriterPosition<I> = <<<I as Pos>::Inner as Pos>::Head as Pos>::Inner;
        type ResumerPosition<I> = <<<<I as Pos>::Inner as Pos>::Tail as Pos>::Head as Pos>::Inner;

        #[export_needs(export)]
        impl<T, P, Q, Own, Early, Tokens, Writers, Resumers> Capability
            for HandshakeBatch<T, P, Q, Own, Early, Tokens, Writers, Resumers>
        where
            T: Choices<Clock: 'static>,
            P: ProtocolList
                + LogicalPathKeys
                + ConnectionErrorsOf
                + PartStarts<T, P>
                + ParametersOf<TransportParameterSpace>
                + 'static,
            VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
            T::Crypto: 'static,
            TransportParameterSlots<P>: 'static,
            Q: 'static,
            Own: 'static,
            Early: 'static,
            Tokens: 'static,
            Writers: Capability,
            Resumers: Capability,
        {
            type Needs = SequentialNeeds<List![$($writer)+, $($resumer)+, $($($needs)+),+]>;
            type Object<'a, I: Pos> = HandshakeBatchLoan<'a, Self, I>;

            fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
                HandshakeBatchLoan { steps }
            }
        }

        crate::__v1_receive_branches! {
            @access [
                impl<T, P, Q, Own, Early, Tokens, Writers, Resumers, I: Pos>
                    HandshakeBatchLoan<'_, HandshakeBatch<T, P, Q, Own, Early, Tokens, Writers, Resumers>, I>
                where
                T: Choices<Clock: 'static>,
                P: ProtocolList
                    + LogicalPathKeys
                    + ConnectionErrorsOf
                    + PartStarts<T, P>
                    + ParametersOf<TransportParameterSpace>
                    + 'static,
                VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
                T::Crypto: 'static,
                TransportParameterSlots<P>: 'static,
                Q: 'static,
                Own: 'static,
                Early: 'static,
                Tokens: 'static,
                Writers: Capability,
                Resumers: Capability,
            ] [<I as Pos>::Inner] [];
            parameter_writers => [$($writer)+];
            parameter_resumers => [$($resumer)+];
            $($name => [$($needs)+];)+
        }
    };
}

handshake_branches! {
    parameter_writers => [Cap<Writers>];
    parameter_resumers => [Cap<Resumers>];
    initial_keys => [List![
        Ref<PacketProtectionBackend<<T as StateMakerChoices>::Crypto>>,
        Mut<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
        Under<DatagramAcceptance, Ref<InitialDestinationConnectionIds>>,
    ]];
    crypto_input => [Mut<CryptoReceiver<CryptoReceiveBufferOf<T>>>];
    crypto_output => [Mut<CryptoSender<CryptoSendBufferOf<T>>>];
    crypto_output_changed => [Fire<CryptoOutputChanged>];
    local_parameters => [List![
        Under<DatagramAcceptance, List![Ref<FirstLocalConnectionId>, Ref<InitialDestinationConnectionIds>]>,
        Mut<LocalTransportParameters<Part>>
    ]];
    peer_ids => [List![
        Ref<PeerHandshakeConnectionId>,
        Under<DatagramAcceptance, Ref<InitialDestinationConnectionIds>>
    ]];
    peer_parameters => [List![
        Mut<PeerTransportParameters<TransportParameterSlots<P>>>,
        Mut<RecoveryPeerLimits>, Mut<QuicBitState<P>>
    ]];
    events => [List![
        Mut<ConnectionEventSink<EventsOf<T, P>>>,
        Clock<<T as ConnectionChoices>::Clock>
    ]];
    local_parameters_sent => [Fire<LocalTransportParametersSent>];
    peer_parameters_known => [Fire<PeerTransportParametersKnown>];
    handshake_keys => [List![
        Ref<PacketProtectionBackend<<T as StateMakerChoices>::Crypto>>,
        Mut<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>,
        Mut<ConnectionEventSink<EventsOf<T, P>>>,
        Clock<<T as ConnectionChoices>::Clock>,
    ]];
    early_keys => [List![
        Ref<PacketProtectionBackend<<T as StateMakerChoices>::Crypto>>,
        Mut<Early>,
        Mut<ConnectionEventSink<EventsOf<T, P>>>,
        Clock<<T as ConnectionChoices>::Clock>,
    ]];
    application_keys => [List![
        Ref<PacketProtectionBackend<<T as StateMakerChoices>::Crypto>>,
        Mut<
            OneRttKeys<
                <T as StateMakerChoices>::Crypto,
                InstantOf<T>,
                VersionOf<P>,
                OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>,
            >,
        >,
        Mut<ConnectionEventSink<EventsOf<T, P>>>,
        Clock<<T as ConnectionChoices>::Clock>,
    ]];
    client_keys => [List![
        Ref<PacketProtectionBackend<<T as StateMakerChoices>::Crypto>>,
        Mut<
            OneRttKeys<
                <T as StateMakerChoices>::Crypto,
                InstantOf<T>,
                VersionOf<P>,
                OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>,
            >,
        >,
        Mut<Early>,
    ]];
    handshake_keys_installed => [Fire<KeysInstalled<Handshake>>];
    early_keys_installed => [Fire<KeysInstalled<ZeroRtt>>];
    application_keys_installed => [Fire<KeysInstalled<OneRtt>>];
    early_keys_discarded => [Fire<KeysDiscarded<ZeroRtt>>];
    send_keys_changed => [Fire<SendKeysChanged>];
    early_rejected => [Fire<ZeroRttRejected>];
    handle => [Mut<ConnectionHandleStateOf<T, P>>];
    completion => [List![Mut<ConnectionExporter<ExporterOf<T>>>, Mut<ConnectionHandleStateOf<T, P>>]];
    confirmation => [Under<DatagramAcceptance, Mut<HandshakeNotice>>];
    side_state => [Mut<Own>];
    new_tokens => [Mut<Tokens>];
    active_links => [Under<DatagramAcceptance, Ref<ActiveLinkPath<LinkIdOf<T>>>>];
    path_receivers => [Under<DatagramAcceptance,
        Mut<LogicalPathInput<<T as ConnectionChoices>::Link,
            <T as MakerChoices>::Receiver, VersionOf<P>>>
    >];
    receive_settings => [Mut<PathReceiveSettings>];
    requests => [Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>];
    close_record => [Mut<CloseReasonRecord<CloseCauseOf<T, P>>>];
    confirmed => [Fire<HandshakeConfirmed>];
    handshake_done => [Fire<HandshakeDonePendingChanged>];
    new_token => [Fire<NewTokenPendingChanged>];
    closing => [Cap<CloseFromAnyNode<T, P>>];
}

/// The view of a handshake batch, retaining the generated borrow position.
#[doc(hidden)]
pub struct HandshakeBatchLoan<'a, C: Capability, I: Pos> {
    steps: View<'a, C::Needs, I>,
}

macro_rules! field_method {
    ($name:ident, $view:ty, $branch:ident) => {
        fn $name<R>(&mut self, visit: impl FnOnce($view) -> R) -> R {
            self.$branch(visit)
        }
    };
    ($name:ident, $view:ty, $branch:ident, $fields:ident { $($field:ident),+ }) => {
        fn $name<R>(&mut self, visit: impl FnOnce($view) -> R) -> R {
            self.$branch(|list_pat![$($field),+]| visit($fields { $($field),+ }))
        }
    };
}

macro_rules! fire_method {
    ($name:ident, $branch:ident) => {
        fn $name(&mut self) {
            self.$branch(|mut firing| firing.fire(()));
        }
    };
}

impl<T, P, Q, Own, Early, Tokens, Writers, Resumers, I> super::phases::sealed::Sealed
    for HandshakeBatchLoan<'_, HandshakeBatch<T, P, Q, Own, Early, Tokens, Writers, Resumers>, I>
where
    T: Choices<Clock: 'static>,
    <T as V1Choices>::Side: Side<Own = Own>
        + StateSide<
            NewTokens = Tokens,
            OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>, VersionOf<P>> = Early,
        >,
    <T as StateMakerChoices>::Crypto: 'static,
    P: ProtocolList
        + LogicalPathKeys
        + ConnectionErrorsOf
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    TransportParameterSlots<P>: 'static,
    Q: 'static,
    Own: 'static,
    Early: 'static,
    Tokens: 'static,
    Writers: Capability,
    Resumers: Capability,
    I: Pos,
{
}

impl<T, P, Q, Own, Early, Tokens, Writers, Resumers, I> HandshakeInputs<T, P>
    for HandshakeBatchLoan<'_, HandshakeBatch<T, P, Q, Own, Early, Tokens, Writers, Resumers>, I>
where
    T: Choices<Clock: 'static>,
    <T as V1Choices>::Side: Side<Own = Own>
        + StateSide<
            NewTokens = Tokens,
            OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>, VersionOf<P>> = Early,
        >,
    <T as StateMakerChoices>::Crypto: 'static,
    P: ProtocolList
        + LogicalPathKeys
        + ConnectionErrorsOf
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    TransportParameterSlots<P>: 'static,
    Q: 'static,
    Own: 'static,
    Early: 'static,
    Tokens: 'static,
    Writers: Capability,
    Resumers: Capability,
    I: Pos,
{
    fn with_initial_keys<R>(
        &mut self,
        visit: impl FnOnce(&InitialKeySlot<InitialKeysOf<T::Crypto, P>>) -> R,
    ) -> R {
        self.initial_keys(|list_pat![_, keys, _]| visit(keys))
    }

    fn with_initial_keys_mut<R>(
        &mut self,
        visit: impl FnOnce(InitialKeyFields<'_, T, P>) -> R,
    ) -> Option<R> {
        self.initial_keys(|list_pat![backend, keys, destination_ids]| {
            let (_, ids) = destination_ids.iter().next()?;
            Some(visit(InitialKeyFields {
                backend,
                keys,
                initial_dcid: ids.made_with_ref(),
            }))
        })
    }
    field_method!(
        with_crypto_input,
        &mut CryptoReceiver<CryptoReceiveBufferOf<T>>,
        crypto_input
    );
    field_method!(
        with_crypto_output,
        &mut CryptoSender<CryptoSendBufferOf<T>>,
        crypto_output
    );
    fire_method!(notify_crypto_output, crypto_output_changed);

    fn with_local_parameters<R>(
        &mut self,
        visit: impl FnOnce(LocalParametersFields<'_>) -> R,
    ) -> Option<R> {
        self.local_parameters(|list_pat![handshake, parameters]| {
            let (_, list_pat![first, destination]) = handshake.iter().next()?;
            Some(visit(LocalParametersFields {
                first,
                destination,
                parameters,
            }))
        })
    }

    fn with_peer_ids<R>(&mut self, visit: impl FnOnce(PeerIdFields<'_>) -> R) -> Option<R> {
        self.peer_ids(|list_pat![chosen, ids]| {
            let (_, initial) = ids.iter().next()?;
            Some(visit(PeerIdFields { chosen, initial }))
        })
    }

    field_method!(
        with_peer_parameters,
        PeerParametersFields<'_, P>,
        peer_parameters,
        PeerParametersFields {
            parameters,
            limits,
            quic_bit
        }
    );
    field_method!(
        with_events,
        HandshakeEventFields<'_, T, P>,
        events,
        HandshakeEventFields { events, clock }
    );
    fire_method!(notify_peer_parameters, peer_parameters_known);

    field_method!(
        with_handshake_keys,
        HandshakeKeyFields<'_, T, P>,
        handshake_keys,
        HandshakeKeyFields {
            backend,
            keys,
            events,
            clock
        }
    );
    field_method!(
        with_early_keys,
        EarlyKeyFields<'_, T, P>,
        early_keys,
        EarlyKeyFields {
            backend,
            keys,
            events,
            clock
        }
    );
    field_method!(
        with_application_keys,
        ApplicationKeyFields<'_, T, P>,
        application_keys,
        ApplicationKeyFields {
            backend,
            keys,
            events,
            clock
        }
    );
    field_method!(
        with_client_keys,
        ClientKeyFields<'_, T, P>,
        client_keys,
        ClientKeyFields {
            backend,
            keys,
            early
        }
    );
    fire_method!(notify_handshake_keys, handshake_keys_installed);
    fire_method!(notify_early_keys, early_keys_installed);
    fire_method!(notify_application_keys, application_keys_installed);
    fire_method!(notify_early_keys_discarded, early_keys_discarded);
    fire_method!(notify_send_keys, send_keys_changed);
    fire_method!(notify_early_rejected, early_rejected);

    field_method!(with_handle, &mut ConnectionHandleStateOf<T, P>, handle);
    field_method!(
        with_completion,
        HandshakeCompletionFields<'_, T, P>,
        completion,
        HandshakeCompletionFields { exporter, handle }
    );
    field_method!(with_side_state, &mut Own, side_state);
    field_method!(with_new_tokens, &mut Tokens, new_tokens);

    fn ensure_receive_queue_byte_capacity(
        &mut self,
        bytes: usize,
    ) -> Result<bool, crate::v1::handshake::transport::ReceiveQueueGrowthError> {
        use crate::v1::handshake::transport::ReceiveQueueGrowthError;
        let changed = self.path_receivers(|mut receivers| {
            for (_, input) in receivers.iter_mut() {
                if input.is_initial() {
                    return input.ensure_receive_queue_byte_capacity(bytes);
                }
            }
            Err(ReceiveQueueGrowthError::NoReceiver)
        })?;
        if changed {
            self.receive_settings(|settings| settings.remember_increase(bytes));
        }
        Ok(changed)
    }

    fn active_peer(&mut self) -> Option<PeerOf<T>> {
        self.active_links(|sides| {
            sides
                .iter()
                .find_map(|(_, active)| active.link().map(|link| link.peer.clone()))
        })
    }

    field_method!(with_requests, HandshakeRequests<'_, T, P>, requests);
    field_method!(
        with_close_record,
        &mut CloseReasonRecord<CloseCauseOf<T, P>>,
        close_record
    );
    fn confirm_handshake(&mut self) {
        if !self.confirmation(|mut notices| {
            notices
                .iter_mut()
                .next()
                .is_some_and(|(_, notice)| notice.take())
        }) {
            return;
        }
        self.with_events(|fields| {
            if let Some(events) = fields.events.active() {
                events.connection_state(fields.clock.now(), ConnectionState::HandshakeConfirmed);
            }
        });
        self.confirmed(|mut firing| firing.fire(()));
        self.with_requests(|requests| {
            requests.push(NodeRequest::new(
                nitori_driver::structure::KeyAddress::here(),
                kind::ConnectionRequest::EndHandshake(crate::kind::CORE_REQUEST_SEAL),
            ));
        });
    }
    fire_method!(notify_handshake_done, handshake_done);
    fire_method!(notify_new_token, new_token);

    fn close(&mut self, reason: CloseReason<CloseCauseOf<T, P>>) {
        self.closing(|mut closing| {
            if closing.write_reason(reason) {
                closing.notify_close();
                closing.begin_closing();
            }
        });
    }
}

impl<T, P, Q, Own, Early, Tokens, Writers, Resumers, I> ParameterInputs<P>
    for HandshakeBatchLoan<'_, HandshakeBatch<T, P, Q, Own, Early, Tokens, Writers, Resumers>, I>
where
    T: Choices<Clock: 'static, Crypto: 'static>,
    P: ProtocolList
        + LogicalPathKeys
        + ConnectionErrorsOf
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + ParameterParts
        + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    TransportParameterSlots<P>: 'static,
    Q: CompositionContributions<LocalParameterWriters> + 'static,
    ContributionsOf<Q, LocalParameterWriters>: ParameterWriterCoverage<P>,
    Own: 'static,
    Early: 'static,
    Tokens: 'static,
    Writers: Capability,
    Resumers: Capability,
    for<'a> Writers::Object<'a, WriterPosition<I>>: HandshakeParameterWriter<P>,
    I: Pos,
{
    fn write_parameters(&mut self) -> WrittenParameters<P> {
        let (slots, published) = WritingParameters::<P>::with_declared_writers::<Q>(|writing| {
            self.parameter_writers(|mut loan| loan.write(writing));
        });
        WrittenParameters {
            slots,
            published: published.is_some(),
        }
    }

    fire_method!(notify_local_parameters, local_parameters_sent);
}

impl<T, P, Q, Own, Early, Tokens, Writers, Resumers, I> ResumptionInputs
    for HandshakeBatchLoan<'_, HandshakeBatch<T, P, Q, Own, Early, Tokens, Writers, Resumers>, I>
where
    T: Choices<Clock: 'static, Crypto: 'static>,
    P: ProtocolList
        + LogicalPathKeys
        + ConnectionErrorsOf
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    TransportParameterSlots<P>: 'static,
    Q: 'static,
    Own: 'static,
    Early: 'static,
    Tokens: 'static,
    Writers: Capability,
    Resumers: Capability,
    for<'a> Resumers::Object<'a, ResumerPosition<I>>: HandshakeParameterResumer,
    I: Pos,
{
    fn resume_parameters(&mut self, resuming: &mut ResumingParameters<'_>) {
        self.parameter_resumers(|mut loan| loan.resume(resuming));
    }
}
