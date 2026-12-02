//! Named fields and ordered notifications used by a native handshake.

use nitori_driver::{
    call::Composition,
    driver::{ScopedNeed, ScopedOperation},
    need::{LentClock, RequestBox},
    request::NodeRequest,
};
use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};

use crate::{
    clock::InstantOf,
    error::ConnectionErrorsOf,
    kind::{self, ConnectionPriority},
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, EventsOf, Part, Side,
        application_handles::connection::{ConnectionHandleStateOf, ExporterOf},
        close::CloseReasonRecord,
        confirmation::HandshakeConfirmation,
        connection_ids::{
            FirstLocalConnectionId, InitialDestinationConnectionIds, PeerHandshakeConnectionId,
            PeerOf,
        },
        crypto::{CryptoReceiver, send::CryptoSender},
        events::ConnectionEventSink,
        keys::{HandshakeKeys, OneRttKeys, PacketProtectionBackend},
        parameters::{LocalTransportParameters, PeerTransportParameters, ResumingParameters},
        recovery::timeout_driver::RecoveryPeerLimits,
        state_choices::{CryptoReceiveBufferOf, CryptoSendBufferOf, OwnZeroRttKeysOf, StateSide},
    },
};

use super::ConnectionExporter;

/// Local parameters and the connection IDs carried in them.
pub struct LocalParametersFields<'a> {
    pub first: &'a FirstLocalConnectionId,
    pub destination: &'a InitialDestinationConnectionIds,
    pub parameters: &'a mut LocalTransportParameters<Part>,
}

/// The connection IDs used to check the peer's transport parameters.
pub struct PeerIdFields<'a> {
    pub chosen: &'a PeerHandshakeConnectionId,
    pub initial: &'a InitialDestinationConnectionIds,
}

/// Peer parameters and the recovery limits derived from them.
pub struct PeerParametersFields<'a, P: ParametersOf<TransportParameterSpace>> {
    pub parameters: &'a mut PeerTransportParameters<TransportParameterSlots<P>>,
    pub limits: &'a mut RecoveryPeerLimits,
}

/// The event sink and clock for handshake events.
pub struct HandshakeEventFields<'a, T: Choices, P: 'static> {
    pub events: &'a mut ConnectionEventSink<EventsOf<T, P>>,
    pub clock: &'a LentClock<T::Clock>,
}

/// Handshake keys and the fields used to install and report them.
pub struct HandshakeKeyFields<'a, T: Choices, P: 'static> {
    pub backend: &'a PacketProtectionBackend<T::Crypto>,
    pub keys: &'a mut HandshakeKeys<T::Crypto>,
    pub events: &'a mut ConnectionEventSink<EventsOf<T, P>>,
    pub clock: &'a LentClock<T::Clock>,
}

/// The choice-specific 0-RTT keys and the fields used to install and report them.
pub struct EarlyKeyFields<'a, T: Choices, P: 'static> {
    pub backend: &'a PacketProtectionBackend<T::Crypto>,
    pub keys: &'a mut OwnZeroRttKeysOf<T>,
    pub events: &'a mut ConnectionEventSink<EventsOf<T, P>>,
    pub clock: &'a LentClock<T::Clock>,
}

/// The 1-RTT keys and the fields used to install and report them.
pub struct ApplicationKeyFields<'a, T: Choices, P: 'static> {
    pub backend: &'a PacketProtectionBackend<T::Crypto>,
    pub keys: &'a mut OneRttKeys<T::Crypto, InstantOf<T>>,
    pub events: &'a mut ConnectionEventSink<EventsOf<T, P>>,
    pub clock: &'a LentClock<T::Clock>,
}

/// The client's 1-RTT keys and the early sending keys they replace.
pub struct ClientKeyFields<'a, T: Choices> {
    pub backend: &'a PacketProtectionBackend<T::Crypto>,
    pub keys: &'a mut OneRttKeys<T::Crypto, InstantOf<T>>,
    pub early: &'a mut OwnZeroRttKeysOf<T>,
}

/// Where a successful handshake stores the exporter and completion facts.
pub struct HandshakeCompletionFields<'a, T: Choices, P: ConnectionErrorsOf> {
    pub exporter: &'a mut ConnectionExporter<ExporterOf<T>>,
    pub handle: &'a mut ConnectionHandleStateOf<T, P>,
}

type Root<T, P> = kind::Connection<T, P>;

/// The root requests used to create or rebuild Established.
pub type HandshakeRequests<'a, T, P> = RequestBox<'a, NodeRequest<Root<T, P>, Root<T, P>>>;

/// The short phases of a native handshake, in one driver batch.
pub trait HandshakeInputs<T, P>
where
    T: Choices,
    P: LogicalPathKeys
        + ConnectionErrorsOf
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
{
    fn with_crypto_input<R>(
        &mut self,
        f: impl FnOnce(&mut CryptoReceiver<CryptoReceiveBufferOf<T>>) -> R,
    ) -> R;
    fn with_crypto_output<R>(
        &mut self,
        f: impl FnOnce(&mut CryptoSender<CryptoSendBufferOf<T>>) -> R,
    ) -> R;
    fn notify_crypto_output(&mut self);
    fn with_local_parameters<R>(&mut self, f: impl FnOnce(LocalParametersFields<'_>) -> R) -> R;
    fn with_peer_ids<R>(&mut self, f: impl FnOnce(PeerIdFields<'_>) -> R) -> R;
    fn with_peer_parameters<R>(&mut self, f: impl FnOnce(PeerParametersFields<'_, P>) -> R) -> R;
    fn with_events<R>(&mut self, f: impl FnOnce(HandshakeEventFields<'_, T, P>) -> R) -> R;
    fn with_handshake_keys<R>(&mut self, f: impl FnOnce(HandshakeKeyFields<'_, T, P>) -> R) -> R;
    fn with_early_keys<R>(&mut self, f: impl FnOnce(EarlyKeyFields<'_, T, P>) -> R) -> R;
    fn with_application_keys<R>(
        &mut self,
        f: impl FnOnce(ApplicationKeyFields<'_, T, P>) -> R,
    ) -> R;
    fn with_client_keys<R>(&mut self, f: impl FnOnce(ClientKeyFields<'_, T>) -> R) -> R;
    fn with_handle<R>(&mut self, f: impl FnOnce(&mut ConnectionHandleStateOf<T, P>) -> R) -> R;
    fn with_completion<R>(&mut self, f: impl FnOnce(HandshakeCompletionFields<'_, T, P>) -> R)
    -> R;
    fn with_confirmation<R>(&mut self, f: impl FnOnce(&mut HandshakeConfirmation) -> R) -> R;
    fn with_side_state<R>(&mut self, f: impl FnOnce(&mut <T::Side as Side>::Own) -> R) -> R;
    fn with_new_tokens<R>(
        &mut self,
        f: impl FnOnce(&mut <T::Side as StateSide>::NewTokens) -> R,
    ) -> R;
    fn with_requests<R>(&mut self, f: impl FnOnce(HandshakeRequests<'_, T, P>) -> R) -> R;
    fn with_close_record<R>(
        &mut self,
        f: impl FnOnce(&mut CloseReasonRecord<CloseCauseOf<T, P>>) -> R,
    ) -> R;
    fn active_peer(&mut self) -> Option<PeerOf<T>>;
    fn notify_peer_parameters(&mut self);
    fn notify_handshake_keys(&mut self);
    fn notify_early_keys(&mut self);
    fn notify_application_keys(&mut self);
    fn notify_early_keys_discarded(&mut self);
    fn notify_send_keys(&mut self);
    fn notify_early_rejected(&mut self);
    fn notify_confirmed(&mut self);
    fn notify_handshake_done(&mut self);
    fn notify_new_token(&mut self);
    fn notify_close_written(&mut self);
}

/// The joined parameters and whether any part published its values for the first time.
pub struct WrittenParameters<P: ParametersOf<TransportParameterSpace>> {
    pub slots: TransportParameterSlots<P>,
    pub published: bool,
}

/// The local parameter writers used in either side's handshake.
pub trait ParameterInputs<P: ParametersOf<TransportParameterSpace>> {
    fn write_parameters(&mut self) -> WrittenParameters<P>;
    fn notify_local_parameters(&mut self);
}

/// Parameter resumption used when the server accepts a session ticket.
pub trait ResumptionInputs {
    fn resume_parameters(&mut self, resuming: &mut ResumingParameters<'_>);
}

/// Declares the independent field loans of a connection's handshake.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_handshake_fields {
    (operations [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty)) => {
        $crate::__v1_handshake_fields! {
            @fields [$($callback)+] [$($state)*] [$q, $choices, $parts] {
                HandshakeLocalParameters: [$crate::v1::advancing::phases::LocalParametersFields<'a>]
                    => (view => $crate::v1::advancing::phases::LocalParametersFields {
                        first: view.first_local_connection_id,
                        destination: view.initial_destination_connection_ids,
                        parameters: view.local_transport_parameters,
                    })
                HandshakePeerIds: [$crate::v1::advancing::phases::PeerIdFields<'a>]
                    => (view => $crate::v1::advancing::phases::PeerIdFields {
                        chosen: view.peer_handshake_connection_id,
                        initial: view.initial_destination_connection_ids,
                    })
                HandshakePeerParameters: [$crate::v1::advancing::phases::PeerParametersFields<'a, $parts>]
                    => (view => $crate::v1::advancing::phases::PeerParametersFields {
                        parameters: view.peer_transport_parameters,
                        limits: view.recovery_peer_limits,
                    })
                HandshakeEvents: [$crate::v1::advancing::phases::HandshakeEventFields<'a, $choices, $parts>]
                    => (view => $crate::v1::advancing::phases::HandshakeEventFields {
                        events: view.events,
                        clock: view.clock,
                    })
                InstallHandshakeKeys: [$crate::v1::advancing::phases::HandshakeKeyFields<'a, $choices, $parts>]
                    => (view => $crate::v1::advancing::phases::HandshakeKeyFields {
                        backend: view.packet_protection,
                        keys: view.handshake_keys,
                        events: view.events,
                        clock: view.clock,
                    })
                InstallEarlyKeys: [$crate::v1::advancing::phases::EarlyKeyFields<'a, $choices, $parts>]
                    => (view => $crate::v1::advancing::phases::EarlyKeyFields {
                        backend: view.packet_protection,
                        keys: view.own_zero_rtt_keys,
                        events: view.events,
                        clock: view.clock,
                    })
                InstallApplicationKeys: [$crate::v1::advancing::phases::ApplicationKeyFields<'a, $choices, $parts>]
                    => (view => $crate::v1::advancing::phases::ApplicationKeyFields {
                        backend: view.packet_protection,
                        keys: view.keys,
                        events: view.events,
                        clock: view.clock,
                    })
                CompleteClientKeys: [$crate::v1::advancing::phases::ClientKeyFields<'a, $choices>]
                    => (view => $crate::v1::advancing::phases::ClientKeyFields {
                        backend: view.packet_protection,
                        keys: view.keys,
                        early: view.own_zero_rtt_keys,
                    })
                HandshakeHandle: [&'a mut $crate::v1::application_handles::connection::ConnectionHandleStateOf<$choices, $parts>]
                    => (view => view.handle_state)
                HandshakeCompletion: [$crate::v1::advancing::phases::HandshakeCompletionFields<'a, $choices, $parts>]
                    => (view => $crate::v1::advancing::phases::HandshakeCompletionFields {
                        exporter: view.connection_exporter,
                        handle: view.handle_state,
                    })
                HandshakeConfirmationState: [&'a mut $crate::v1::confirmation::HandshakeConfirmation]
                    => (view => view.handshake_confirmation)
                HandshakeSideState: [&'a mut <<$choices as $crate::v1::common_choices::V1Choices>::Side as $crate::v1::Side>::Own]
                    => (view => view.side_state)
                HandshakeNewTokens: [&'a mut <<$choices as $crate::v1::common_choices::V1Choices>::Side as $crate::v1::state_choices::StateSide>::NewTokens]
                    => (view => view.new_tokens)
            } [
                scoped [HandshakeActivePeer] [Option<$crate::v1::connection_ids::PeerOf<$choices>>]
                    on [$crate::kind::Connection<$choices, $parts>] {
                    |root, _at, _context| {
                        use ::nitori_driver::driver::child_storage_ref;
                        type Root = $crate::kind::Connection<$choices, $parts>;
                        type Path = $crate::kind::LogicalPath<$choices, $parts>;
                        type LinkPath = $crate::kind::LinkPath<$choices, $parts>;
                        Some(child_storage_ref::<Root, Path, _, _>(&root).iter().find_map(|(_, path)| {
                            child_storage_ref::<Path, LinkPath, _, _>(path).iter().find_map(|(link, path)| {
                                (path.data.role == $crate::role::LinkPathRole::Active).then(|| link.peer.clone())
                            })
                        }))
                    }
                }
            ]
        }
    };
    (operations [$($callback:tt)+] ($($state:tt)*) (v1_writers, $q:ty, $choices:ty, $parts:ty)) => {
        $crate::__v1_handshake_fields! {
            @fields [$($callback)+] [$($state)*] [$q, $choices, $parts] {
                HandshakeParameterWriters: [<$q as $crate::v1::parameters::WriteLocalParameters<$parts>>::Loan<'a>]
                    => (view => view.local_transport_parameters)
            }
        }
    };
    (operations [$($callback:tt)+] ($($state:tt)*) (v1_resumers, $q:ty, $choices:ty, $parts:ty)) => {
        $crate::__v1_handshake_fields! {
            @fields [$($callback)+] [$($state)*] [$q, $choices, $parts] {
                HandshakeParameterResumers: [<$q as $crate::v1::parameters::ResumeLocalParameters<$parts>>::Loan<'a>]
                    => (view => $crate::v1::parameters::ParameterResumptionLoan {
                        local: view.local_transport_parameters,
                        policy: view.resumed_parameters_policy,
                    })
            }
        }
    };
    (@fields [$($callback:tt)+] [$($state:tt)*] [$q:ty, $choices:ty, $parts:ty] {
        $($marker:ident: [$loan:ty] => ($view:ident => $fields:expr))*
    } $([$($rest:tt)*])?) => {
        $($callback)+! {
            $($state)* => [
                $(
                    scoped [$marker] [$loan] on [$crate::kind::Connection<$choices, $parts>] {
                        |root, at, context| {
                            type Kind = $crate::kind::Connection<$choices, $parts>;
                            let $view = <$q as ::nitori_driver::driver::OperationView<Kind>>::view(root, at, context)?;
                            Some($fields)
                        }
                    }
                )*
                $($($rest)*)?
            ]
        }
    };
}

/// Selects the operation that supplies a native handshake's named phases.
pub trait HandshakePlans<T, P>: Composition<Priority = ConnectionPriority>
where
    T: Choices,
    P: LogicalPathKeys
        + ConnectionErrorsOf
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
{
    type Plan: for<'a> ScopedOperation<
            Self,
            Root<T, P>,
            View<'a>: HandshakeInputs<T, P> + ParameterInputs<P>,
        > + 'static;
}

/// The named phases lent to one poll of a handshake call.
pub type HandshakeNeeds<Q, T, P> = ScopedNeed<Q, Root<T, P>, <Q as HandshakePlans<T, P>>::Plan>;

/// The declared phases used by the server when resuming a session.
pub type HandshakeLoan<'a, Q, T, P> =
    <<Q as HandshakePlans<T, P>>::Plan as ScopedOperation<Q, Root<T, P>>>::View<'a>;

/// Binds a composition's declared phases to the generic handshake.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_handshake_phases {
    ($q:ty, $choices:ty, $parts:ty $(, $server:ident)?) => {
        impl $crate::v1::advancing::phases::HandshakePlans<$choices, $parts> for $q {
            type Plan = HandshakeRootPhases;
        }

        impl $crate::v1::advancing::phases::HandshakeInputs<$choices, $parts> for HandshakeRootLoan<'_> {
            $crate::__v1_bind_handshake_phases! { @fields
                with_crypto_input => crypto_input: &mut $crate::v1::crypto::CryptoReceiver<$crate::v1::CryptoReceiveBufferOf<$choices>>,
                with_crypto_output => crypto_output: &mut $crate::v1::crypto::send::CryptoSender<$crate::v1::CryptoSendBufferOf<$choices>>,
                with_local_parameters => local_parameters: $crate::v1::advancing::phases::LocalParametersFields<'_>,
                with_peer_ids => peer_ids: $crate::v1::advancing::phases::PeerIdFields<'_>,
                with_peer_parameters => peer_parameters: $crate::v1::advancing::phases::PeerParametersFields<'_, $parts>,
                with_events => events: $crate::v1::advancing::phases::HandshakeEventFields<'_, $choices, $parts>,
                with_handshake_keys => handshake_keys: $crate::v1::advancing::phases::HandshakeKeyFields<'_, $choices, $parts>,
                with_early_keys => early_keys: $crate::v1::advancing::phases::EarlyKeyFields<'_, $choices, $parts>,
                with_application_keys => application_keys: $crate::v1::advancing::phases::ApplicationKeyFields<'_, $choices, $parts>,
                with_client_keys => client_keys: $crate::v1::advancing::phases::ClientKeyFields<'_, $choices>,
                with_handle => handle: &mut $crate::v1::application_handles::connection::ConnectionHandleStateOf<$choices, $parts>,
                with_completion => completion: $crate::v1::advancing::phases::HandshakeCompletionFields<'_, $choices, $parts>,
                with_confirmation => confirmation: &mut $crate::v1::confirmation::HandshakeConfirmation,
                with_side_state => side_state: &mut <<$choices as $crate::v1::common_choices::V1Choices>::Side as $crate::v1::Side>::Own,
                with_new_tokens => new_tokens: &mut <<$choices as $crate::v1::common_choices::V1Choices>::Side as $crate::v1::state_choices::StateSide>::NewTokens,
                with_requests => requests: $crate::v1::advancing::phases::HandshakeRequests<'_, $choices, $parts>,
                with_close_record => record_close: &mut $crate::v1::close::CloseReasonRecord<$crate::v1::CloseCauseOf<$choices, $parts>>,
            }
            $crate::__v1_bind_handshake_phases! { @reactions
                notify_crypto_output => crypto_output_changed,
                notify_peer_parameters => peer_parameters_known,
                notify_handshake_keys => keys_installed_handshake,
                notify_early_keys => keys_installed_zero_rtt,
                notify_application_keys => keys_installed_one_rtt,
                notify_early_keys_discarded => keys_discarded_zero_rtt,
                notify_send_keys => send_keys_changed,
                notify_early_rejected => early_rejected,
                notify_confirmed => confirmed,
                notify_handshake_done => handshake_done_changed,
                notify_new_token => new_token_changed,
                notify_close_written => fire_closing,
            }

            fn active_peer(&mut self) -> Option<$crate::v1::connection_ids::PeerOf<$choices>> {
                HandshakeRootLoan::active_peer(self, core::convert::identity)
                    .expect("the handshake root is present in the current batch")
            }
        }

        impl $crate::v1::advancing::phases::ParameterInputs<$parts> for HandshakeRootLoan<'_> {
            fn write_parameters(&mut self) -> $crate::v1::advancing::phases::WrittenParameters<$parts> {
                let (slots, published) = self.parameter_writers(
                    <$q as $crate::v1::parameters::WriteLocalParameters<$parts>>::write_parameters,
                ).expect("the handshake root is present in the current batch");
                $crate::v1::advancing::phases::WrittenParameters {
                    slots,
                    published: published.is_some(),
                }
            }

            $crate::__v1_bind_handshake_phases! { @reactions
                notify_local_parameters => local_parameters_sent,
            }
        }

        $($crate::__v1_bind_handshake_phases!(@server $server; $q, $parts);)?
    };
    (@fields $($method:ident => $phase:ident: $loan:ty),+ $(,)?) => {$(
        fn $method<R>(&mut self, f: impl FnOnce($loan) -> R) -> R {
            self.$phase(f).expect("the handshake root is present in the current batch")
        }
    )+};
    (@reactions $($method:ident => $phase:ident),+ $(,)?) => {$(
        fn $method(&mut self) {
            // The handshake borrows the live root in this batch.
            self.$phase(|mut firing| firing.fire(()))
                .flatten().expect("the handshake root must lend its reaction");
        }
    )+};
    (@server server; $q:ty, $parts:ty) => {
        impl $crate::v1::advancing::phases::ResumptionInputs for HandshakeRootLoan<'_> {
            fn resume_parameters(&mut self, resuming: &mut $crate::v1::parameters::ResumingParameters<'_>) {
                self.parameter_resumers(|fields| {
                    <$q as $crate::v1::parameters::ResumeLocalParameters<$parts>>::resume_parameters(fields, resuming);
                }).expect("the handshake root is present in the current batch");
            }
        }
    };
}
