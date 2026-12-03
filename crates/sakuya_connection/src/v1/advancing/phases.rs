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
        $crate::__v1_bind_handshake_inputs!($q, $choices, $parts);
        $crate::__v1_bind_held_input_notices!($q, $choices, $parts);
        $crate::__v1_bind_live_root!(
            $q, $crate::kind::Connection<$choices, $parts>, HandshakeRootPlan, HandshakeRootLoan
        );

        impl $crate::v1::advancing::phases::HandshakePlans<$choices, $parts> for $q {
            type Plan = HandshakeRootPlan;
        }

        impl $crate::v1::advancing::phases::HandshakeInputs<$choices, $parts> for HandshakeRootLoan<'_> {
            $crate::__v1_bind_handshake_phases! { @direct
                with_crypto_input => HandshakeExchangeInputs[]: &mut $crate::v1::crypto::CryptoReceiver<$crate::v1::CryptoReceiveBufferOf<$choices>>,
                with_crypto_output => HandshakeExchangeInputs[skip]: &mut $crate::v1::crypto::send::CryptoSender<$crate::v1::CryptoSendBufferOf<$choices>>,
                with_handle => HandshakeCompletionInputs[]: &mut $crate::v1::application_handles::connection::ConnectionHandleStateOf<$choices, $parts>,
                with_confirmation => HandshakeConfirmationState: &mut $crate::v1::confirmation::HandshakeConfirmation,
                with_side_state => HandshakeSideState: &mut <<$choices as $crate::v1::common_choices::V1Choices>::Side as $crate::v1::Side>::Own,
                with_new_tokens => HandshakeNewTokens: &mut <<$choices as $crate::v1::common_choices::V1Choices>::Side as $crate::v1::state_choices::StateSide>::NewTokens,
                with_requests => HandshakeRequests: $crate::v1::advancing::phases::HandshakeRequests<'_, $choices, $parts>,
                with_close_record => HandshakeCloseRecord: &mut $crate::v1::close::CloseReasonRecord<$crate::v1::CloseCauseOf<$choices, $parts>>,
            }
            $crate::__v1_bind_handshake_phases! { @fields
                with_local_parameters => HandshakeExchangeInputs[skip skip]:
                    $crate::v1::advancing::phases::LocalParametersFields<'_> => [$crate::v1::advancing::phases::LocalParametersFields] { first, destination, parameters },
                with_peer_ids => HandshakeExchangeInputs[skip skip skip]:
                    $crate::v1::advancing::phases::PeerIdFields<'_> => [$crate::v1::advancing::phases::PeerIdFields] { chosen, initial },
                with_peer_parameters => HandshakePeerParameters:
                    $crate::v1::advancing::phases::PeerParametersFields<'_, $parts> => [$crate::v1::advancing::phases::PeerParametersFields] { parameters, limits },
                with_events => HandshakeEvents:
                    $crate::v1::advancing::phases::HandshakeEventFields<'_, $choices, $parts> => [$crate::v1::advancing::phases::HandshakeEventFields] { events, clock },
                with_handshake_keys => InstallHandshakeKeys:
                    $crate::v1::advancing::phases::HandshakeKeyFields<'_, $choices, $parts> => [$crate::v1::advancing::phases::HandshakeKeyFields] { backend, keys, events, clock },
                with_early_keys => HandshakeKeyInputs[]:
                    $crate::v1::advancing::phases::EarlyKeyFields<'_, $choices, $parts> => [$crate::v1::advancing::phases::EarlyKeyFields] { backend, keys, events, clock },
                with_application_keys => HandshakeKeyInputs[skip]:
                    $crate::v1::advancing::phases::ApplicationKeyFields<'_, $choices, $parts> => [$crate::v1::advancing::phases::ApplicationKeyFields] { backend, keys, events, clock },
                with_client_keys => HandshakeKeyInputs[skip skip]:
                    $crate::v1::advancing::phases::ClientKeyFields<'_, $choices> => [$crate::v1::advancing::phases::ClientKeyFields] { backend, keys, early },
                with_completion => HandshakeCompletionInputs[skip]:
                    $crate::v1::advancing::phases::HandshakeCompletionFields<'_, $choices, $parts> => [$crate::v1::advancing::phases::HandshakeCompletionFields] { exporter, handle },
            }
            $crate::__v1_bind_handshake_phases! { @fire
                notify_handshake_keys => FireHandshakeKeysInstalled,
                notify_early_keys => FireZeroRttKeysInstalled,
                notify_application_keys => FireOneRttKeysInstalled,
                notify_early_keys_discarded => FireZeroRttKeysDiscarded,
                notify_send_keys => FireSendKeysChanged,
                notify_close_written => FireClosing,
                notify_new_token => FireNewTokenPendingChanged,
                notify_handshake_done => FireHandshakeDonePendingChanged,
            }
            $crate::__v1_bind_handshake_phases! { @reactions
                notify_crypto_output => FireCryptoOutputChanged,
                notify_peer_parameters => FirePeerTransportParametersKnown,
                notify_early_rejected => FireZeroRttRejected,
                notify_confirmed => FireHandshakeConfirmed,
            }

            fn active_peer(&mut self) -> Option<$crate::v1::connection_ids::PeerOf<$choices>> {
                self.lend::<HandshakeCompletionInputs, _>(|steps| steps.skip().skip().next(|paths| {
                    paths.iter().find_map(|(_, ::nitori_driver::nitori_hetero::list_pat![role, link])| {
                        (**role == $crate::role::LinkPathRole::Active).then(|| link.peer.clone())
                    })
                }).0)
            }
        }

        impl $crate::v1::advancing::phases::ParameterInputs<$parts> for HandshakeRootLoan<'_> {
            fn write_parameters(&mut self) -> $crate::v1::advancing::phases::WrittenParameters<$parts> {
                let (slots, published) = self.lend::<HandshakeParameterWriters, _>(
                    <$q as $crate::v1::parameters::WriteLocalParameters<$parts>>::write_parameters,
                );
                $crate::v1::advancing::phases::WrittenParameters {
                    slots,
                    published: published.is_some(),
                }
            }

            $crate::__v1_bind_handshake_phases! { @reactions
                notify_local_parameters => FireLocalTransportParametersSent,
            }
        }

        $($crate::__v1_bind_handshake_phases!(@server $server; $q, $parts);)?
    };
    (@direct $($method:ident => $plan:ident $([$($skip:ident)*])? : $view:ty),+ $(,)?) => {$(
        fn $method<R>(&mut self, f: impl FnOnce($view) -> R) -> R {
            $crate::__v1_bind_handshake_phases!(@lend self, $plan $([$($skip)*])?; f)
        }
    )+};
    (@fields $($method:ident => $plan:ident $([$($skip:ident)*])? : $view:ty => [$($constructor:tt)+] { $($field:ident),+ }),+ $(,)?) => {$(
        fn $method<R>(&mut self, f: impl FnOnce($view) -> R) -> R {
            $crate::__v1_bind_handshake_phases!(@lend self, $plan $([$($skip)*])?; |::nitori_driver::nitori_hetero::list_pat![$($field),+]| {
                f($($constructor)+ { $($field),+ })
            })
        }
    )+};
    (@lend $loan:ident, $plan:ident [$($skip:ident)*]; $consume:expr) => {
        $loan.lend::<$plan, _>(|steps| steps$(.$skip())*.next($consume).0)
    };
    (@lend $loan:ident, $plan:ident; $consume:expr) => {
        $loan.lend::<$plan, _>($consume)
    };
    (@fire $($method:ident => $plan:ty),+ $(,)?) => {$(
        fn $method(&mut self) {
            self.lend::<$plan, _>(|mut firing| firing.fire(()));
        }
    )+};
    (@reactions $($method:ident => $plan:ty),+ $(,)?) => {$(
        fn $method(&mut self) {
            self.lend::<$plan, _>(|mut firing| firing.fire(()))
                .expect("the handshake root must lend its reaction");
        }
    )+};
    (@server server; $q:ty, $parts:ty) => {
        impl $crate::v1::advancing::phases::ResumptionInputs for HandshakeRootLoan<'_> {
            fn resume_parameters(&mut self, resuming: &mut $crate::v1::parameters::ResumingParameters<'_>) {
                self.lend::<HandshakeParameterResumers, _>(|fields| {
                    <$q as $crate::v1::parameters::ResumeLocalParameters<$parts>>::resume_parameters(fields, resuming);
                });
            }
        }
    };
}
