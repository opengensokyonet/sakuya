//! The short borrows used to advance a handshake in a declared composition.

use core::marker::PhantomData;

use nitori_driver::{
    capability::{Capability, CompositionContributions, Contribute, ContributionsOf, EachRun},
    export_needs,
    need::{
        Clock, Fire, Members, Mut, Need, OwnKey, Pos, Ref, Requests, SequentialNeeds, Under, View,
    },
    nitori_hetero::{List, list_pat},
    request::NodeRequest,
};
use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    kind,
    role::LinkPathRole,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, EventsOf, Part, Side,
        application_handles::connection::{ConnectionHandleStateOf, ExporterOf},
        close::CloseReasonRecord,
        common_choices::{ResumedParametersPolicyOf, V1Choices},
        component_events::{
            CloseReasonWritten, CryptoOutputChanged, HandshakeConfirmed,
            HandshakeDonePendingChanged, KeysDiscarded, KeysInstalled,
            LocalTransportParametersSent, NewTokenPendingChanged, PeerTransportParametersKnown,
            ZeroRttRejected,
            level::{Handshake, OneRtt, ZeroRtt},
        },
        confirmation::HandshakeConfirmation,
        connection_ids::{
            FirstLocalConnectionId, InitialDestinationConnectionIds, PeerHandshakeConnectionId,
            PeerOf,
        },
        crypto::{CryptoReceiver, send::CryptoSender},
        events::ConnectionEventSink,
        keys::{HandshakeKeys, OneRttKeys, PacketProtectionBackend},
        parameters::{
            LocalParameterResumers, LocalParameterWriters, LocalTransportParameters,
            ParameterParts, ParameterWriterCoverage, PeerTransportParameters, ResumePartParameters,
            ResumingParameters, WritePartParameters, WritingParameters,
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
        LocalParametersFields, ParameterInputs, PeerIdFields, PeerParametersFields,
        ResumptionInputs, WrittenParameters,
    },
};

/// The needs of a handshake poll, with a composition's parameter contributions.
#[doc(hidden)]
#[allow(clippy::type_complexity)]
pub struct HandshakeBatch<T, P, Q, Own, Early, Tokens, Writers, Resumers>(
    PhantomData<fn() -> (T, P, Q, Own, Early, Tokens, Writers, Resumers)>,
);

#[export_needs(export)]
impl<T, P, Q, Own, Early, Tokens, Writers, Resumers> Capability
    for HandshakeBatch<T, P, Q, Own, Early, Tokens, Writers, Resumers>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys
        + ConnectionErrorsOf
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    T::Crypto: 'static,
    TransportParameterSlots<P>: 'static,
    Q: 'static,
    Own: 'static,
    Early: 'static,
    Tokens: 'static,
    Writers: Need,
    Resumers: Need,
{
    type Needs = SequentialNeeds<
        List![
            SequentialNeeds<
                List![
                    Mut<CryptoReceiver<CryptoReceiveBufferOf<T>>>,
                    Mut<CryptoSender<CryptoSendBufferOf<T>>>,
                    Fire<CryptoOutputChanged>,
                ],
            >,
            SequentialNeeds<
                List![
                    List![
                        Ref<FirstLocalConnectionId>,
                        Ref<InitialDestinationConnectionIds>,
                        Mut<LocalTransportParameters<Part>>
                    ],
                    List![
                        Ref<PeerHandshakeConnectionId>,
                        Ref<InitialDestinationConnectionIds>
                    ],
                    List![
                        Mut<PeerTransportParameters<TransportParameterSlots<P>>>,
                        Mut<RecoveryPeerLimits>
                    ],
                    List![
                        Mut<ConnectionEventSink<EventsOf<T, P>>>,
                        Clock<<T as ConnectionChoices>::Clock>
                    ],
                    Writers,
                    Resumers,
                    Fire<LocalTransportParametersSent>,
                    Fire<PeerTransportParametersKnown>,
                ],
            >,
            SequentialNeeds<
                List![
                    List![
                        Ref<PacketProtectionBackend<<T as StateMakerChoices>::Crypto>>,
                        Mut<HandshakeKeys<<T as StateMakerChoices>::Crypto>>,
                        Mut<ConnectionEventSink<EventsOf<T, P>>>,
                        Clock<<T as ConnectionChoices>::Clock>,
                    ],
                    List![
                        Ref<PacketProtectionBackend<<T as StateMakerChoices>::Crypto>>,
                        Mut<Early>,
                        Mut<ConnectionEventSink<EventsOf<T, P>>>,
                        Clock<<T as ConnectionChoices>::Clock>,
                    ],
                    List![
                        Ref<PacketProtectionBackend<<T as StateMakerChoices>::Crypto>>,
                        Mut<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
                        Mut<ConnectionEventSink<EventsOf<T, P>>>,
                        Clock<<T as ConnectionChoices>::Clock>,
                    ],
                    List![
                        Ref<PacketProtectionBackend<<T as StateMakerChoices>::Crypto>>,
                        Mut<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
                        Mut<Early>,
                    ],
                    Fire<KeysInstalled<Handshake>>,
                    Fire<KeysInstalled<ZeroRtt>>,
                    Fire<KeysInstalled<OneRtt>>,
                    Fire<KeysDiscarded<ZeroRtt>>,
                    Fire<SendKeysChanged>,
                    Fire<ZeroRttRejected>,
                ],
            >,
            SequentialNeeds<
                List![
                    Mut<ConnectionHandleStateOf<T, P>>,
                    List![Mut<ConnectionExporter<ExporterOf<T>>>, Mut<ConnectionHandleStateOf<T, P>>],
                    Mut<HandshakeConfirmation>,
                    Mut<Own>,
                    Mut<Tokens>,
                    Under<HandshakeConfirmation, List![Ref<LinkPathRole<InstantOf<T>>>, OwnKey<LinkIdOf<T>>]>,
                    Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
                    Mut<CloseReasonRecord<CloseCauseOf<T, P>>>,
                    Fire<HandshakeConfirmed>,
                    Fire<HandshakeDonePendingChanged>,
                    Fire<NewTokenPendingChanged>,
                    Fire<CloseReasonWritten>,
                ],
            >,
        ],
    >;
    type Object<'a, I: Pos> = HandshakeBatchLoan<'a, Self, I>;

    fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        HandshakeBatchLoan { steps }
    }
}

/// The view of a handshake batch, retaining the generated borrow position.
#[doc(hidden)]
pub struct HandshakeBatchLoan<'a, C: Capability, I: Pos> {
    steps: View<'a, C::Needs, I>,
}

// Select a short borrow from the indicated group. Reborrow from the start
// each time because TLS may interleave crypto, parameter, and key operations.
macro_rules! branch {
    ($this:ident, [$($group:ident)*] [$($step:ident)*], $consume:expr) => {
        $this.steps.reborrow()$(.$group())*.next(|group| group$(.$step())*.next($consume).0).0
    };
}

macro_rules! field_method {
    ($name:ident, $view:ty, $group:tt $step:tt) => {
        fn $name<R>(&mut self, visit: impl FnOnce($view) -> R) -> R {
            branch!(self, $group $step, visit)
        }
    };
    ($name:ident, $view:ty, $group:tt $step:tt, $fields:ident { $($field:ident),+ }) => {
        fn $name<R>(&mut self, visit: impl FnOnce($view) -> R) -> R {
            branch!(self, $group $step, |list_pat![$($field),+]| visit($fields { $($field),+ }))
        }
    };
}

macro_rules! fire_method {
    ($name:ident, $group:tt $step:tt) => {
        fn $name(&mut self) {
            branch!(self, $group $step, |mut firing| firing.fire(()));
        }
    };
}

impl<T, P, Q, Own, Early, Tokens, Writers, Resumers, I> HandshakeInputs<T, P>
    for HandshakeBatchLoan<'_, HandshakeBatch<T, P, Q, Own, Early, Tokens, Writers, Resumers>, I>
where
    T: Choices<Clock: 'static>,
    <T as V1Choices>::Side: Side<Own = Own>
        + StateSide<
            NewTokens = Tokens,
            OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>> = Early,
        >,
    <T as StateMakerChoices>::Crypto: 'static,
    P: LogicalPathKeys
        + ConnectionErrorsOf
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    TransportParameterSlots<P>: 'static,
    Q: 'static,
    Own: 'static,
    Early: 'static,
    Tokens: 'static,
    Writers: Need,
    Resumers: Need,
    I: Pos,
{
    field_method!(with_crypto_input, &mut CryptoReceiver<CryptoReceiveBufferOf<T>>, [] []);
    field_method!(
        with_crypto_output,
        &mut CryptoSender<CryptoSendBufferOf<T>>,
        [][skip]
    );
    fire_method!(notify_crypto_output, [] [skip skip]);

    field_method!(with_local_parameters, LocalParametersFields<'_>, [skip] [],
        LocalParametersFields { first, destination, parameters });
    field_method!(
        with_peer_ids,
        PeerIdFields<'_>,
        [skip][skip],
        PeerIdFields { chosen, initial }
    );
    field_method!(with_peer_parameters, PeerParametersFields<'_, P>, [skip] [skip skip],
        PeerParametersFields { parameters, limits });
    field_method!(with_events, HandshakeEventFields<'_, T, P>, [skip] [skip skip skip],
        HandshakeEventFields { events, clock });
    fire_method!(notify_peer_parameters, [skip] [skip skip skip skip skip skip skip]);

    field_method!(with_handshake_keys, HandshakeKeyFields<'_, T, P>, [skip skip] [],
        HandshakeKeyFields { backend, keys, events, clock });
    field_method!(with_early_keys, EarlyKeyFields<'_, T, P>, [skip skip] [skip],
        EarlyKeyFields { backend, keys, events, clock });
    field_method!(with_application_keys, ApplicationKeyFields<'_, T, P>, [skip skip] [skip skip],
        ApplicationKeyFields { backend, keys, events, clock });
    field_method!(with_client_keys, ClientKeyFields<'_, T>, [skip skip] [skip skip skip],
        ClientKeyFields { backend, keys, early });
    fire_method!(notify_handshake_keys, [skip skip] [skip skip skip skip]);
    fire_method!(notify_early_keys, [skip skip] [skip skip skip skip skip]);
    fire_method!(notify_application_keys, [skip skip] [skip skip skip skip skip skip]);
    fire_method!(notify_early_keys_discarded, [skip skip] [skip skip skip skip skip skip skip]);
    fire_method!(notify_send_keys, [skip skip] [skip skip skip skip skip skip skip skip]);
    fire_method!(notify_early_rejected, [skip skip] [skip skip skip skip skip skip skip skip skip]);

    field_method!(with_handle, &mut ConnectionHandleStateOf<T, P>, [skip skip skip] []);
    field_method!(with_completion, HandshakeCompletionFields<'_, T, P>, [skip skip skip] [skip],
        HandshakeCompletionFields { exporter, handle });
    field_method!(with_confirmation, &mut HandshakeConfirmation, [skip skip skip] [skip skip]);
    field_method!(with_side_state, &mut Own, [skip skip skip] [skip skip skip]);
    field_method!(with_new_tokens, &mut Tokens, [skip skip skip] [skip skip skip skip]);
    fn active_peer(&mut self) -> Option<PeerOf<T>> {
        branch!(self, [skip skip skip] [skip skip skip skip skip], |paths| {
            paths.iter().find_map(|(_, list_pat![role, link])| {
                (**role == LinkPathRole::Active).then(|| link.peer.clone())
            })
        })
    }
    field_method!(with_requests, HandshakeRequests<'_, T, P>, [skip skip skip]
        [skip skip skip skip skip skip]);
    field_method!(with_close_record, &mut CloseReasonRecord<CloseCauseOf<T, P>>, [skip skip skip]
        [skip skip skip skip skip skip skip]);
    fire_method!(notify_confirmed, [skip skip skip] [skip skip skip skip skip skip skip skip]);
    fire_method!(notify_handshake_done, [skip skip skip] [skip skip skip skip skip skip skip skip skip]);
    fire_method!(notify_new_token, [skip skip skip] [skip skip skip skip skip skip skip skip skip skip]);
    fire_method!(notify_close_written, [skip skip skip]
        [skip skip skip skip skip skip skip skip skip skip skip]);
}

// A `View` projection does not identify its position, so name the
// parameter branch's position when calling the contribution runner.
macro_rules! branch_position {
    ($pos:ty;) => { <$pos as Pos>::Head };
    ($pos:ty; skip $($rest:ident)*) => {
        branch_position!(<$pos as Pos>::Tail; $($rest)*)
    };
}

type ParameterPositions<I> = <branch_position!(<I as Pos>::Inner; skip) as Pos>::Inner;

impl<T, P, Q, Own, Early, Tokens, Writers, Resumers, I> ParameterInputs<P>
    for HandshakeBatchLoan<'_, HandshakeBatch<T, P, Q, Own, Early, Tokens, Writers, Resumers>, I>
where
    T: Choices<Clock: 'static, Crypto: 'static>,
    P: LogicalPathKeys + ConnectionErrorsOf + PartStarts<T, P> + ParameterParts + 'static,
    TransportParameterSlots<P>: 'static,
    Q: CompositionContributions<LocalParameterWriters> + 'static,
    ContributionsOf<Q, LocalParameterWriters>: ParameterWriterCoverage<P>,
    Own: 'static,
    Early: 'static,
    Tokens: 'static,
    Writers: Need,
    Resumers: Need,
    WritePartParameters<Part>: EachRun<LocalParameterWriters, WritingParameters<P>>
        + Contribute<LocalParameterWriters, Needs = Writers>,
    I: Pos,
{
    fn write_parameters(&mut self) -> WrittenParameters<P> {
        let (slots, published) = WritingParameters::<P>::with_declared_writers::<Q>(|writing| {
            branch!(self, [skip] [skip skip skip skip], |fields| {
                WritePartParameters::<Part>::each_run::<
                    branch_position!(ParameterPositions<I>; skip skip skip skip),
                >(fields, writing);
            });
        });
        WrittenParameters {
            slots,
            published: published.is_some(),
        }
    }

    fire_method!(notify_local_parameters, [skip] [skip skip skip skip skip skip]);
}

impl<T, P, Q, Own, Early, Tokens, Writers, Resumers, I> ResumptionInputs
    for HandshakeBatchLoan<'_, HandshakeBatch<T, P, Q, Own, Early, Tokens, Writers, Resumers>, I>
where
    T: Choices<Clock: 'static, Crypto: 'static>,
    P: LogicalPathKeys
        + ConnectionErrorsOf
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    TransportParameterSlots<P>: 'static,
    Q: 'static,
    Own: 'static,
    Early: 'static,
    Tokens: 'static,
    Writers: Need,
    Resumers: Need,
    ResumePartParameters<Part, ResumedParametersPolicyOf<T>>: for<'a> EachRun<LocalParameterResumers, ResumingParameters<'a>>
        + Contribute<LocalParameterResumers, Needs = Resumers>,
    I: Pos,
{
    fn resume_parameters(&mut self, resuming: &mut ResumingParameters<'_>) {
        branch!(self, [skip] [skip skip skip skip skip], |fields| {
            ResumePartParameters::<Part, ResumedParametersPolicyOf<T>>::each_run::<
                branch_position!(ParameterPositions<I>; skip skip skip skip skip),
            >(fields, resuming);
        });
    }
}
