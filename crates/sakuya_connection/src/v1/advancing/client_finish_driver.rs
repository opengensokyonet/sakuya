//! Complete the client's handshake and settle the early application layer.

use bytes::Bytes;
use kasen_handshake::{
    client::engine::{
        ClientHandshakeSteps, EarlyDataOutcome, EncryptedExtensionsRead, ServerFinishedRead,
        ServerIdentity,
    },
    extension::alpn::ProtocolName,
    schedule::Exporter,
};
use nitori_crypto::AeadAlgorithm;
use nitori_driver::{request::NodeRequest, structure::KeyAddress};
use sakuya_wire::parts::Lookup;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    parameters::ParametersOf,
    role::Role,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace,
        integer::{MaxAckDelay, MaxUdpPayloadSize},
    },
};

use crate::{
    clock::InstantOf,
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    kind,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, EventsOf,
        application_handles::connection::ClientHandshakeFacts,
        common_choices::CommonSide,
        events::{ConnectionEvents, ConnectionState, KeyChange},
        keys::ZeroRttSending,
        parameters::{AcceptedZeroRttParameters, PeerTransportParameters},
        state_choices::StateSide,
    },
};

use super::{EarlyLayerFate, keys_installed, phases::HandshakeInputs, refresh_peer_parameters};

/// Check whether remembered 0-RTT parameters are preserved by the server's
/// handshake parameters when 0-RTT is accepted, returning the fate of the
/// client's early established layer.
///
/// # Errors
///
/// Returns `L`'s error if 0-RTT was accepted and any part's 0-RTT invariant
/// check fails.
pub fn decide_early_layer_fate<L, Check>(
    parameters: &PeerTransportParameters<TransportParameterSlots<L>>,
    early_data: EarlyDataOutcome,
) -> Result<Option<EarlyLayerFate>, ConnectionErrorOf<L>>
where
    L: AcceptedZeroRttParameters<Check>,
{
    match (parameters.remembered_and_received(), early_data) {
        (None, _) => Ok(None),
        (Some((remembered, received)), EarlyDataOutcome::Accepted) => {
            L::check_accepted(remembered, received)?;
            Ok(Some(EarlyLayerFate::Kept))
        }
        (Some(_), EarlyDataOutcome::Rejected | EarlyDataOutcome::NotOffered) => {
            Ok(Some(EarlyLayerFate::Rejected))
        }
    }
}

/// Complete the client's handshake, settling 0-RTT keys, peer parameters,
/// events, exporter, and established-layer requests.
///
/// # Errors
///
/// Returns `P`'s error if accepted 0-RTT parameters violate any part's
/// 0-RTT check.
pub(crate) fn complete_client<T, P, E, Check, Iu, Ia>(
    phases: &mut impl HandshakeInputs<T, P>,
    aead: AeadAlgorithm,
    ee: EncryptedExtensionsRead,
    finished: ServerFinishedRead<E::Crypto>,
) -> Result<bool, ConnectionErrorOf<P>>
where
    T: Choices<
        Side: CommonSide<
            HandshakeFacts = ClientHandshakeFacts,
            LayerSelection = Option<ProtocolName<Bytes>>,
            Exporter = Exporter<E::Crypto>,
        >,
    >,
    T::Side: StateSide<OwnZeroRttKeys<T::Crypto, InstantOf<T>> = ZeroRttSending<T::Crypto>>,
    P: LogicalPathKeys + PartStarts<T, P> + AcceptedZeroRttParameters<Check> + 'static,
    E: ClientHandshakeSteps<Crypto: 'static>,
    TransportParameterSlots<P>:
        Lookup<Option<MaxUdpPayloadSize>, Iu> + Lookup<Option<MaxAckDelay>, Ia> + 'static,
    EventsOf<T, P>: 'static,
{
    let EncryptedExtensionsRead {
        application_protocol,
        early_data,
    } = ee;
    let ServerFinishedRead {
        secrets,
        exporter,
        identity,
    } = finished;
    let early = phases.with_peer_parameters(|fields| {
        decide_early_layer_fate::<P, Check>(fields.parameters, early_data)
    })?;

    let closed_early = phases.with_client_keys(|fields| {
        let _ = fields.keys.install(
            fields.backend.0.clone(),
            aead,
            secrets.send,
            secrets.receive,
        );
        fields.early.close().is_some()
    });
    phases.notify_application_keys();
    if closed_early {
        phases.notify_early_keys_discarded();
    }
    phases.notify_send_keys();
    Ok(apply_client_completion::<T, P, E, Iu, Ia>(
        phases,
        closed_early,
        early,
        application_protocol,
        early_data,
        exporter,
        identity,
    ))
}

/// Apply post-key-install client completion steps: notify early rejection if
/// needed, settle received peer parameters, emit handshake completion events,
/// install the exporter and facts, and enqueue `AddEstablished` or
/// `RebuildEstablished`.
///
/// Returns `true` when an established-layer request was enqueued.
pub(crate) fn apply_client_completion<T, P, E, Iu, Ia>(
    phases: &mut impl HandshakeInputs<T, P>,
    closed_early: bool,
    early: Option<EarlyLayerFate>,
    application_protocol: Option<ProtocolName<Bytes>>,
    early_data: EarlyDataOutcome,
    exporter: Exporter<E::Crypto>,
    identity: ServerIdentity,
) -> bool
where
    T: Choices<
        Side: CommonSide<
            HandshakeFacts = ClientHandshakeFacts,
            LayerSelection = Option<ProtocolName<Bytes>>,
            Exporter = Exporter<E::Crypto>,
        >,
    >,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + 'static,
    E: ClientHandshakeSteps<Crypto: 'static>,
    TransportParameterSlots<P>:
        Lookup<Option<MaxUdpPayloadSize>, Iu> + Lookup<Option<MaxAckDelay>, Ia> + 'static,
    EventsOf<T, P>: 'static,
{
    if early == Some(EarlyLayerFate::Rejected) {
        phases.notify_early_rejected();
    }
    refresh_peer_parameters::<T, P, Iu, Ia>(phases, PeerTransportParameters::settle_received);
    phases.with_events(|fields| {
        if let Some(events) = fields.events.active() {
            let now = fields.clock.now();
            if closed_early {
                events.key_discarded(now, KeyChange::new(EncryptionLevel::ZeroRtt, Role::Client));
            }
            keys_installed(events, now, EncryptionLevel::OneRtt);
            let chosen = application_protocol.as_ref();
            events.alpn_information(now, chosen.map(|name| name.name().as_ref()));
            events.connection_state(now, ConnectionState::HandshakeComplete);
        }
    });
    phases.with_completion(|fields| {
        fields.exporter.hold(exporter);
        if early != Some(EarlyLayerFate::Kept) {
            fields.handle.keep_selection(application_protocol.clone());
        }
        fields.handle.handshake_completed(
            ClientHandshakeFacts {
                identity,
                application_protocol,
                early_data,
            },
            fields.exporter.exporter().cloned(),
        );
    });
    let request = match early {
        None => kind::ConnectionRequest::AddEstablished,
        Some(EarlyLayerFate::Rejected)
            if phases.with_close_record(|record| !record.is_written()) =>
        {
            kind::ConnectionRequest::RebuildEstablished
        }
        Some(EarlyLayerFate::Kept | EarlyLayerFate::Rejected) => return false,
    };
    phases.with_requests(|requests| requests.push(NodeRequest::new(KeyAddress::here(), request)));
    true
}
