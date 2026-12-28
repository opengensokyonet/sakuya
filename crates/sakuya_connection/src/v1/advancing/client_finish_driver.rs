//! Complete the client's handshake and settle the early application layer.

use bytes::Bytes;
use kasen_handshake::{
    client::checks::encrypted_extensions::EarlyDataOutcome, extension::alpn::ProtocolName,
    schedule::OneRttTrafficSecrets,
};
use nitori_crypto::AeadAlgorithm;
use nitori_driver::{request::NodeRequest, structure::KeyAddress};
use sakuya_wire::parts::Lookup;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    role::Role,
    transport_parameters::{
        TransportParameterSlots,
        integer::{MaxAckDelay, MaxUdpPayloadSize},
    },
};

use crate::{
    clock::InstantOf,
    error::ConnectionErrorOf,
    kind,
    protocol::{OneRttKeyOf, ProtocolList, VersionOf},
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, EventsOf,
        application_handles::connection::{ClientHandshakeFacts, ExporterOf},
        common_choices::CommonSide,
        events::{ConnectionEvents, ConnectionState, KeyChange},
        keys::{OneRttProtection, ZeroRttSending},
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

/// Check the resumed limits before installing 1-RTT keys or publishing a
/// result. All effects of completion belong to this one connection loan.
pub(crate) fn apply_client_completion<T, P, Check, Iu, Ia>(
    phases: &mut impl HandshakeInputs<T, P>,
    aead: AeadAlgorithm,
    secrets: OneRttTrafficSecrets,
    exporter: ExporterOf<T>,
    facts: ClientHandshakeFacts,
) -> Result<bool, ConnectionErrorOf<P>>
where
    T: Choices<
        Side: CommonSide<
            HandshakeFacts = ClientHandshakeFacts,
            LayerSelection = Option<ProtocolName<Bytes>>,
        >,
    >,
    T::Side: StateSide<
        OwnZeroRttKeys<T::Crypto, InstantOf<T>, VersionOf<P>> = ZeroRttSending<
            T::Crypto,
            VersionOf<P>,
        >,
    >,
    P: ProtocolList
        + LogicalPathKeys
        + PartStarts<T, P>
        + AcceptedZeroRttParameters<Check>
        + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    TransportParameterSlots<P>:
        Lookup<Option<MaxUdpPayloadSize>, Iu> + Lookup<Option<MaxAckDelay>, Ia> + 'static,
    EventsOf<T, P>: 'static,
{
    let early = phases.with_peer_parameters(|fields| {
        decide_early_layer_fate::<P, Check>(fields.parameters, facts.early_data)
    })?;

    let version = phases.with_initial_keys(|keys| keys.active_version());
    let closed_early = phases.with_client_keys(|fields| {
        let _ = fields.keys.install_for::<PathKey<P>>(
            version,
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
    if early == Some(EarlyLayerFate::Rejected) {
        phases.notify_early_rejected();
    }
    refresh_peer_parameters::<T, P, Iu, Ia>(phases, |parameters, _| parameters.settle_received());
    phases.with_events(|fields| {
        if let Some(events) = fields.events.active() {
            let now = fields.clock.now();
            if closed_early {
                events.key_discarded(now, KeyChange::new(EncryptionLevel::ZeroRtt, Role::Client));
            }
            keys_installed(events, now, EncryptionLevel::OneRtt);
            let chosen = facts.application_protocol.as_ref();
            events.alpn_information(now, chosen.map(|name| name.name().as_ref()));
            events.connection_state(now, ConnectionState::HandshakeComplete);
        }
    });
    phases.with_completion(|fields| {
        fields.exporter.hold(exporter);
        if early != Some(EarlyLayerFate::Kept) {
            fields
                .handle
                .keep_selection(facts.application_protocol.clone());
        }
        fields
            .handle
            .handshake_completed(facts, fields.exporter.exporter().cloned());
    });
    let request = match early {
        None => kind::ConnectionRequest::AddEstablished(crate::kind::CORE_REQUEST_SEAL),
        Some(EarlyLayerFate::Rejected)
            if phases.with_close_record(|record| !record.is_written()) =>
        {
            kind::ConnectionRequest::RebuildEstablished(crate::kind::CORE_REQUEST_SEAL)
        }
        Some(EarlyLayerFate::Kept | EarlyLayerFate::Rejected) => return Ok(false),
    };
    phases.with_requests(|requests| requests.push(NodeRequest::new(KeyAddress::here(), request)));
    Ok(true)
}
