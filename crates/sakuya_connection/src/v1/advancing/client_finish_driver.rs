//! Complete the client's handshake and settle the early application layer.

use bytes::Bytes;
use kasen_handshake::{
    client::engine::{ClientHandshakeCompleted, ClientHandshakeSteps, EarlyDataOutcome},
    extension::alpn::ProtocolName,
    schedule::Exporter,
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
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, EventsOf,
        application_handles::connection::ClientHandshakeFacts,
        common_choices::CommonSide,
        events::{ConnectionEvents, ConnectionState, KeyChange},
        keys::ZeroRttSending,
        parameters::AcceptedZeroRttParameters,
        recovery::timeout_driver::RecoveryPeerLimits,
        state_choices::StateSide,
    },
};

use super::{EarlyLayerFate, keys_installed, phases::HandshakeInputs};

pub(super) fn complete_client<T, P, E, Check, Iu, Ia>(
    phases: &mut impl HandshakeInputs<T, P>,
    aead: AeadAlgorithm,
    completed: ClientHandshakeCompleted<E::Crypto>,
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
    let ClientHandshakeCompleted {
        secrets,
        exporter,
        identity,
        application_protocol,
        early_data,
    } = completed;
    let early = phases.with_peer_parameters(|fields| {
        Ok(
            match (fields.parameters.remembered_and_received(), early_data) {
                (None, _) => None,
                (Some((remembered, received)), EarlyDataOutcome::Accepted) => {
                    P::check_accepted(remembered, received)?;
                    Some(EarlyLayerFate::Kept)
                }
                (Some(_), EarlyDataOutcome::Rejected | EarlyDataOutcome::NotOffered) => {
                    Some(EarlyLayerFate::Rejected)
                }
            },
        )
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
    if early == Some(EarlyLayerFate::Rejected) {
        phases.notify_early_rejected();
    }
    if phases.with_peer_parameters(|fields| {
        if fields.parameters.settle_received().is_none() {
            return false;
        }
        *fields.limits = RecoveryPeerLimits::read::<P, Iu, Ia>(fields.parameters);
        true
    }) {
        phases.notify_peer_parameters();
    }
    phases.with_events(|fields| {
        if let Some(events) = fields.events.active() {
            let now = fields.clock.now();
            if early.is_some() {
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
        Some(EarlyLayerFate::Kept | EarlyLayerFate::Rejected) => return Ok(false),
    };
    phases.with_requests(|requests| requests.push(NodeRequest::new(KeyAddress::here(), request)));
    Ok(true)
}
