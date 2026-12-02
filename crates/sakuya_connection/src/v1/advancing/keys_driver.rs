//! Install packet protection from the handshake in the connection's driver.

use kasen_handshake::schedule::{HandshakeTrafficSecrets, ZeroRttReceiveTrafficSecret};
use nitori_crypto::AeadAlgorithm;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel, parameters::ParametersOf, role::Role,
    transport_parameters::TransportParameterSpace,
};

use crate::{
    clock::InstantOf,
    error::ConnectionErrorsOf,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, EventsOf,
        events::{ConnectionEvents, KeyChange},
        keys::{DirectionKeys, ZeroRttReceiving},
        state_choices::StateSide,
    },
};

use super::{keys_installed, level_keys, phases::HandshakeInputs};

pub(super) fn install_handshake<T, P>(
    phases: &mut impl HandshakeInputs<T, P>,
    aead: AeadAlgorithm,
    secrets: &HandshakeTrafficSecrets,
) where
    T: Choices,
    P: LogicalPathKeys
        + ConnectionErrorsOf
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    EventsOf<T, P>: 'static,
{
    phases.with_handshake_keys(|fields| {
        let _ = fields
            .keys
            .install(level_keys(&fields.backend.0, aead, secrets));
        if let Some(events) = fields.events.active() {
            keys_installed(events, fields.clock.now(), EncryptionLevel::Handshake);
        }
    });
    phases.notify_handshake_keys();
    phases.notify_send_keys();
}

pub(super) fn install_zero_rtt_receive<T, P>(
    phases: &mut impl HandshakeInputs<T, P>,
    aead: AeadAlgorithm,
    secret: Option<ZeroRttReceiveTrafficSecret>,
) where
    T: Choices,
    T::Side: StateSide<
        OwnZeroRttKeys<T::Crypto, InstantOf<T>> = ZeroRttReceiving<T::Crypto, InstantOf<T>>,
    >,
    P: LogicalPathKeys
        + ConnectionErrorsOf
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    EventsOf<T, P>: 'static,
{
    let Some(secret) = secret else {
        if phases.with_early_keys(|fields| fields.keys.refuse().is_some()) {
            phases.notify_early_keys_discarded();
        }
        return;
    };
    let installed = phases.with_early_keys(|fields| {
        let installed = fields
            .keys
            .open(DirectionKeys::derive(&fields.backend.0, aead, &secret.0))
            .is_some();
        if installed && let Some(events) = fields.events.active() {
            events.key_updated(
                fields.clock.now(),
                KeyChange::new(EncryptionLevel::ZeroRtt, Role::Client),
            );
        }
        installed
    });
    if installed {
        phases.notify_early_keys();
    }
}
