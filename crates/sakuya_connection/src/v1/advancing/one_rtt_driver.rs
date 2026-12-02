//! Install the application data keys as the handshake completes.

use kasen_handshake::schedule::{OneRttReceiveTrafficSecret, OneRttSendTrafficSecret};
use nitori_crypto::AeadAlgorithm;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel, parameters::ParametersOf, role::Role,
    transport_parameters::TransportParameterSpace,
};

use crate::{
    error::ConnectionErrorsOf,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, EventsOf,
        events::{ConnectionEvents, KeyChange},
    },
};

use super::phases::HandshakeInputs;

pub(super) fn install_one_rtt_send<T, P>(
    phases: &mut impl HandshakeInputs<T, P>,
    aead: AeadAlgorithm,
    secret: OneRttSendTrafficSecret,
) where
    T: Choices,
    P: LogicalPathKeys
        + ConnectionErrorsOf
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    EventsOf<T, P>: 'static,
{
    phases.with_application_keys(|fields| {
        let _ = fields
            .keys
            .install_send(fields.backend.0.clone(), aead, secret.0);
        if let Some(events) = fields.events.active() {
            events.key_updated(
                fields.clock.now(),
                KeyChange::new(EncryptionLevel::OneRtt, Role::Server),
            );
        }
    });
    phases.notify_application_keys();
    phases.notify_send_keys();
}

pub(super) fn install_one_rtt_receive<T, P>(
    phases: &mut impl HandshakeInputs<T, P>,
    secret: OneRttReceiveTrafficSecret,
) where
    T: Choices,
    P: LogicalPathKeys
        + ConnectionErrorsOf
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    EventsOf<T, P>: 'static,
{
    phases.with_application_keys(|fields| {
        let _ = fields.keys.install_receive(secret.0);
        if let Some(events) = fields.events.active() {
            events.key_updated(
                fields.clock.now(),
                KeyChange::new(EncryptionLevel::OneRtt, Role::Client),
            );
        }
    });
    phases.notify_application_keys();
}
