//! Applying client-side handshake facts to one connection.

use super::{
    HandshakeAccess, Interaction, Loan, Progress,
    transport::{ClientTransport, HandshakeOperationError as OperationError},
    version::{VersionExchange, VersionParameters},
};
use crate::{
    clock::InstantOf,
    error::{ConnectionErrorsOf, TransportParameterValueErrorsOf},
    part::{BasePartIndex, BaseTransportParameterPosition},
    protocol::{OneRttKeyOf, ProtocolList, VersionOf},
    share::{LogicalPathKeys, PathKey},
    v1::{
        BaseConnectionStart, Choices, EventsOf,
        advancing::{
            HandshakeInputs, ParameterInputs, accept_peer_parameters, encode_transport_parameters,
            keys_driver::install_handshake,
            parameters::{
                InitialSourceConnectionIdIndex, MaxAckDelayIndex, MaxUdpPayloadSizeIndex,
            },
            read_peer_transport_parameters, send_local_parameters, version_resumption_scope,
        },
        application_handles::connection::ExporterOf,
        common_choices::CommonSide,
        crypto::HandshakeWindow,
        error::V1ConnectionErrorOf,
        events::{EventInitiator, PacketEvents},
        keys::OneRttProtection,
        state_choices::StateSide,
    },
};
use bytes::Bytes;
use kasen_handshake::{extension::alpn::ProtocolName, schedule::HandshakeTrafficSecrets};
use nitori_crypto::AeadAlgorithm;
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_wire::parts::{Alternative, Lookup};
use sakuya_wire_v1::{
    header::LongHeaderVersion as _,
    role::Role,
    transport_parameters::{
        TransportParameterSlots,
        connection_id::InitialSourceConnectionId,
        integer::{MaxAckDelay, MaxUdpPayloadSize},
    },
};

use super::ClientEarly;
use crate::v1::{
    advancing::{
        check_server_connection_ids,
        client_early_driver::start_client_early,
        client_finish_driver::apply_client_completion,
        client_parameters, discard_zero_rtt_send_keys,
        parameters::{
            OriginalDestinationConnectionIdIndex, PreferredAddressIndex,
            RetrySourceConnectionIdIndex,
        },
    },
    application_handles::connection::ClientHandshakeFacts,
    crypto::OneRttWindow,
    keys::ZeroRttSending,
    parameters::AcceptedZeroRttParameters,
};
use kasen_handshake::{
    client::checks::{client_hello::EarlyDataOffered, encrypted_extensions::EarlyDataOutcome},
    extension::OpaqueData,
    resumption::ResumptionScope,
    schedule::OneRttTrafficSecrets,
};
use sakuya_wire_v1::transport_parameters::{
    connection_id::{OriginalDestinationConnectionId, RetrySourceConnectionId},
    preferred_address::PreferredAddress,
};

impl<T, P, Q> ClientTransport for Interaction<'_, '_, T, P, Q>
where
    T: Choices,
    T::Side: CommonSide<
            HandshakeFacts = ClientHandshakeFacts,
            LayerSelection = Option<ProtocolName<Bytes>>,
        > + StateSide<
            OwnZeroRttKeys<T::Crypto, InstantOf<T>, VersionOf<P>> = ZeroRttSending<
                T::Crypto,
                VersionOf<P>,
            >,
        >,
    P: ProtocolList
        + LogicalPathKeys
        + BaseConnectionStart<T, P>
        + TransportParameterValueErrorsOf
        + BaseTransportParameterPosition<InitialSourceConnectionId>
        + BaseTransportParameterPosition<MaxAckDelay>
        + BaseTransportParameterPosition<MaxUdpPayloadSize>,
    P::QuicBit: crate::protocol::PeerQuicBit<P, TransportParameterSlots<P>>,
    VersionOf<P>: VersionProtection<T::Crypto>,
    VersionParameters<P>: VersionExchange<T, P>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, BasePartIndex>,
    TransportParameterSlots<P>: Lookup<Option<InitialSourceConnectionId>, InitialSourceConnectionIdIndex<P>>
        + Lookup<Option<MaxUdpPayloadSize>, MaxUdpPayloadSizeIndex<P>>
        + Lookup<Option<MaxAckDelay>, MaxAckDelayIndex<P>>
        + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    Q: HandshakeAccess<T, P>,
    P: BaseTransportParameterPosition<OriginalDestinationConnectionId>
        + BaseTransportParameterPosition<RetrySourceConnectionId>
        + BaseTransportParameterPosition<PreferredAddress>
        + AcceptedZeroRttParameters<Q::Check>,
    TransportParameterSlots<P>: Lookup<Option<OriginalDestinationConnectionId>, OriginalDestinationConnectionIdIndex<P>>
        + Lookup<Option<RetrySourceConnectionId>, RetrySourceConnectionIdIndex<P>>
        + Lookup<Option<PreferredAddress>, PreferredAddressIndex<P>>,
    for<'a> Loan<'a, T, P, Q>: HandshakeInputs<T, P> + ParameterInputs<P>,
{
    type Exporter = ExporterOf<T>;

    fn client_parameters(&mut self) -> Result<OpaqueData<Bytes>, OperationError<Self::Error>> {
        if !matches!(
            self.progress,
            Progress::Initial | Progress::ClientParameters | Progress::ClientHello(_)
        ) {
            return Err(OperationError::OutOfOrder);
        }
        let phases = &mut self.fields;
        let sent = phases
            .with_local_parameters(|fields| {
                send_local_parameters(fields.parameters, |configured| {
                    client_parameters(configured, *fields.first)
                })
                .is_some()
            })
            .ok_or(OperationError::OutOfOrder)?;
        let mut written = phases.write_parameters();
        self.versions
            .client_local(&mut written.slots)
            .map_err(|source| OperationError::Version { source })?;
        if sent || written.published {
            phases.notify_local_parameters();
        }
        if sent {
            phases.with_events(|fields| {
                if let Some(events) = fields.events.active() {
                    events.parameters_set(
                        fields.clock.now(),
                        EventInitiator::Local,
                        &written.slots,
                    );
                }
            });
        }
        if self.progress == Progress::Initial {
            self.progress = Progress::ClientParameters;
        }
        Ok(encode_transport_parameters::<P>(
            written.slots,
            Role::Client,
        ))
    }

    fn early_data(
        &mut self,
        offered: Option<EarlyDataOffered>,
    ) -> Result<(), OperationError<Self::Error>> {
        if self.progress != Progress::ClientParameters {
            return Err(OperationError::OutOfOrder);
        }
        let offer = if offered.is_some() {
            ClientEarly::Offered
        } else {
            ClientEarly::Absent
        };
        if offered.is_some() {
            self.change = Some(crate::v1::continuation::Change::EarlyWrite);
        }
        start_client_early::<T, P>(&mut self.fields, offered);
        self.progress = Progress::ClientHello(offer);
        Ok(())
    }

    fn stop_early_data(&mut self) -> Result<(), OperationError<Self::Error>> {
        let (Progress::ClientHello(early)
        | Progress::ClientHandshake { early, .. }
        | Progress::ClientPeer { early, .. }) = &mut self.progress
        else {
            return Err(OperationError::OutOfOrder);
        };
        if *early == ClientEarly::Offered {
            discard_zero_rtt_send_keys::<T, P>(&mut self.fields);
            *early = ClientEarly::Withdrawn;
        }
        Ok(())
    }

    fn enable_handshake(
        &mut self,
        window: HandshakeWindow,
        aead: AeadAlgorithm,
        secrets: &HandshakeTrafficSecrets,
    ) -> Result<(), OperationError<Self::Error>> {
        let Progress::ClientHello(early) = self.progress else {
            return Err(OperationError::OutOfOrder);
        };
        self.fields
            .with_crypto_input(|input| input.enable_handshake(window))
            .map_err(|source| OperationError::Window { source })?;
        self.versions
            .client_handshake(&mut self.fields)
            .map_err(|source| OperationError::Version { source })?;
        install_handshake::<T, P>(&mut self.fields, aead, secrets);
        self.progress = Progress::ClientHandshake { early, aead };
        Ok(())
    }

    fn server_parameters(
        &mut self,
        peer: &[u8],
    ) -> Result<ResumptionScope, OperationError<Self::Error>> {
        let Progress::ClientHandshake { early, aead } = self.progress else {
            return Err(OperationError::OutOfOrder);
        };
        let slots = read_peer_transport_parameters::<P, BasePartIndex>(peer, Role::Server)
            .map_err(|source| OperationError::Protocol { source })?;
        let phases = &mut self.fields;
        phases
            .with_peer_ids(|fields| {
                check_server_connection_ids::<
                    P,
                    InitialSourceConnectionIdIndex<P>,
                    OriginalDestinationConnectionIdIndex<P>,
                    RetrySourceConnectionIdIndex<P>,
                    PreferredAddressIndex<P>,
                    BasePartIndex,
                >(
                    &slots,
                    fields.initial.original(),
                    fields.initial.retry_source(),
                    fields.chosen.get(),
                )
            })
            .ok_or(OperationError::OutOfOrder)?
            .map_err(|source| OperationError::Protocol { source })?;
        self.versions
            .client_peer(phases, &slots)
            .map_err(|source| OperationError::Version { source })?;
        accept_peer_parameters::<T, P, MaxUdpPayloadSizeIndex<P>, MaxAckDelayIndex<P>>(
            phases, slots,
        );
        self.progress = Progress::ClientPeer { early, aead };
        Ok(phases
            .with_initial_keys(|keys| version_resumption_scope(keys.active_version().version())))
    }

    fn complete_client(
        &mut self,
        window: OneRttWindow,
        secrets: OneRttTrafficSecrets,
        exporter: Self::Exporter,
        facts: ClientHandshakeFacts,
    ) -> Result<(), OperationError<Self::Error>> {
        let Progress::ClientPeer { early, aead } = self.progress else {
            return Err(OperationError::OutOfOrder);
        };
        // Only an actual rejection can replace a layer that has been
        // offered. Stopping 0-RTT transmission alone is not that decision.
        match (early, facts.early_data) {
            (ClientEarly::Absent, EarlyDataOutcome::NotOffered)
            | (ClientEarly::Offered, EarlyDataOutcome::Accepted)
            | (ClientEarly::Offered | ClientEarly::Withdrawn, EarlyDataOutcome::Rejected) => {}
            _ => return Err(OperationError::OutOfOrder),
        }
        self.fields
            .with_crypto_input(|input| input.enable_one_rtt(window))
            .map_err(|source| OperationError::Window { source })?;
        let rejected = facts.early_data == EarlyDataOutcome::Rejected;
        apply_client_completion::<T, P, Q::Check, MaxUdpPayloadSizeIndex<P>, MaxAckDelayIndex<P>>(
            &mut self.fields,
            aead,
            secrets,
            exporter,
            facts,
        )
        .map_err(|source| OperationError::Protocol { source })?;
        self.change = Some(if rejected {
            crate::v1::continuation::Change::Rejected
        } else {
            crate::v1::continuation::Change::Establish
        });
        self.progress = Progress::Complete;
        Ok(())
    }
}
