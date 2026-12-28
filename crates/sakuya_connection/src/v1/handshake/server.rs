//! Applying server-side handshake facts to one connection.

use super::{
    HandshakeAccess, Interaction, Loan, Progress,
    transport::{HandshakeOperationError as OperationError, ServerEarlyLayer, ServerTransport},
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

use crate::{
    kind,
    v1::{
        Side,
        address_token::ConnectionNewTokenIssuer,
        advancing::{
            ResumptionInputs, check_client_initial_source, check_resumed_early_data,
            keys_driver::install_zero_rtt_receive, one_rtt_driver::install_one_rtt_send,
            server_finish_driver::finish_server_handshake, server_parameters,
        },
        application_handles::connection::ServerHandshakeFacts,
        connection_ids::PeerOf,
        handshake_done::HandshakeDoneSource,
        keys::ZeroRttReceiving,
        new_token::NewTokenSource,
    },
};
use kasen_handshake::{
    schedule::{OneRttReceiveTrafficSecret, OneRttSendTrafficSecret, ZeroRttReceiveTrafficSecret},
    server::{handshake::Negotiated, targets::SelectedTarget},
};
use nitori_driver::{request::NodeRequest, structure::KeyAddress};

impl<T, P, Q, Target, Issuer> ServerTransport for Interaction<'_, '_, T, P, Q>
where
    T: Choices,
    T::Side: CommonSide<
            LayerSelection = SelectedTarget<Target>,
            HandshakeFacts = ServerHandshakeFacts<Target>,
        > + Side<Own = HandshakeDoneSource>
        + StateSide<
            NewTokens = NewTokenSource<Issuer>,
            OwnZeroRttKeys<T::Crypto, InstantOf<T>, VersionOf<P>> = ZeroRttReceiving<
                T::Crypto,
                InstantOf<T>,
                VersionOf<P>,
            >,
        >,
    Target: 'static,
    Issuer: ConnectionNewTokenIssuer<PeerOf<T>> + 'static,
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
    for<'a> Loan<'a, T, P, Q>: HandshakeInputs<T, P> + ParameterInputs<P> + ResumptionInputs,
{
    type Exporter = ExporterOf<T>;
    type Target = Target;

    fn negotiate(
        &mut self,
        peer: &[u8],
        protocol: Option<&ProtocolName<Bytes>>,
        remembered: Option<&Bytes>,
    ) -> Result<Negotiated, OperationError<Self::Error>> {
        if self.progress != Progress::Initial {
            return Err(OperationError::OutOfOrder);
        }
        let slots = read_peer_transport_parameters::<P, BasePartIndex>(peer, Role::Client)
            .map_err(|source| OperationError::Protocol { source })?;
        let phases = &mut self.fields;
        let version_reply = self
            .versions
            .server_peer(phases, &slots)
            .map_err(|source| OperationError::Version { source })?;
        phases
            .with_peer_ids(|fields| {
                check_client_initial_source::<P, InitialSourceConnectionIdIndex<P>, BasePartIndex>(
                    &slots,
                    fields.chosen.get(),
                )
            })
            .ok_or(OperationError::OutOfOrder)?
            .map_err(|source| OperationError::Protocol { source })?;
        accept_peer_parameters::<T, P, MaxUdpPayloadSizeIndex<P>, MaxAckDelayIndex<P>>(
            phases, slots,
        );
        let early_data =
            remembered.is_some_and(|saved| check_resumed_early_data(phases, saved, protocol));
        let sent = phases
            .with_local_parameters(|fields| {
                send_local_parameters(fields.parameters, |configured| {
                    server_parameters(configured, *fields.first, *fields.destination)
                })
                .is_some()
            })
            .ok_or(OperationError::OutOfOrder)?;
        let mut written = phases.write_parameters();
        <VersionParameters<P> as VersionExchange<T, P>>::server_local(
            version_reply,
            &mut written.slots,
        );
        if sent || written.published {
            phases.notify_local_parameters();
        }
        phases.with_events(|fields| {
            if let Some(events) = fields.events.active() {
                events.parameters_set(fields.clock.now(), EventInitiator::Local, &written.slots);
            }
        });
        self.progress = Progress::ServerParameters {
            compatible_early_data: early_data,
        };
        let resumption_scope = phases
            .with_initial_keys(|keys| version_resumption_scope(keys.active_version().version()));
        Ok(Negotiated {
            local: encode_transport_parameters::<P>(written.slots, Role::Server),
            early_data,
            resumption_scope,
        })
    }

    fn enable_handshake(
        &mut self,
        window: HandshakeWindow,
        aead: AeadAlgorithm,
        secrets: &HandshakeTrafficSecrets,
        selected: SelectedTarget<Self::Target>,
        zero_rtt: Option<ZeroRttReceiveTrafficSecret>,
        early: ServerEarlyLayer,
    ) -> Result<(), OperationError<Self::Error>> {
        let Progress::ServerParameters {
            compatible_early_data,
        } = self.progress
        else {
            return Err(OperationError::OutOfOrder);
        };
        if zero_rtt.is_some() && !compatible_early_data {
            return Err(OperationError::OutOfOrder);
        }
        let phases = &mut self.fields;
        phases
            .with_crypto_input(|input| input.enable_handshake(window))
            .map_err(|source| OperationError::Window { source })?;
        let early_layer = zero_rtt.is_some() || early == ServerEarlyLayer::Enable;
        if early_layer {
            self.change = Some(if zero_rtt.is_some() {
                crate::v1::continuation::Change::EarlyReceive
            } else {
                crate::v1::continuation::Change::EarlyWrite
            });
        }
        phases.with_handle(|handle| {
            if !early_layer {
                handle.no_early_layer();
            }
            handle.keep_selection(selected);
        });
        install_handshake::<T, P>(phases, aead, secrets);
        install_zero_rtt_receive::<T, P>(phases, aead, zero_rtt);
        if early_layer {
            phases.with_requests(|requests| {
                requests.push(NodeRequest::new(
                    KeyAddress::here(),
                    kind::ConnectionRequest::AddEstablished(crate::kind::CORE_REQUEST_SEAL),
                ))
            });
        }
        self.progress = Progress::ServerHandshake { aead, early_layer };
        Ok(())
    }

    fn enable_one_rtt_send(
        &mut self,
        send: OneRttSendTrafficSecret,
    ) -> Result<(), OperationError<Self::Error>> {
        let Progress::ServerHandshake { aead, early_layer } = self.progress else {
            return Err(OperationError::OutOfOrder);
        };
        install_one_rtt_send::<T, P>(&mut self.fields, aead, send);
        self.progress = Progress::ServerSending { early_layer };
        Ok(())
    }

    fn complete_server(
        &mut self,
        receive: OneRttReceiveTrafficSecret,
        exporter: Self::Exporter,
        facts: ServerHandshakeFacts<Self::Target>,
    ) -> Result<(), OperationError<Self::Error>> {
        let Progress::ServerSending { early_layer } = self.progress else {
            return Err(OperationError::OutOfOrder);
        };
        finish_server_handshake::<T, P, Issuer, Target>(&mut self.fields, receive, exporter, facts);
        if !early_layer {
            self.fields.with_requests(|requests| {
                requests.push(NodeRequest::new(
                    KeyAddress::here(),
                    kind::ConnectionRequest::AddEstablished(crate::kind::CORE_REQUEST_SEAL),
                ))
            });
        }
        self.change = Some(crate::v1::continuation::Change::Establish);
        self.progress = Progress::Complete;
        Ok(())
    }
}
