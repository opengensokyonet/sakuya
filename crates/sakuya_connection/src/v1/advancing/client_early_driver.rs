//! Start a client's early layer from the parameters a ticket remembers.

use core::marker::PhantomData;

use bytes::Bytes;
use kasen_handshake::{
    client::checks::client_hello::EarlyDataOffered, extension::alpn::ProtocolName,
};
use nitori_driver::{request::NodeRequest, structure::KeyAddress};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    parameters::ParametersOf,
    role::Role,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace,
        codec::read_remembered_transport_parameters,
    },
};

use crate::{
    clock::InstantOf,
    error::ConnectionErrorsOf,
    kind,
    protocol::{ProtocolList, VersionOf},
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, EventsOf,
        common_choices::CommonSide,
        events::{ConnectionEvents, KeyChange},
        keys::{DirectionKeys, ZeroRttSending},
        state_choices::StateSide,
    },
};

use super::phases::HandshakeInputs;

pub fn start_client_early<T, P>(
    phases: &mut impl HandshakeInputs<T, P>,
    offered: Option<EarlyDataOffered>,
) -> bool
where
    T: Choices<Side: CommonSide<LayerSelection = Option<ProtocolName<Bytes>>>>,
    T::Side: StateSide<
        OwnZeroRttKeys<T::Crypto, InstantOf<T>, VersionOf<P>> = ZeroRttSending<
            T::Crypto,
            VersionOf<P>,
        >,
    >,
    P: ProtocolList
        + LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    TransportParameterSlots<P>: 'static,
    EventsOf<T, P>: 'static,
{
    if !phases.with_early_keys(|fields| matches!(*fields.keys, ZeroRttSending::None)) {
        return false;
    }
    let usable = offered.filter(|_| phases.with_close_record(|record| !record.is_written()));
    let remembered = usable.and_then(|offered| {
        let mut source = offered.transport_parameters.clone();
        read_remembered_transport_parameters::<P, _>(&mut source, PhantomData)
            .ok()
            .map(|parameters| (offered, parameters))
    });
    let Some((offered, remembered)) = remembered else {
        phases.with_handle(|handle| handle.no_early_layer());
        return false;
    };

    phases.with_peer_parameters(|fields| {
        let _ = fields.parameters.remember(remembered);
    });
    phases.notify_peer_parameters();
    let version = phases.with_initial_keys(|keys| keys.original_version());
    phases.with_early_keys(|fields| {
        let _ = fields.keys.open(DirectionKeys::derive_for(
            version,
            &fields.backend.0,
            offered.aead,
            &offered.secret.0,
        ));
        if let Some(events) = fields.events.active() {
            events.key_updated(
                fields.clock.now(),
                KeyChange::new(EncryptionLevel::ZeroRtt, Role::Client),
            );
        }
    });
    phases.notify_early_keys();
    phases.notify_send_keys();
    phases.with_handle(|handle| handle.keep_selection(offered.application_protocol));
    phases.with_requests(|requests| {
        requests.push(NodeRequest::new(
            KeyAddress::here(),
            kind::ConnectionRequest::AddEstablished(crate::kind::CORE_REQUEST_SEAL),
        ))
    });
    true
}
