//! Finish the server's handshake in the connection driver.

use kasen_handshake::{
    schedule::Exporter,
    server::engine::{ServerHandshakeCompleted, ServerHandshakeSteps},
};
use sakuya_wire_v1::{parameters::ParametersOf, transport_parameters::TransportParameterSpace};

use crate::{
    error::ConnectionErrorsOf,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, EventsOf, Side,
        address_token::ConnectionNewTokenIssuer,
        application_handles::connection::ServerHandshakeFacts,
        common_choices::CommonSide,
        confirmation::confirm_handshake,
        connection_ids::PeerOf,
        events::{ConnectionEvents, ConnectionState},
        handshake_done::HandshakeDoneSource,
        new_token::NewTokenSource,
        state_choices::StateSide,
    },
};

use super::{one_rtt_driver::install_one_rtt_receive, phases::HandshakeInputs};

pub(super) fn complete_server<T, P, Ti, E>(
    phases: &mut impl HandshakeInputs<T, P>,
    completed: ServerHandshakeCompleted<E::Crypto, E::Target>,
) where
    T: Choices<
        Side: CommonSide<
            Exporter = Exporter<E::Crypto>,
            HandshakeFacts = ServerHandshakeFacts<E::Target>,
        > + Side<Own = HandshakeDoneSource>
                  + StateSide<NewTokens = NewTokenSource<Ti>>,
    >,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + 'static,
    E: ServerHandshakeSteps<Crypto: 'static, Target: 'static>,
    Ti: ConnectionNewTokenIssuer<PeerOf<T>> + 'static,
    EventsOf<T, P>: 'static,
{
    let ServerHandshakeCompleted {
        one_rtt_receive,
        exporter,
        selected,
        resumed,
    } = completed;
    install_one_rtt_receive::<T, P>(phases, one_rtt_receive);
    phases.with_events(|fields| {
        if let Some(events) = fields.events.active() {
            let now = fields.clock.now();
            let chosen = selected.application_protocol.as_ref();
            events.alpn_information(now, chosen.map(|name| name.name().as_ref()));
            events.connection_state(now, ConnectionState::HandshakeComplete);
            events.connection_state(now, ConnectionState::HandshakeConfirmed);
        }
    });
    confirm_handshake(
        || {
            let changed = phases.with_confirmation(|confirmation| confirmation.confirm().is_some());
            (changed, &mut *phases)
        },
        |phases| phases.notify_confirmed(),
    );
    if phases.with_side_state(|state| state.due().is_some()) {
        phases.notify_handshake_done();
    }
    let peer = phases.active_peer();
    if peer
        .as_ref()
        .is_some_and(|peer| phases.with_new_tokens(|tokens| tokens.issue(peer).is_some()))
    {
        phases.notify_new_token();
    }
    phases.with_completion(|fields| {
        fields.exporter.hold(exporter);
        fields.handle.handshake_completed(
            ServerHandshakeFacts { selected, resumed },
            fields.exporter.exporter().cloned(),
        );
    });
}
