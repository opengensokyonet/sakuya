//! Finish the server's handshake in the connection driver.

use frunk_core::{HList, hlist_pat};
use kasen_handshake::{
    schedule::Exporter,
    server::engine::{ServerHandshakeCompleted, ServerHandshakeSteps},
};
use nitori_driver::need::{Cap, Clock, Members, Mut, OwnKey, Plus, Pos, Ref, Under, View};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    role::LinkPathRole,
    v1::{
        Choices, EventsOf,
        address_token::ConnectionNewTokenIssuer,
        application_handles::connection::{
            ConnectionHandleStateOf, ExporterOf, ServerHandshakeFacts,
        },
        common_choices::CommonSide,
        component_events::{
            HandshakeConfirmed, HandshakeDonePendingChanged, NewTokenPendingChanged,
        },
        confirmation::HandshakeConfirmation,
        connection_ids::PeerOf,
        events::{ConnectionEventSink, ConnectionEvents, ConnectionState},
        handshake_done::HandshakeDoneSource,
        new_token::NewTokenSource,
    },
};

use super::{
    ConnectionExporter,
    one_rtt_driver::{InstallOneRttReceive, install_one_rtt_receive},
};

type Events<T, P> = HList![
    Clock<<T as ConnectionChoices>::Clock>,
    Mut<ConnectionEventSink<EventsOf<T, P>>>
];
type Links<T> =
    Under<HandshakeConfirmation, HList![Ref<LinkPathRole<InstantOf<T>>>, OwnKey<LinkIdOf<T>>]>;
type Keep<T, P> = HList![
    Mut<ConnectionExporter<ExporterOf<T>>>,
    Mut<ConnectionHandleStateOf<T, P>>
];

pub(super) type CompleteServer<T, P, Ti> = Plus<
    HList![
        InstallOneRttReceive<T, P>,
        Events<T, P>,
        Mut<HandshakeConfirmation>,
        Cap<HandshakeConfirmed>,
        Mut<HandshakeDoneSource>,
        Cap<HandshakeDonePendingChanged>,
        Links<T>,
        Mut<NewTokenSource<Ti>>,
        Cap<NewTokenPendingChanged>,
        Keep<T, P>,
    ],
>;

pub(super) fn complete_server<T, P, Ti, E, I>(
    mut needs: View<'_, CompleteServer<T, P, Ti>, I>,
    completed: ServerHandshakeCompleted<E::Crypto, E::Target>,
) where
    T: Choices<
        Side: CommonSide<
            Exporter = Exporter<E::Crypto>,
            HandshakeFacts = ServerHandshakeFacts<E::Target>,
        >,
    >,
    P: ConnectionErrorsOf + 'static,
    E: ServerHandshakeSteps<Crypto: 'static, Target: 'static>,
    Ti: ConnectionNewTokenIssuer<PeerOf<T>> + 'static,
    EventsOf<T, P>: 'static,
    I: Pos,
{
    let ServerHandshakeCompleted {
        one_rtt_receive,
        exporter,
        selected,
        resumed,
    } = completed;
    install_one_rtt_receive::<T, P, _>(
        needs.take::<InstallOneRttReceive<T, P>, _>(),
        one_rtt_receive,
    );
    {
        let hlist_pat![clock, events] = needs.take::<Events<T, P>, _>();
        if let Some(events) = events.active() {
            let now = clock.now();
            let chosen = selected.application_protocol.as_ref();
            events.alpn_information(now, chosen.map(|name| name.name().as_ref()));
            events.connection_state(now, ConnectionState::HandshakeComplete);
            events.connection_state(now, ConnectionState::HandshakeConfirmed);
        }
    }
    if needs
        .take::<Mut<HandshakeConfirmation>, _>()
        .confirm()
        .is_some()
    {
        needs.take::<Cap<HandshakeConfirmed>, _>().fire(());
    }
    if needs.take::<Mut<HandshakeDoneSource>, _>().due().is_some() {
        needs.take::<Cap<HandshakeDonePendingChanged>, _>().fire(());
    }
    let peer = needs
        .take::<Links<T>, _>()
        .iter()
        .find_map(|(_, hlist_pat![role, link])| {
            (**role == LinkPathRole::Active).then(|| link.peer.clone())
        });
    if peer.as_ref().is_some_and(|peer| {
        needs
            .take::<Mut<NewTokenSource<Ti>>, _>()
            .issue(peer)
            .is_some()
    }) {
        needs.take::<Cap<NewTokenPendingChanged>, _>().fire(());
    }
    let hlist_pat![export, handle] = needs.take::<Keep<T, P>, _>();
    export.hold(exporter);
    handle.handshake_completed(
        ServerHandshakeFacts { selected, resumed },
        export.exporter().cloned(),
    );
}
