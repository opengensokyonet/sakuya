//! Install packet protection from the handshake in the connection's driver.

use frunk_core::{HList, hlist_pat};
use kasen_handshake::schedule::HandshakeTrafficSecrets;
use nitori_crypto::AeadAlgorithm;
use nitori_driver::need::{Cap, Clock, Mut, Plus, Pos, Ref, View};
use sakuya_wire_v1::encryption_level::EncryptionLevel;

use crate::{
    clock::ConnectionChoices,
    v1::{
        Choices, EventsOf,
        component_events::{KeysInstalled, level::Handshake},
        events::ConnectionEventSink,
        keys::{HandshakeKeys, PacketProtectionBackend},
        send_planning::core_driver::SendKeysChanged,
        state_choices::StateMakerChoices,
    },
};

use super::{keys_installed, level_keys};

type Derived<T, P> = HList![
    Ref<PacketProtectionBackend<<T as StateMakerChoices>::Crypto>>,
    Mut<HandshakeKeys<<T as StateMakerChoices>::Crypto>>,
    Mut<ConnectionEventSink<EventsOf<T, P>>>,
    Clock<<T as ConnectionChoices>::Clock>,
];

pub(super) type InstallHandshake<T, P> = Plus<
    HList![
        Derived<T, P>,
        Cap<KeysInstalled<Handshake>>,
        Cap<SendKeysChanged>,
    ],
>;

pub(super) fn install_handshake<T, P, I>(
    mut needs: View<'_, InstallHandshake<T, P>, I>,
    aead: AeadAlgorithm,
    secrets: &HandshakeTrafficSecrets,
) where
    T: Choices,
    P: 'static,
    EventsOf<T, P>: 'static,
    I: Pos,
{
    {
        let hlist_pat![backend, keys, events, clock] = needs.take::<Derived<T, P>, _>();
        let _ = keys.install(level_keys(&backend.0, aead, secrets));
        if let Some(events) = events.active() {
            keys_installed(events, clock.now(), EncryptionLevel::Handshake);
        }
    }
    needs.take::<Cap<KeysInstalled<Handshake>>, _>().fire(());
    needs.take::<Cap<SendKeysChanged>, _>().fire(());
}
