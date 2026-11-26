//! Install packet protection from the handshake in the connection's driver.

use frunk_core::{HList, hlist_pat};
use kasen_handshake::schedule::{HandshakeTrafficSecrets, ZeroRttReceiveTrafficSecret};
use nitori_crypto::AeadAlgorithm;
use nitori_driver::need::{Cap, Clock, Mut, Plus, Pos, Ref, View};
use sakuya_wire_v1::{encryption_level::EncryptionLevel, role::Role};

use crate::{
    clock::{ConnectionChoices, InstantOf},
    v1::{
        Choices, EventsOf,
        component_events::{
            KeysDiscarded, KeysInstalled,
            level::{Handshake, ZeroRtt},
        },
        events::{ConnectionEventSink, ConnectionEvents, KeyChange},
        keys::{DirectionKeys, HandshakeKeys, PacketProtectionBackend, ZeroRttReceiving},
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

type EarlyReceive<T, P> = HList![
    Ref<PacketProtectionBackend<<T as StateMakerChoices>::Crypto>>,
    Mut<ZeroRttReceiving<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
    Mut<ConnectionEventSink<EventsOf<T, P>>>,
    Clock<<T as ConnectionChoices>::Clock>,
];

pub(super) type InstallZeroRttReceive<T, P> = Plus<
    HList![
        EarlyReceive<T, P>,
        Cap<KeysInstalled<ZeroRtt>>,
        Cap<KeysDiscarded<ZeroRtt>>,
    ],
>;

pub(super) fn install_zero_rtt_receive<T, P, I>(
    mut needs: View<'_, InstallZeroRttReceive<T, P>, I>,
    aead: AeadAlgorithm,
    secret: Option<ZeroRttReceiveTrafficSecret>,
) where
    T: Choices,
    P: 'static,
    EventsOf<T, P>: 'static,
    I: Pos,
{
    let Some(secret) = secret else {
        let hlist_pat![_, keys, _, _] = needs.take::<EarlyReceive<T, P>, _>();
        if keys.refuse().is_some() {
            needs.take::<Cap<KeysDiscarded<ZeroRtt>>, _>().fire(());
        }
        return;
    };
    let hlist_pat![backend, keys, events, clock] = needs.take::<EarlyReceive<T, P>, _>();
    let installed = keys.open(DirectionKeys::derive(&backend.0, aead, &secret.0));
    if installed.is_some() {
        if let Some(events) = events.active() {
            events.key_updated(
                clock.now(),
                KeyChange::new(EncryptionLevel::ZeroRtt, Role::Client),
            );
        }
        needs.take::<Cap<KeysInstalled<ZeroRtt>>, _>().fire(());
    }
}
