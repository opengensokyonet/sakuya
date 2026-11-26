//! Install the application data keys as the handshake completes.

use frunk_core::{HList, hlist_pat};
use kasen_handshake::schedule::{OneRttReceiveTrafficSecret, OneRttSendTrafficSecret};
use nitori_crypto::AeadAlgorithm;
use nitori_driver::need::{Cap, Clock, Mut, Plus, Pos, Ref, View};
use sakuya_wire_v1::{encryption_level::EncryptionLevel, role::Role};

use crate::{
    clock::{ConnectionChoices, InstantOf},
    v1::{
        Choices, EventsOf,
        component_events::{KeysInstalled, level::OneRtt},
        events::{ConnectionEventSink, ConnectionEvents, KeyChange},
        keys::{OneRttKeys, PacketProtectionBackend},
        send_planning::core_driver::SendKeysChanged,
        state_choices::StateMakerChoices,
    },
};

type OneRttState<T> = Mut<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>;
type Backend<T> = Ref<PacketProtectionBackend<<T as StateMakerChoices>::Crypto>>;
type Events<T, P> = Mut<ConnectionEventSink<EventsOf<T, P>>>;
type Time<T> = Clock<<T as ConnectionChoices>::Clock>;

type DerivedSend<T, P> = HList![OneRttState<T>, Backend<T>, Events<T, P>, Time<T>];
type DerivedReceive<T, P> = HList![OneRttState<T>, Events<T, P>, Time<T>];

pub(super) type InstallOneRttSend<T, P> = Plus<
    HList![
        DerivedSend<T, P>,
        Cap<KeysInstalled<OneRtt>>,
        Cap<SendKeysChanged>,
    ],
>;

pub(super) type InstallOneRttReceive<T, P> = Plus<
    HList![
        DerivedReceive<T, P>,
        Cap<KeysInstalled<OneRtt>>,
    ],
>;

pub(super) fn install_one_rtt_send<T, P, I>(
    mut needs: View<'_, InstallOneRttSend<T, P>, I>,
    aead: AeadAlgorithm,
    secret: OneRttSendTrafficSecret,
) where
    T: Choices,
    P: 'static,
    EventsOf<T, P>: 'static,
    I: Pos,
{
    {
        let hlist_pat![keys, backend, events, clock] = needs.take::<DerivedSend<T, P>, _>();
        let _ = keys.install_send(backend.0.clone(), aead, secret.0);
        if let Some(events) = events.active() {
            events.key_updated(
                clock.now(),
                KeyChange::new(EncryptionLevel::OneRtt, Role::Server),
            );
        }
    }
    needs.take::<Cap<KeysInstalled<OneRtt>>, _>().fire(());
    needs.take::<Cap<SendKeysChanged>, _>().fire(());
}

pub(super) fn install_one_rtt_receive<T, P, I>(
    mut needs: View<'_, InstallOneRttReceive<T, P>, I>,
    secret: OneRttReceiveTrafficSecret,
) where
    T: Choices,
    P: 'static,
    EventsOf<T, P>: 'static,
    I: Pos,
{
    {
        let hlist_pat![keys, events, clock] = needs.take::<DerivedReceive<T, P>, _>();
        let _ = keys.install_receive(secret.0);
        if let Some(events) = events.active() {
            events.key_updated(
                clock.now(),
                KeyChange::new(EncryptionLevel::OneRtt, Role::Client),
            );
        }
    }
    needs.take::<Cap<KeysInstalled<OneRtt>>, _>().fire(());
}
