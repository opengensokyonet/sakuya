//! Build the packet protection state for the connection and its logical paths.

use core::marker::PhantomData;

use frunk_core::{HList, hlist_pat};
use kasen_handshake::engine::CryptoLevel;
use nitori_driver::{
    component::{ArgsOf, Component, PartList},
    id::Numbered,
    need::{Cap, Clock, Mut, Plus, Pos, View},
    react::{Reaction, ReactionPoint},
};
use sakuya_packet_protection_v1::backend::CryptoBackend;
use sakuya_wire_v1::{encryption_level::EncryptionLevel, role::Role};

use crate::{
    clock::{ConnectionChoices, InstantOf},
    error::ConnectionErrorsOf,
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, DriverConnectionArgs, EventsOf, Part,
        aead_usage::AeadUsage,
        component_events::{
            CryptoOutputChanged, HandshakeConfirmed, KeysDiscarded, KeysInstalled,
            level::{Handshake, OneRtt, ZeroRtt},
        },
        crypto::send::CryptoSender,
        events::{ConnectionEventSink, ConnectionEvents, KeyChange},
        key_phase::KeyPhaseNumbers,
        state_choices::{CryptoSendBufferOf, StateMakerChoices},
    },
};

use super::{HandshakeKeys, OneRttKeys, PacketProtectionBackend};

mod numbers {
    use super::Numbered;

    #[derive(Numbered)]
    pub struct HandshakeKeys;
    #[derive(Numbered)]
    pub struct HandshakeKeysInstalled;
    #[derive(Numbered)]
    pub struct HandshakeKeysDiscarded;
    #[derive(Numbered)]
    pub struct ZeroRttKeysInstalled;
    #[derive(Numbered)]
    pub struct ZeroRttKeysDiscarded;
    #[derive(Numbered)]
    pub struct OneRttKeysInstalled;
    #[derive(Numbered)]
    pub struct OneRttKeys;
    #[derive(Numbered)]
    pub struct PacketProtectionBackend;
}

impl Numbered for KeysInstalled<Handshake> {
    type Number = <numbers::HandshakeKeysInstalled as Numbered>::Number;
}

impl ReactionPoint for KeysInstalled<Handshake> {
    type Payload<'a> = ();
}

impl Numbered for KeysDiscarded<Handshake> {
    type Number = <numbers::HandshakeKeysDiscarded as Numbered>::Number;
}

impl ReactionPoint for KeysDiscarded<Handshake> {
    type Payload<'a> = ();
}

impl Numbered for KeysInstalled<ZeroRtt> {
    type Number = <numbers::ZeroRttKeysInstalled as Numbered>::Number;
}

impl ReactionPoint for KeysInstalled<ZeroRtt> {
    type Payload<'a> = ();
}

impl Numbered for KeysDiscarded<ZeroRtt> {
    type Number = <numbers::ZeroRttKeysDiscarded as Numbered>::Number;
}

impl ReactionPoint for KeysDiscarded<ZeroRtt> {
    type Payload<'a> = ();
}

impl Numbered for KeysInstalled<OneRtt> {
    type Number = <numbers::OneRttKeysInstalled as Numbered>::Number;
}

impl ReactionPoint for KeysInstalled<OneRtt> {
    type Payload<'a> = ();
}

// The composition's choices determine the backend and clock instant.
impl<B: CryptoBackend> Numbered for HandshakeKeys<B> {
    type Number = <numbers::HandshakeKeys as Numbered>::Number;
}
impl<B: CryptoBackend, I> Numbered for OneRttKeys<B, I> {
    type Number = <numbers::OneRttKeys as Numbered>::Number;
}
impl<B> Numbered for PacketProtectionBackend<B> {
    type Number = <numbers::PacketProtectionBackend as Numbered>::Number;
}

/// Discard the Handshake keys and the remaining Handshake CRYPTO output
/// at confirmation (RFC 9001 §4.9.2).
pub struct DiscardHandshake<T, P>(PhantomData<fn() -> (T, P)>);

type HandshakeState<T> = HList![
    Mut<HandshakeKeys<<T as StateMakerChoices>::Crypto>>,
    Mut<CryptoSender<CryptoSendBufferOf<T>>>
];
type Events<T, P> = HList![
    Clock<<T as ConnectionChoices>::Clock>,
    Mut<ConnectionEventSink<EventsOf<T, P>>>
];

impl<T, P> Reaction<HandshakeConfirmed> for DiscardHandshake<T, P>
where
    T: Choices,
    P: ConnectionErrorsOf + 'static,
    EventsOf<T, P>: 'static,
{
    type Needs = Plus<
        HList![
            HandshakeState<T>,
            Events<T, P>,
            Cap<KeysDiscarded<Handshake>>,
            Cap<CryptoOutputChanged>
        ],
    >;

    fn run<I: Pos>(mut needs: View<'_, Self::Needs, I>, _: ()) {
        let hlist_pat![keys, crypto] = needs.take::<HandshakeState<T>, _>();
        if keys.discard().is_none() {
            return;
        }
        let output_changed = crypto.discard(CryptoLevel::Handshake).is_some();
        {
            let hlist_pat![clock, events] = needs.take::<Events<T, P>, _>();
            if let Some(events) = events.active() {
                let now = clock.now();
                for role in [Role::Client, Role::Server] {
                    events.key_discarded(now, KeyChange::new(EncryptionLevel::Handshake, role));
                }
            }
        }
        needs.take::<Cap<KeysDiscarded<Handshake>>, _>().fire(());
        if output_changed {
            needs.take::<Cap<CryptoOutputChanged>, _>().fire(());
        }
    }
}

impl<T, P, L> nitori_driver::component::Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for HandshakeKeys<T::Crypto>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self::NotYet
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for HandshakeKeys<T::Crypto>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

impl<T, P, L> nitori_driver::component::Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for OneRttKeys<T::Crypto, InstantOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self::NotYet
    }
}

impl<T, P, L> nitori_driver::component::Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for PacketProtectionBackend<T::Crypto>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        own: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self(own.state.crypto.clone())
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for PacketProtectionBackend<T::Crypto>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

impl<T, P, L> nitori_driver::component::Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for AeadUsage
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        own: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self::with_threshold(own.state.key_update)
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>> for AeadUsage
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

impl<T, P, L> nitori_driver::component::Build<DriverPart<Part, T, P>, L, kind::LogicalPath<T, P>>
    for KeyPhaseNumbers
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut (),
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self::new()
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::LogicalPath<T, P>> for KeyPhaseNumbers
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
