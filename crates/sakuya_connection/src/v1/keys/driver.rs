//! Build the packet protection state for the connection and its logical paths.

use core::marker::PhantomData;

use kasen_handshake::crypto_stream::CryptoLevel;
use nitori_driver::{
    component::{ArgsOf, Component, PartList},
    id::Numbered,
    need::{Clock, Fire, Members, Mut, Pos, SequentialNeeds, Under, View},
    nitori_hetero::{List, list_pat},
    react::{Reaction, ReactionPoint},
};
use sakuya_packet_protection_v1::{backend::CryptoBackend, version::VersionProtection};
use sakuya_wire_v1::{encryption_level::EncryptionLevel, role::Role};

use crate::{
    clock::{ConnectionChoices, InstantOf},
    error::ConnectionErrorsOf,
    kind,
    part::DriverPart,
    protocol::{InitialKeysOf, OneRttKeyOf, ProtocolList, VersionOf},
    share::{LogicalPathKeys, PathKey},
    start::{ConnectionStartOf, OpenStartOf, PartStarts},
    v1::{
        Choices, DriverConnectionArgs, EventsOf, Part,
        aead_usage::AeadUsage,
        close_request::DatagramAcceptance,
        component_events::{
            CryptoOutputChanged, HandshakeConfirmed, KeysDiscarded, KeysInstalled,
            level::{Handshake, Initial, OneRtt, ZeroRtt},
        },
        crypto::send::CryptoSender,
        events::{ConnectionEventSink, ConnectionEvents, KeyChange},
        key_phase::KeyPhaseNumbers,
        keys::{InitialKeySlot, OneRttProtection},
        state_choices::{CryptoSendBufferOf, StateMakerChoices},
    },
};

#[nitori_driver::reexport_declarations(Component, from = super::timer)]
pub use super::OneRttKeys;
use super::{HandshakeKeys, PacketProtectionBackend};

mod numbers {
    use super::Numbered;

    #[derive(Numbered)]
    pub struct HandshakeKeys;
    #[derive(Numbered)]
    pub struct HandshakeKeysInstalled;
    #[derive(Numbered)]
    pub struct HandshakeKeysDiscarded;
    #[derive(Numbered)]
    pub struct InitialKeysInstalled;
    #[derive(Numbered)]
    pub struct InitialKeysDiscarded;
    #[derive(Numbered)]
    pub struct ZeroRttKeysInstalled;
    #[derive(Numbered)]
    pub struct ZeroRttKeysDiscarded;
    #[derive(Numbered)]
    pub struct OneRttKeysInstalled;
    #[derive(Numbered)]
    pub struct OneRttKeysDiscarded;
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

impl Numbered for KeysInstalled<Initial> {
    type Number = <numbers::InitialKeysInstalled as Numbered>::Number;
}

impl ReactionPoint for KeysInstalled<Initial> {
    type Payload<'a> = ();
}

impl Numbered for KeysDiscarded<Initial> {
    type Number = <numbers::InitialKeysDiscarded as Numbered>::Number;
}

impl ReactionPoint for KeysDiscarded<Initial> {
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

impl Numbered for KeysDiscarded<OneRtt> {
    type Number = <numbers::OneRttKeysDiscarded as Numbered>::Number;
}

impl ReactionPoint for KeysDiscarded<OneRtt> {
    type Payload<'a> = ();
}

// The composition's choices determine the backend and clock instant.
impl<B: CryptoBackend, V: VersionProtection<B>> Numbered for HandshakeKeys<B, V> {
    type Number = <numbers::HandshakeKeys as Numbered>::Number;
}
impl<B: CryptoBackend, I, V: VersionProtection<B>, K> Numbered for OneRttKeys<B, I, V, K> {
    type Number = <numbers::OneRttKeys as Numbered>::Number;
}
impl<B> Numbered for PacketProtectionBackend<B> {
    type Number = <numbers::PacketProtectionBackend as Numbered>::Number;
}

/// Discard the Initial keys and remaining CRYPTO, and report the discarded keys.
#[doc(hidden)]
pub fn discard_initial_fields<T, P>(
    keys: &mut InitialKeySlot<InitialKeysOf<T::Crypto, P>>,
    crypto: Option<&mut CryptoSender<CryptoSendBufferOf<T>>>,
    events: &mut ConnectionEventSink<EventsOf<T, P>>,
    at: InstantOf<T>,
) -> Option<bool>
where
    T: Choices,
    P: ProtocolList + ConnectionErrorsOf + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
{
    let _ = keys.discard()?;
    let output_changed =
        crypto.is_some_and(|sender| sender.discard(CryptoLevel::Initial).is_some());
    report_discarded(events, at, EncryptionLevel::Initial);
    Some(output_changed)
}

/// Discard the Handshake keys and remaining CRYPTO, and report the discarded keys.
fn discard_handshake_fields<T, P>(
    keys: &mut HandshakeKeys<T::Crypto, VersionOf<P>>,
    crypto: Option<&mut CryptoSender<CryptoSendBufferOf<T>>>,
    events: &mut ConnectionEventSink<EventsOf<T, P>>,
    at: impl FnOnce() -> InstantOf<T>,
) -> Option<bool>
where
    T: Choices,
    P: ProtocolList + ConnectionErrorsOf + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
{
    let _ = keys.discard()?;
    let output_changed =
        crypto.is_some_and(|sender| sender.discard(CryptoLevel::Handshake).is_some());
    report_discarded(events, at(), EncryptionLevel::Handshake);
    Some(output_changed)
}

/// Discard Handshake keys and remaining CRYPTO, then notify their observers.
#[doc(hidden)]
pub struct DiscardHandshakeWithNeeds<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<HandshakeConfirmed> for DiscardHandshakeWithNeeds<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + ProtocolList + ConnectionErrorsOf + PartStarts<T, P> + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Mut<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>,
                Under<DatagramAcceptance, Mut<CryptoSender<CryptoSendBufferOf<T>>>>,
                Mut<ConnectionEventSink<EventsOf<T, P>>>,
                Clock<<T as ConnectionChoices>::Clock>,
            ],
            Fire<KeysDiscarded<Handshake>>,
            Fire<CryptoOutputChanged>,
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
        let (discarded, keys) = steps.next(|list_pat![keys, mut senders, events, clock]| {
            discard_handshake_fields::<T, P>(
                keys,
                senders.iter_mut().next().map(|(_, sender)| &mut **sender),
                events,
                || clock.now(),
            )
        });
        let Some(output_changed) = discarded else {
            return;
        };
        let (_, output) = keys.next(|mut firing| firing.fire(()));
        if output_changed {
            output.next(|mut firing| firing.fire(()));
        }
    }
}

fn report_discarded<I: Copy, E: ConnectionEvents<I>>(
    sink: &mut ConnectionEventSink<E>,
    at: I,
    level: EncryptionLevel,
) {
    if let Some(events) = sink.active() {
        for sender in [Role::Client, Role::Server] {
            events.key_discarded(at, KeyChange::new(level, sender));
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for HandshakeKeys<T::Crypto, VersionOf<P>>
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + PartStarts<T, P> + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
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

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for HandshakeKeys<T::Crypto, VersionOf<P>>
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + PartStarts<T, P> + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for OneRttKeys<T::Crypto, InstantOf<T>, VersionOf<P>, OneRttKeyOf<T::Crypto, P>>
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + PartStarts<T, P> + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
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

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Open<T, P>>
    for PacketProtectionBackend<T::Crypto>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut OpenStartOf<T, P>,
        own: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self(own.state.crypto.clone())
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Open<T, P>>
    for PacketProtectionBackend<T::Crypto>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for AeadUsage
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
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

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for AeadUsage
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for KeyPhaseNumbers
where
    T: Choices,
    P: LogicalPathKeys + crate::start::PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut crate::start::InitialPathStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self::new()
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for KeyPhaseNumbers
where
    T: Choices,
    P: crate::start::PartStarts<T, P> + LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
