//! Build the packet protection state for the connection and its logical paths.

use core::marker::PhantomData;

use kasen_handshake::engine::CryptoLevel;
use nitori_driver::{
    call::Composition,
    component::{ArgsOf, Component, PartList},
    driver::{ScopedNeed, ScopedOperation},
    id::Numbered,
    need::{Clock, Fire, Mut, Pos, SequentialNeeds, View},
    nitori_hetero::{List, list_pat},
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
            level::{Handshake, Initial, OneRtt, ZeroRtt},
        },
        crypto::send::CryptoSender,
        events::{ConnectionEventSink, ConnectionEvents, KeyChange},
        key_phase::KeyPhaseNumbers,
        state_choices::{CryptoSendBufferOf, StateMakerChoices},
    },
};

use super::InitialKeys;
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

/// Discard the Initial keys and remaining CRYPTO, and report the discarded keys.
#[doc(hidden)]
pub fn discard_initial_fields<T, P>(
    keys: &mut InitialKeys<T::Crypto>,
    crypto: &mut CryptoSender<CryptoSendBufferOf<T>>,
    events: &mut ConnectionEventSink<EventsOf<T, P>>,
    at: InstantOf<T>,
) -> Option<bool>
where
    T: Choices,
    P: ConnectionErrorsOf + 'static,
{
    let _ = keys.discard()?;
    let output_changed = crypto.discard(CryptoLevel::Initial).is_some();
    report_discarded(events, at, EncryptionLevel::Initial);
    Some(output_changed)
}

/// Discard the Handshake keys and remaining CRYPTO, and report the discarded keys.
#[doc(hidden)]
pub fn discard_handshake_fields<T, P>(
    keys: &mut HandshakeKeys<T::Crypto>,
    crypto: &mut CryptoSender<CryptoSendBufferOf<T>>,
    events: &mut ConnectionEventSink<EventsOf<T, P>>,
    at: impl FnOnce() -> InstantOf<T>,
) -> Option<bool>
where
    T: Choices,
    P: ConnectionErrorsOf + 'static,
{
    let _ = keys.discard()?;
    let output_changed = crypto.discard(CryptoLevel::Handshake).is_some();
    report_discarded(events, at(), EncryptionLevel::Handshake);
    Some(output_changed)
}

/// The separately borrowed steps of discarding Handshake keys.
#[doc(hidden)]
pub trait DiscardHandshakePhases {
    /// Update the keys, CRYPTO sender and key event sink.
    fn discard(&mut self) -> Option<bool>;

    /// Fire Handshake keys discarded after releasing the discarded fields.
    fn keys_discarded(&mut self);

    /// Fire CRYPTO output changed after releasing the sender.
    fn crypto_output_changed(&mut self);
}

/// The root's declared plan for discarding Handshake keys.
#[doc(hidden)]
pub trait DiscardHandshakePlans<T, P>: Composition
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Plan: for<'a> ScopedOperation<Self, kind::Connection<T, P>, View<'a>: DiscardHandshakePhases>
        + 'static;
}

type HandshakeDiscardTypes<T, P, Q> = fn() -> (T, P, Q);

/// Discard the Handshake keys and remaining CRYPTO output at confirmation (RFC 9001 §4.9.2).
#[doc(hidden)]
pub struct DiscardHandshake<T, P, Q>(PhantomData<HandshakeDiscardTypes<T, P, Q>>);

impl<T, P, Q> Reaction<HandshakeConfirmed> for DiscardHandshake<T, P, Q>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    Q: DiscardHandshakePlans<T, P>,
{
    type Needs = ScopedNeed<Q, kind::Connection<T, P>, Q::Plan>;

    fn run<I: Pos>(mut phases: View<'_, Self::Needs, I>, _: ()) {
        let Some(output_changed) = phases.discard() else {
            return;
        };
        // Both notifications use the root that is currently running this reaction.
        phases.keys_discarded();
        if output_changed {
            phases.crypto_output_changed();
        }
    }
}

/// Discard Handshake keys and remaining CRYPTO, then notify their observers.
#[doc(hidden)]
pub struct DiscardHandshakeWithNeeds<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<HandshakeConfirmed> for DiscardHandshakeWithNeeds<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + ConnectionErrorsOf + PartStarts<T, P> + 'static,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Mut<HandshakeKeys<<T as StateMakerChoices>::Crypto>>,
                Mut<CryptoSender<CryptoSendBufferOf<T>>>,
                Mut<ConnectionEventSink<EventsOf<T, P>>>,
                Clock<<T as ConnectionChoices>::Clock>,
            ],
            Fire<KeysDiscarded<Handshake>>,
            Fire<CryptoOutputChanged>,
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
        let (discarded, keys) = steps.next(|list_pat![keys, sender, events, clock]| {
            discard_handshake_fields::<T, P>(keys, sender, events, || clock.now())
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

/// Binds the stages of the Handshake key discard reaction.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_discard_handshake {
    ($q:ty, $choices:ty, $parts:ty, $plan:ident, $loan:ident) => {
        $crate::__v1_bind_live_root!($q, $crate::kind::Connection<$choices, $parts>, $plan, $loan);
        impl ::nitori_driver::driver::PlanDepth<$q, $crate::kind::Connection<$choices, $parts>> for $plan {
            const DEPTH: usize = 1 + {
                type Root = $crate::kind::Connection<$choices, $parts>;
                use ::nitori_driver::driver::PlanDepth;
                let discard = <FireHandshakeKeysDiscarded as PlanDepth<$q, Root>>::DEPTH;
                let output = <FireCryptoOutputChanged as PlanDepth<$q, Root>>::DEPTH;
                if discard > output { discard } else { output }
            };
        }

        impl $crate::v1::keys::DiscardHandshakePlans<$choices, $parts> for $q {
            type Plan = $plan;
        }

        impl $crate::v1::keys::DiscardHandshakePhases for $loan<'_> {
            fn discard(&mut self) -> ::core::option::Option<bool> {
                // This reaction runs at the live root. The inner option is whether
                // the keys had already been discarded.
                self.lend::<DiscardHandshakeState, _>(
                    |::nitori_driver::nitori_hetero::list_pat![keys, sender, events, clock]| {
                        $crate::v1::keys::discard_handshake_fields::<$choices, $parts>(
                            keys, sender, events, || clock.now(),
                        )
                    },
                )
            }

            fn keys_discarded(&mut self) {
                self.lend::<FireHandshakeKeysDiscarded, _>(|mut firing| firing.fire(()));
            }

            fn crypto_output_changed(&mut self) {
                // This notification shares the live root and batch with the discard.
                self.lend::<FireCryptoOutputChanged, _>(|mut firing| firing.fire(()))
                    .expect("the root must lend its CRYPTO output reaction");
            }
        }
    };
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
    for HandshakeKeys<T::Crypto>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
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
    for HandshakeKeys<T::Crypto>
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
    for OneRttKeys<T::Crypto, InstantOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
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
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for PacketProtectionBackend<T::Crypto>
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
        Self(own.state.crypto.clone())
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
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
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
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

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for KeyPhaseNumbers
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
