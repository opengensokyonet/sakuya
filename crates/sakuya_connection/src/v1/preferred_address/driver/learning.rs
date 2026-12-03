//! Teach the destination ID strategy the peer's preferred-address ID.

use core::marker::PhantomData;

use nitori_driver::{
    call::Composition,
    driver::{ScopedNeed, ScopedOperation},
    need::{EachChild, Fire, Mut, Pos, Ref, SequentialNeeds, View},
    react::Reaction,
};
use sakuya_wire::parts::{List, Lookup};
use sakuya_wire_v1::{
    parameters::ParametersOf,
    role::Role,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace, preferred_address::PreferredAddress,
        stateless_reset_token::StatelessResetToken,
    },
};

use crate::{
    clock::{InstantOf, LinkIdOf},
    connection_id::{DestinationConnectionIdStrategy, NewConnectionId},
    part::position::ParameterPosition,
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, Part,
        common_choices::CommonSide,
        component_events::{DestinationConnectionIdsChanged, PeerTransportParametersKnown},
        confirmation::HandshakeConfirmation,
        connection_ids::{
            ConnectionIdsOf, ResetTokenRegistrarOf, timer::ConnectionIdDeadlinesChanged,
        },
        parameters::PeerTransportParameters,
    },
};

use super::{PreferredAddressOffset, PreferredAddressSlot, Root};

type HandshakeResetTokenOffset = List![(), ()];
type HandshakeResetTokenSlot<P> = <P as ParameterPosition<Part, HandshakeResetTokenOffset>>::Index;

/// The peer parameters and per-path loans that can learn its preferred address.
#[doc(hidden)]
pub trait PreferredAddressLearningPhases<T, P>
where
    T: Choices,
    P: LogicalPathKeys + ParametersOf<TransportParameterSpace>,
{
    fn with_peer<R>(
        &mut self,
        f: impl FnOnce(&PeerTransportParameters<TransportParameterSlots<P>>) -> R,
    ) -> R;
    fn paths(&mut self) -> Vec<PathKey<P>>;
    fn ids<R>(
        &mut self,
        path: &PathKey<P>,
        f: impl FnOnce(&mut ConnectionIdsOf<T>) -> R,
    ) -> Option<R>;
    fn deadlines_changed(&mut self, path: &PathKey<P>);
    fn destination_changed(&mut self, path: &PathKey<P>);
}

/// The root's plan for learning the peer's preferred address.
#[doc(hidden)]
pub trait PreferredAddressLearning<T, P>: Composition
where
    T: Choices,
    P: LogicalPathKeys + ParametersOf<TransportParameterSpace> + PartStarts<T, P> + 'static,
{
    type Plan: for<'a> ScopedOperation<Self, Root<T, P>, View<'a>: PreferredAddressLearningPhases<T, P>>
        + 'static;
}

/// Give the destination ID strategy the ID carried by the preferred address.
pub struct LearnPreferredAddressId<T, P, Q>(PhantomData<PreferredAddressComposition<T, P, Q>>);

type PreferredAddressComposition<T, P, Q> = fn() -> (T, P, Q);

impl<T, P, Q> Reaction<PeerTransportParametersKnown> for LearnPreferredAddressId<T, P, Q>
where
    T: Choices,
    P: LogicalPathKeys
        + ParametersOf<TransportParameterSpace>
        + PartStarts<T, P>
        + ParameterPosition<Part, PreferredAddressOffset>
        + ParameterPosition<Part, HandshakeResetTokenOffset>
        + 'static,
    Q: PreferredAddressLearning<T, P>,
    TransportParameterSlots<P>: Lookup<Option<PreferredAddress>, PreferredAddressSlot<P>>
        + Lookup<Option<StatelessResetToken>, HandshakeResetTokenSlot<P>>
        + 'static,
{
    type Needs = ScopedNeed<Q, Root<T, P>, Q::Plan>;

    fn run<I: Pos>(mut phases: View<'_, Self::Needs, I>, _: ()) {
        if <T::Side as CommonSide>::ROLE != Role::Client {
            return;
        }
        let Some((preferred, handshake_token)) = phases.with_peer(peer_preferred_address::<P>)
        else {
            return;
        };
        let issued = NewConnectionId::preferred_address(
            preferred.connection_id,
            preferred.stateless_reset_token,
        );
        for path in phases.paths() {
            let changed = phases
                .ids(&path, |ids| {
                    learn_preferred_address::<T>(ids, issued, handshake_token)
                })
                .expect("logical paths remain live during their root reaction batch");
            phases.deadlines_changed(&path);
            if changed {
                phases.destination_changed(&path);
            }
        }
    }
}

/// Give the destination ID strategy the peer's preferred-address ID.
#[doc(hidden)]
pub struct LearnPreferredAddressIdWithNeeds<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<PeerTransportParametersKnown> for LearnPreferredAddressIdWithNeeds<T, P>
where
    T: Choices,
    P: LogicalPathKeys
        + ParametersOf<TransportParameterSpace>
        + PartStarts<T, P>
        + ParameterPosition<Part, PreferredAddressOffset>
        + ParameterPosition<Part, HandshakeResetTokenOffset>
        + 'static,
    TransportParameterSlots<P>: Lookup<Option<PreferredAddress>, PreferredAddressSlot<P>>
        + Lookup<Option<StatelessResetToken>, HandshakeResetTokenSlot<P>>
        + 'static,
{
    type Needs = SequentialNeeds<
        List![
            Ref<PeerTransportParameters<TransportParameterSlots<P>>>,
            EachChild<HandshakeConfirmation, ConnectionIdsOf<T>, SequentialNeeds<List![
                Mut<ConnectionIdsOf<T>>,
                Fire<ConnectionIdDeadlinesChanged>,
                Fire<DestinationConnectionIdsChanged>,
            ]>>,
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
        if <T::Side as CommonSide>::ROLE != Role::Client {
            return;
        }
        let (preferred, paths) = steps.next(peer_preferred_address::<P>);
        let Some((preferred, handshake_token)) = preferred else {
            return;
        };
        let issued = NewConnectionId::preferred_address(
            preferred.connection_id,
            preferred.stateless_reset_token,
        );
        paths.next(|mut paths| {
            paths.for_each_mut(|_, update| {
                let (changed, deadlines) =
                    update.next(|ids| learn_preferred_address::<T>(ids, issued, handshake_token));
                let (_, destination) = deadlines.next(|mut firing| firing.fire(()));
                if changed {
                    destination.next(|mut firing| firing.fire(()));
                }
            });
        });
    }
}

fn peer_preferred_address<P>(
    peer: &PeerTransportParameters<TransportParameterSlots<P>>,
) -> Option<(PreferredAddress, Option<StatelessResetToken>)>
where
    P: ParametersOf<TransportParameterSpace>
        + ParameterPosition<Part, PreferredAddressOffset>
        + ParameterPosition<Part, HandshakeResetTokenOffset>,
    TransportParameterSlots<P>: Lookup<Option<PreferredAddress>, PreferredAddressSlot<P>>
        + Lookup<Option<StatelessResetToken>, HandshakeResetTokenSlot<P>>,
{
    let slots = peer.known()?;
    let preferred = (*Lookup::<_, PreferredAddressSlot<P>>::get(slots))?;
    let handshake_token = *Lookup::<_, HandshakeResetTokenSlot<P>>::get(slots);
    Some((preferred, handshake_token))
}

fn learn_preferred_address<T: Choices>(
    ids: &mut ConnectionIdsOf<T>,
    issued: NewConnectionId,
    handshake_token: Option<StatelessResetToken>,
) -> bool {
    type Strategy<T> = crate::v1::DestinationConnectionIdsOf<T>;
    let destination = ids.destination_mut();
    // Teach the handshake token before checking the preferred address's one.
    let token_changed = handshake_token.is_some_and(|token| {
        <Strategy<T> as DestinationConnectionIdStrategy<
            LinkIdOf<T>,
            InstantOf<T>,
            ResetTokenRegistrarOf<T>,
        >>::on_handshake_reset_token(destination, token.get())
    });
    let id_changed = <Strategy<T> as DestinationConnectionIdStrategy<
        LinkIdOf<T>,
        InstantOf<T>,
        ResetTokenRegistrarOf<T>,
    >>::on_new_connection_id(destination, issued);
    // A rejected ID in the preferred address parameter is ignored.
    token_changed || id_changed.unwrap_or(false)
}

/// Declares the short loans for learning the peer's preferred address.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_preferred_address_learning_operations {
    (operations [$($callback:tt)+] ($($state:tt)*) ($choices:ty, $parts:ty)) => {
        $($callback)+! {
            $($state)* => [
                scoped [BorrowPreferredAddressPaths] [PreferredAddressLearningLoan<'a>]
                    on [$crate::kind::Connection<$choices, $parts>] {
                        |root, _at, context| { Some(PreferredAddressLearningLoan { root, context }) }
                    }
            ]
        }
    };
}

/// Binds preferred-address learning to the root and its logical paths.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_preferred_address_learning {
    ($q:ty, $choices:ty, $parts:ty) => {
        /// The root and logical paths used when learning the preferred address.
        pub struct PreferredAddressLearningLoan<'a> {
            root: ::nitori_driver::call::RootMut<'a, $q>,
            context: &'a mut ::nitori_driver::call::ContextOf<$q>,
        }

        impl $crate::v1::operations::PreferredAddressLearning<$choices, $parts> for $q {
            type Plan = BorrowPreferredAddressPaths;
        }

        const _: () = {
            use ::nitori_driver::{
                call::BindLoan,
                need::{EachChild, Mut, OwnKey, Ref, Under},
                nitori_hetero::{List, list_pat},
            };
            use ::sakuya_wire_v1::transport_parameters::TransportParameterSlots;
            use $crate::{
                share::PathKey,
                v1::{
                    confirmation::HandshakeConfirmation,
                    connection_ids::ConnectionIdsOf,
                    parameters::PeerTransportParameters,
                },
            };

            type Root = $crate::kind::Connection<$choices, $parts>;
            type Peer = PeerTransportParameters<TransportParameterSlots<$parts>>;
            type ChildIds = EachChild<HandshakeConfirmation, ConnectionIdsOf<$choices>, Mut<ConnectionIdsOf<$choices>>>;
            type PathIds = Under<HandshakeConfirmation, List![OwnKey<PathKey<$parts>>, Mut<ConnectionIdsOf<$choices>>]>;

            struct PreferredAddressPeer;
            struct PreferredAddressPaths;
            struct PreferredAddressIds;

            $crate::__v1_bind_preferred_address!(@tree $q, $choices, $parts;
                [PreferredAddressPeer] on Root: [Ref<PeerTransportParameters<TransportParameterSlots<Protocol>>>];
                [PreferredAddressPaths] on Root: [EachChild<HandshakeConfirmation, ConnectionIdsOf<Choices>, Mut<ConnectionIdsOf<Choices>>>];
                [PreferredAddressIds] on Root: [Under<HandshakeConfirmation, List![OwnKey<PathKey<Protocol>>, Mut<ConnectionIdsOf<Choices>>]>];
            );

            impl $crate::v1::operations::PreferredAddressLearningPhases<$choices, $parts>
                for PreferredAddressLearningLoan<'_>
            {
                fn with_peer<R>(&mut self, f: impl FnOnce(&Peer) -> R) -> R {
                    <PreferredAddressPeer as BindLoan<$q, Root, Ref<Peer>>>::bind(
                        self.root.reborrow(),
                        &::nitori_driver::structure::KeyAddress::here(),
                        self.context,
                        f,
                    )
                    .expect("the root remains live during its reaction")
                }

                fn paths(&mut self) -> Vec<PathKey<$parts>> {
                    <PreferredAddressPaths as BindLoan<$q, Root, ChildIds>>::bind(
                        self.root.reborrow(),
                        &::nitori_driver::structure::KeyAddress::here(),
                        self.context,
                        |paths| paths.keys().cloned().collect(),
                    )
                    .expect("the root remains live during its reaction")
                }

                fn ids<R>(
                    &mut self,
                    path: &PathKey<$parts>,
                    f: impl FnOnce(&mut ConnectionIdsOf<$choices>) -> R,
                ) -> Option<R> {
                    <PreferredAddressIds as BindLoan<$q, Root, PathIds>>::bind(
                        self.root.reborrow(),
                        &::nitori_driver::structure::KeyAddress::here(),
                        self.context,
                        |mut paths| {
                            let (_, list_pat![_, ids]) =
                                paths.iter_mut().find(|(_, list_pat![key, _])| key == path)?;
                            Some(f(ids))
                        },
                    )
                    .flatten()
                }

                fn deadlines_changed(&mut self, path: &$crate::share::PathKey<$parts>) {
                    use ::nitori_driver::{
                        driver::{OperationView, ShortReaction},
                        structure::KeyAddress,
                    };
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    // This path key came from the same live root reaction.
                    let at = KeyAddress::child::<Path, _>(path.clone());
                    let view =
                        <$q as OperationView<Path>>::view(self.root.reborrow(), &at, self.context)
                            .expect("logical paths remain live during their root reaction batch");
                    ShortReaction::<ConnectionIdDeadlinesReaction>::HANDLE
                        .fire(ConnectionIdDeadlinesLoan::from_view(view), ());
                }

                fn destination_changed(&mut self, path: &$crate::share::PathKey<$parts>) {
                    use ::nitori_driver::{driver::ScopedOperation, structure::KeyAddress};
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    <FireDestinationConnectionIdsChanged as ScopedOperation<$q, Path>>::lend(
                        self.root.reborrow(),
                        &KeyAddress::child::<Path, _>(path.clone()),
                        self.context,
                        |mut firing| firing.fire(()),
                    )
                    .expect(
                        "paths enumerated by this root reaction must lend their destination notice",
                    );
                }
            }
        };
    };
}
