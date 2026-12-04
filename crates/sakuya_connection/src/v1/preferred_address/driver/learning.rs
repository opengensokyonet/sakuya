//! Deliver the server's handshake reset token and preferred-address ID.

use core::marker::PhantomData;

use nitori_driver::{
    need::{EachChild, Fire, Mut, Pos, Ref, SequentialNeeds, View},
    react::{NodeStarted, Reaction},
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
    kind,
    part::position::ParameterPosition,
    share::LogicalPathKeys,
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

use super::{PreferredAddressOffset, PreferredAddressSlot};

type HandshakeResetTokenOffset = List![(), ()];
type HandshakeResetTokenSlot<P> = <P as ParameterPosition<Part, HandshakeResetTokenOffset>>::Index;

struct PeerIds {
    preferred: Option<PreferredAddress>,
    handshake_token: Option<StatelessResetToken>,
}

type AfterParameters<I> = <<<I as Pos>::Inner as Pos>::Tail as Pos>::Head;

type Update<T> = SequentialNeeds<
    List![
        Mut<ConnectionIdsOf<T>>,
        Fire<ConnectionIdDeadlinesChanged>,
        Fire<DestinationConnectionIdsChanged>,
    ],
>;

/// Give the destination ID strategy the server's handshake token and preferred-address ID.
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
            EachChild<HandshakeConfirmation, ConnectionIdsOf<T>, SequentialNeeds<
                List![
                    Mut<ConnectionIdsOf<T>>,
                    Fire<ConnectionIdDeadlinesChanged>,
                    Fire<DestinationConnectionIdsChanged>,
                ],
            >>,
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
        if <T::Side as CommonSide>::ROLE != Role::Client {
            return;
        }
        let (peer, paths) = steps.next(peer_ids::<P>);
        if let Some(peer) = peer {
            paths.next(|mut paths| {
                paths.for_each_mut(|_, update| {
                    update_ids::<T, <AfterParameters<I> as Pos>::Inner>(update, &peer)
                });
            });
        }
    }
}

/// Apply the server's already known connection IDs to a newly added logical path.
#[doc(hidden)]
pub struct LearnPeerIdsOnPathStart<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::LogicalPath<T, P>>> for LearnPeerIdsOnPathStart<T, P>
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
            SequentialNeeds<
                List![
                    Mut<ConnectionIdsOf<T>>,
                    Fire<ConnectionIdDeadlinesChanged>,
                    Fire<DestinationConnectionIdsChanged>,
                ],
            >,
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
        if <T::Side as CommonSide>::ROLE == Role::Client {
            let (peer, update) = steps.next(peer_ids::<P>);
            if let Some(peer) = peer {
                update.next(|update| update_ids::<T, AfterParameters<I>>(update, &peer));
            }
        }
    }
}

fn update_ids<T: Choices, I: Pos>(update: View<'_, Update<T>, I>, peer: &PeerIds) {
    let (changed, deadlines) = update.next(|ids| learn_ids::<T>(ids, peer));
    let (_, destination) = deadlines.next(|mut firing| firing.fire(()));
    if changed {
        destination.next(|mut firing| firing.fire(()));
    }
}

fn peer_ids<P>(peer: &PeerTransportParameters<TransportParameterSlots<P>>) -> Option<PeerIds>
where
    P: ParametersOf<TransportParameterSpace>
        + ParameterPosition<Part, PreferredAddressOffset>
        + ParameterPosition<Part, HandshakeResetTokenOffset>,
    TransportParameterSlots<P>: Lookup<Option<PreferredAddress>, PreferredAddressSlot<P>>
        + Lookup<Option<StatelessResetToken>, HandshakeResetTokenSlot<P>>,
{
    let slots = peer.known()?;
    let preferred = *Lookup::<_, PreferredAddressSlot<P>>::get(slots);
    let handshake_token = *Lookup::<_, HandshakeResetTokenSlot<P>>::get(slots);
    (preferred.is_some() || handshake_token.is_some()).then_some(PeerIds {
        preferred,
        handshake_token,
    })
}

fn learn_ids<T: Choices>(ids: &mut ConnectionIdsOf<T>, peer: &PeerIds) -> bool {
    type Strategy<T> = crate::v1::DestinationConnectionIdsOf<T>;
    let destination = ids.destination_mut();
    // Teach the handshake token before checking the preferred address's one.
    let token_changed = peer.handshake_token.is_some_and(|token| {
        <Strategy<T> as DestinationConnectionIdStrategy<
            LinkIdOf<T>,
            InstantOf<T>,
            ResetTokenRegistrarOf<T>,
        >>::on_handshake_reset_token(destination, token.get())
    });
    let id_changed = peer.preferred.as_ref().is_some_and(|preferred| {
        let issued = NewConnectionId::preferred_address(
            preferred.connection_id,
            preferred.stateless_reset_token,
        );
        // A rejected ID in the preferred address parameter is ignored.
        <Strategy<T> as DestinationConnectionIdStrategy<
            LinkIdOf<T>,
            InstantOf<T>,
            ResetTokenRegistrarOf<T>,
        >>::on_new_connection_id(destination, issued)
        .unwrap_or(false)
    });
    token_changed || id_changed
}
