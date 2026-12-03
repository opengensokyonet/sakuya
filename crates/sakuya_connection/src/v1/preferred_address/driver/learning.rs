//! Teach the destination ID strategy the peer's preferred-address ID.

use core::marker::PhantomData;

use nitori_driver::{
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
