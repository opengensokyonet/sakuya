//! Deliver the handshake's issuance limits and confirmation to path-local CID strategies.

use core::marker::PhantomData;

use nitori_driver::{
    need::{EachChild, Fire, Mut, Pos, Ref, SequentialNeeds, View},
    nitori_hetero::{List, list_pat},
    react::{NodeStarted, Reaction, ReactionPoint},
};
use sakuya_wire::parts::{List as ParameterList, Lookup};
use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace, integer::ActiveConnectionIdLimit,
    },
};

use crate::{
    clock::{InstantOf, LinkIdOf},
    connection_id::local::LocalConnectionIdStrategy,
    kind,
    part::position::ParameterPosition,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, Part,
        component_events::{
            HandshakeConfirmed, LocalConnectionIdsChanged, PeerTransportParametersKnown,
            ZeroRttRejected,
        },
        confirmation::HandshakeConfirmation,
        parameters::PeerTransportParameters,
        state_choices::StateMakerChoices,
    },
};

use super::{
    ConnectionIdsOf, LocalConnectionIdIssuer, LocalConnectionIdRegistrationOf, PeerLimitTold,
    timer::ConnectionIdDeadlinesChanged,
};

pub(in crate::v1) type ActiveConnectionIdLimitOffset =
    ParameterList![(), (), (), (), (), (), (), (), (), (), (), (), (), ()];
type ActiveConnectionIdLimitSlot<P> =
    <P as ParameterPosition<Part, ActiveConnectionIdLimitOffset>>::Index;

type Update<T, P> = SequentialNeeds<
    List![
        List![
            Mut<ConnectionIdsOf<T>>,
            Mut<LocalConnectionIdIssuer<<T as StateMakerChoices>::ConnectionIdIssuer>>,
            Ref<PeerTransportParameters<TransportParameterSlots<P>>>,
            Ref<HandshakeConfirmation>,
        ],
        Fire<ConnectionIdDeadlinesChanged>,
        Fire<LocalConnectionIdsChanged>,
    ],
>;

trait LocalIdInputPoint: for<'a> ReactionPoint<Payload<'a> = ()> {
    const REJECTED: bool = false;
}

impl LocalIdInputPoint for PeerTransportParametersKnown {}
impl LocalIdInputPoint for HandshakeConfirmed {}
impl LocalIdInputPoint for ZeroRttRejected {
    const REJECTED: bool = true;
}

type LocalIdReactionTypes<T, P, E> = fn() -> (T, P, E);

/// Refresh the local CID strategies when handshake inputs change.
#[doc(hidden)]
pub struct RefreshLocalConnectionIds<T, P, E>(PhantomData<LocalIdReactionTypes<T, P, E>>);

#[nitori_driver::export_needs(export)]
impl<T, P, E> Reaction<E> for RefreshLocalConnectionIds<T, P, E>
where
    T: Choices,
    P: ParametersOf<TransportParameterSpace>
        + ParameterPosition<Part, ActiveConnectionIdLimitOffset>
        + 'static,
    TransportParameterSlots<P>:
        Lookup<Option<ActiveConnectionIdLimit>, ActiveConnectionIdLimitSlot<P>> + 'static,
    E: LocalIdInputPoint,
{
    type Needs = EachChild<
        HandshakeConfirmation,
        ConnectionIdsOf<T>,
        SequentialNeeds<
            List![
                List![
                    Mut<ConnectionIdsOf<T>>,
                    Mut<LocalConnectionIdIssuer<<T as StateMakerChoices>::ConnectionIdIssuer>>,
                    Ref<PeerTransportParameters<TransportParameterSlots<P>>>,
                    Ref<HandshakeConfirmation>,
                ],
                Fire<ConnectionIdDeadlinesChanged>,
                Fire<LocalConnectionIdsChanged>,
            ],
        >,
    >;

    fn run<I: Pos>(mut paths: View<'_, Self::Needs, I>, _: ()) {
        paths.for_each_mut(|_, update| refresh::<T, P, I::Inner>(update, E::REJECTED));
    }
}

/// Apply already available handshake inputs when a logical path starts.
#[doc(hidden)]
pub struct StartLocalConnectionIds<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::LogicalPath<T, P>>> for StartLocalConnectionIds<T, P>
where
    T: Choices,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + ParameterPosition<Part, ActiveConnectionIdLimitOffset>
        + 'static,
    TransportParameterSlots<P>:
        Lookup<Option<ActiveConnectionIdLimit>, ActiveConnectionIdLimitSlot<P>> + 'static,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Mut<ConnectionIdsOf<T>>,
                Mut<LocalConnectionIdIssuer<<T as StateMakerChoices>::ConnectionIdIssuer>>,
                Ref<PeerTransportParameters<TransportParameterSlots<P>>>,
                Ref<HandshakeConfirmation>,
            ],
            Fire<ConnectionIdDeadlinesChanged>,
            Fire<LocalConnectionIdsChanged>,
        ],
    >;

    fn run<I: Pos>(update: View<'_, Self::Needs, I>, _: ()) {
        refresh::<T, P, I>(update, false);
    }
}

fn refresh<T, P, I>(update: View<'_, Update<T, P>, I>, rejected: bool)
where
    T: Choices,
    P: ParametersOf<TransportParameterSpace>
        + ParameterPosition<Part, ActiveConnectionIdLimitOffset>
        + 'static,
    TransportParameterSlots<P>:
        Lookup<Option<ActiveConnectionIdLimit>, ActiveConnectionIdLimitSlot<P>> + 'static,
    I: Pos,
{
    let (changed, deadlines) = update.next(|list_pat![ids, issuer, peer, confirmed]| {
        let limit_of = |slots: &TransportParameterSlots<P>| {
            u64::from(
                Lookup::<_, ActiveConnectionIdLimitSlot<P>>::get(slots)
                    .unwrap_or_default()
                    .get(),
            )
        };
        // Rejection returns early frame feedback before the received parameters
        // become known. Use those received values when withdrawing early CIDs.
        let known = if rejected {
            peer.remembered_and_received()
                .map(|(_, received)| received)
                .or(peer.known())
        } else {
            peer.known()
        };
        let mut changed = false;
        if ids.peer_limit_told != PeerLimitTold::Known {
            if let Some(slots) = known {
                let withdraw = rejected && ids.peer_limit_told == PeerLimitTold::Remembered;
                ids.peer_limit_told = PeerLimitTold::Known;
                let limit = limit_of(slots);
                changed = if withdraw {
                    LocalConnectionIdStrategy::<
                        LinkIdOf<T>,
                        InstantOf<T>,
                        LocalConnectionIdRegistrationOf<T>,
                    >::on_zero_rtt_rejected(
                        &mut ids.local_strategy, issuer.issuer_mut(), limit
                    )
                } else {
                    LocalConnectionIdStrategy::<
                        LinkIdOf<T>,
                        InstantOf<T>,
                        LocalConnectionIdRegistrationOf<T>,
                    >::on_issuable(
                        &mut ids.local_strategy, issuer.issuer_mut(), limit
                    )
                };
            } else if ids.peer_limit_told == PeerLimitTold::NotYet
                && let Some(slots) = peer.slots()
            {
                ids.peer_limit_told = PeerLimitTold::Remembered;
                changed = LocalConnectionIdStrategy::<
                    LinkIdOf<T>,
                    InstantOf<T>,
                    LocalConnectionIdRegistrationOf<T>,
                >::on_issuable(
                    &mut ids.local_strategy,
                    issuer.issuer_mut(),
                    limit_of(slots),
                );
            }
        }
        if !ids.confirmation_told && *confirmed == HandshakeConfirmation::Confirmed {
            ids.confirmation_told = true;
            changed |= LocalConnectionIdStrategy::<
                LinkIdOf<T>,
                InstantOf<T>,
                LocalConnectionIdRegistrationOf<T>,
            >::on_handshake_confirmed(
                &mut ids.local_strategy, issuer.issuer_mut()
            );
        }
        changed
    });
    let (_, local) = deadlines.next(|mut firing| firing.fire(()));
    if changed {
        local.next(|mut firing| firing.fire(()));
    }
}
