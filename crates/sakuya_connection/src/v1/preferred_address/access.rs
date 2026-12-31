//! All checks for one submission run under one root loan. Sequential
//! branches can visit the send side, link entries and link paths without
//! retaining a reference into another branch.

use core::{fmt, net::SocketAddr};

use futures_util::FutureExt;
use nitori_driver::{
    call::{Composition, RootOf},
    driver::{AuthorizedNeed, AuthorizedProof, Lend, Lent, OperateError},
    need::{Cap, Clock, Keyed, Members, Mut, Pos, Ref, Requests, SequentialNeeds, Under},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_hetero::{List, list, list_pat, sum::Sum};
use sakuya_link::Link;
use sakuya_wire::parts::Lookup;
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    parameters::ParametersOf,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace,
        preferred_address::{PreferredAddress, PreferredAddressFamilies},
    },
};

use super::{
    ClientMigration, HandshakeConfirmation, LinkClone,
    driver::{MigrationChanged, MigrationObservers},
    offered_addresses,
    probe::PreferredAddressProbe,
};
use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    connection_driver::{ConnectionComposition, ConnectionDriver},
    connection_id::DestinationConnectionIdStrategy,
    error::ConnectionErrorsOf,
    kind::{self, ConnectionRequest, LinkPathStart},
    part::BaseTransportParameterPosition,
    role::{ActiveLinkPath, LinkPathInitialRole},
    share::{InitialLogicalPathKey, PathKey},
    shared::{ConnectionState, SharedState},
    start::PartStarts,
    v1::{
        Choices, ClientSide, CloseCauseOf, EventsOf,
        application_handles::connection::{ConnectionHandle, ConnectionHandleStateOf},
        close::CloseReasonRecord,
        close_request::DatagramAcceptance,
        connection_ids::{
            LocalHandshakeConnectionId, PathDestinationConnectionIdsOf, ResetTokenRegistrarOf,
        },
        events::{ConnectionEventSink, ConnectionEvents},
        migration::rules::ConnectionMigrationOf,
        parameters::PeerTransportParameters,
        send::PendingProbePings,
    },
};

use crate::{
    SAKUYA_AUTH,
    connection_driver::{Connection, ConnectionEntry},
};
impl<T: Choices, P: ConnectionErrorsOf> nitori_driver::driver::ExternalAuthority
    for MigrationObservers<T, P>
{
    type Authority = crate::SakuyaAuth;
}
impl<E> nitori_driver::driver::ExternalAuthority for ConnectionEventSink<E> {
    type Authority = crate::SakuyaAuth;
}

trait Access {
    type Driver: Composition;
}
trait RootAccess<Q: Composition> {
    fn root<N: AuthorizedNeed, R>(
        &mut self,
        proof: N::Proof,
        read: impl for<'a> FnOnce(Lent<'a, Q, RootOf<Q>, N>) -> R,
    ) -> Result<Option<R>, OperateError>
    where
        Q: Lend<RootOf<Q>, N>;
}
macro_rules! access {
    ($q:ident) => {
        fn root<N: AuthorizedNeed, R>(
            &mut self,
            proof: N::Proof,
            read: impl for<'a> FnOnce(Lent<'a, $q, RootOf<$q>, N>) -> R,
        ) -> Result<Option<R>, OperateError>
        where
            $q: Lend<RootOf<$q>, N>,
        {
            self.lend_authorized::<_, N, _>(&KeyAddress::here(), proof, read)
        }
    };
}
impl<C: ConnectionComposition> Access for Connection<C> {
    type Driver = C::Driver;
}
impl<C: ConnectionComposition<Driver = Q>, Q: Composition> RootAccess<Q> for Connection<C> {
    access!(Q);
}
impl<C: ConnectionComposition> Access for ConnectionEntry<'_, '_, '_, C> {
    type Driver = C::Driver;
}
impl<C: ConnectionComposition<Driver = Q>, Q: Composition> RootAccess<Q>
    for ConnectionEntry<'_, '_, '_, C>
{
    access!(Q);
}
impl<S: ConnectionState> Access for ConnectionDriver<S> {
    type Driver = <S::Composition as ConnectionComposition>::Driver;
}
impl<S: ConnectionState<Composition: ConnectionComposition<Driver = Q>>, Q: Composition>
    RootAccess<Q> for ConnectionDriver<S>
{
    access!(Q);
}
impl<S: SharedState + Clone + ConnectionState> Access for ConnectionHandle<S> {
    type Driver = <S::Composition as ConnectionComposition>::Driver;
}
impl<
    S: SharedState + Clone + ConnectionState<Composition: ConnectionComposition<Driver = Q>>,
    Q: Composition,
> RootAccess<Q> for ConnectionHandle<S>
{
    fn root<N: AuthorizedNeed, R>(
        &mut self,
        proof: N::Proof,
        read: impl for<'a> FnOnce(Lent<'a, Q, RootOf<Q>, N>) -> R,
    ) -> Result<Option<R>, OperateError>
    where
        Q: Lend<RootOf<Q>, N>,
    {
        let checked = AuthorizedProof::<N>::new(proof);
        crate::shared::borrow(&self.connection, |driver| {
            driver.lend_checked(&KeyAddress::here(), checked, read)
        })
    }
}
#[cfg(feature = "test-util")]
impl<Q: Composition> Access for nitori_driver::driver::Driver<Q> {
    type Driver = Q;
}
#[cfg(feature = "test-util")]
impl<Q: Composition> RootAccess<Q> for nitori_driver::driver::Driver<Q> {
    access!(Q);
}
fn authority<T, P>() -> <Needs<T, P> as AuthorizedNeed>::Proof
where
    T: Choices<Clock: 'static>,
    P: crate::share::LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + 'static,
    EventsOf<T, P>: 'static,
    TransportParameterSlots<P>: 'static,
{
    list![
        list![(), (), ()],
        list![(), ()],
        (),
        (),
        (),
        (),
        (),
        list![SAKUYA_AUTH, ()],
        SAKUYA_AUTH,
        list![SAKUYA_AUTH, ()]
    ]
}
fn live<R>(result: Result<Option<R>, OperateError>) -> Result<Option<R>, OperateError> {
    match result {
        Err(OperateError::Ended) => Ok(None),
        result => result,
    }
}

type Slot<P> = <P as BaseTransportParameterPosition<PreferredAddress>>::Index;
type Root<T, P> = kind::Connection<T, P>;
type Needs<T, P> = SequentialNeeds<
    List![
        Under<DatagramAcceptance, List![
            Ref<PathDestinationConnectionIdsOf<T>>,
            Ref<ConnectionMigrationOf<T>>,
            Ref<ActiveLinkPath<LinkIdOf<T>>>,
        ]>,
        List![Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,Ref<crate::protocol::QuicBitState<P>>],
        Under<DatagramAcceptance, Ref<LinkClone<<T as ConnectionChoices>::Link>>>,
        Under<DatagramAcceptance, Ref<PendingProbePings>>,
        Cap<HandshakeConfirmation>,
        Under<DatagramAcceptance, Ref<PeerTransportParameters<TransportParameterSlots<P>>>>,
        Ref<LocalHandshakeConnectionId>,
        List![Mut<MigrationObservers<T, P>>, Ref<ConnectionHandleStateOf<T, P>>],
        Requests<NodeRequest<Root<T, P>, Root<T, P>>>,
        List![Mut<ConnectionEventSink<EventsOf<T, P>>>, Clock<<T as ConnectionChoices>::Clock>],
    ],
>;
type Inner<Q, T, P> = <<Q as Lend<Root<T, P>, Needs<T, P>>>::Position as Pos>::Inner;
type Head<I> = <I as Pos>::Head;
type Tail<I> = <I as Pos>::Tail;

fn offered<P>(slots: &TransportParameterSlots<P>) -> Option<PreferredAddressFamilies>
where
    P: ParametersOf<TransportParameterSpace> + BaseTransportParameterPosition<PreferredAddress>,
    TransportParameterSlots<P>: Lookup<Option<PreferredAddress>, Slot<P>>,
{
    Lookup::<Option<PreferredAddress>, Slot<P>>::get(slots)
        .as_ref()
        .map(|parameter| parameter.addresses)
}

impl<A, Q, T, P> ClientMigration for A
where
    A: Access<Driver = Q> + RootAccess<Q>,
    T: Choices<Side: ClientSide, Clock: 'static>,
    P: ConnectionErrorsOf
        + InitialLogicalPathKey
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + BaseTransportParameterPosition<PreferredAddress>
        + 'static,
    TransportParameterSlots<P>: Lookup<Option<PreferredAddress>, Slot<P>> + 'static,
    <T::Link as Link>::Peer: Sum + 'static,
    EventsOf<T, P>: 'static,
    Q: Composition<Root = Root<T, P>, Clock = T::Clock>
        + Lend<Root<T, P>, Needs<T, P>>
        + Lend<Root<T, P>, Mut<MigrationObservers<T, P>>>,
    Head<Inner<Q, T, P>>: Pos<Shape = Keyed<PathKey<P>>>,
    Head<Tail<Tail<Inner<Q, T, P>>>>: Pos<Shape = Keyed<LinkIdOf<T>>>,
    Head<Tail<Tail<Tail<Inner<Q, T, P>>>>>: Pos<Shape = Keyed<List![PathKey<P>, LinkIdOf<T>]>>,
{
    type Link = T::Link;
    type Error = OperateError;
    type Changed = MigrationChanged;
    type Probe = PreferredAddressProbe<
        LinkIdOf<T>,
        InstantOf<T>,
        CloseCauseOf<T, P>,
        <T::Link as Link>::RecvError,
    >;

    fn pending_preferred_address_probe(&mut self) -> Result<Option<Self::Probe>, OperateError> {
        Ok(live(
            self.root::<Mut<MigrationObservers<T, P>>, _>(SAKUYA_AUTH, |state| {
                state.pending().cloned()
            }),
        )?
        .flatten())
    }

    fn migration_changed(&mut self) -> Result<Self::Changed, OperateError> {
        Ok(
            live(self.root::<Needs<T, P>, _>(authority::<T, P>(), |steps| {
                let (closing, steps) = steps.skip().next(|list_pat![close, _]| close.is_written());
                let steps = steps.skip().skip();
                if closing {
                    return MigrationChanged::ready();
                }
                steps
                    .skip()
                    .skip()
                    .skip()
                    .next(|list_pat![state, handle]| state.subscribe(handle.deferred_wakes().0))
                    .0
            }))?
            .unwrap_or_else(MigrationChanged::ready),
        )
    }

    fn handshake_confirmation(&mut self) -> Result<Option<HandshakeConfirmation>, OperateError> {
        Ok(
            live(self.root::<Needs<T, P>, _>(authority::<T, P>(), |steps| {
                let (closing, steps) = steps.skip().next(|list_pat![close, _]| close.is_written());
                let steps = steps.skip().skip();
                (!closing).then(|| steps.next(|phase| phase).0)
            }))?
            .flatten(),
        )
    }

    fn peer_preferred_address(&mut self) -> Result<Option<PreferredAddressFamilies>, OperateError> {
        Ok(
            live(self.root::<Needs<T, P>, _>(authority::<T, P>(), |steps| {
                let (closing, steps) = steps.skip().next(|list_pat![close, _]| close.is_written());
                let steps = steps.skip().skip();
                let (phase, steps) = steps.next(|phase| phase);
                if closing || phase != HandshakeConfirmation::Confirmed {
                    return None;
                }
                steps
                    .next(|peers| offered::<P>(peers.iter().next()?.1.known()?))
                    .0
            }))?
            .flatten(),
        )
    }

    fn with_initial_link<R>(
        &mut self,
        read: impl FnOnce(&LinkClone<T::Link>) -> R,
    ) -> Result<Option<R>, OperateError> {
        Ok(
            live(self.root::<Needs<T, P>, _>(authority::<T, P>(), |steps| {
                let (active, steps) = steps.next(|sides| {
                    let list_pat![ids, migration, active] = sides.get(&P::initial_key())?;
                    if ids.ends_after_loan() || migration.is_abandoned() || migration.is_opening() {
                        return None;
                    }
                    active.link().cloned()
                });
                let active = active?;
                let (closing, steps) = steps.next(|list_pat![close, _]| close.is_written());
                if closing {
                    return None;
                }
                steps
                    .next(|entries| entries.get(&active).map(|link| read(link)))
                    .0
            }))?
            .flatten(),
        )
    }

    fn can_probe_preferred_address(&mut self, active: &LinkIdOf<T>) -> Result<bool, OperateError> {
        Ok(
            live(self.root::<Needs<T, P>, _>(authority::<T, P>(), |steps| {
                let (current, steps) = steps.next(|sides| {
                    sides
                        .get(&P::initial_key())
                        .is_some_and(|list_pat![ids, migration, path]| {
                            !ids.ends_after_loan()
                                && !migration.is_abandoned()
                                && !migration.is_opening()
                                && path.link() == Some(active)
                        })
                });
                let (closing, steps) = steps.next(|list_pat![close, _]| close.is_written());
                let (present, steps) = steps.next(|entries| entries.get(active).is_some());
                let (phase, steps) = steps.skip().next(|phase| phase);
                let (addresses, steps) =
                    steps.next(|peers| offered::<P>(peers.iter().next()?.1.known()?));
                let (local, steps) = steps.next(|local| local.get());
                current
                    && present
                    && !closing
                    && phase == HandshakeConfirmation::Confirmed
                    && addresses.is_some()
                    && local != ConnectionId::EMPTY
                    && steps.next(|list_pat![state, _]| state.available()).0
            }))?
            .unwrap_or(false),
        )
    }

    fn probe_preferred_address_if_current(
        &mut self,
        expected: Option<&LinkIdOf<T>>,
        link: T::Link,
    ) -> Result<Option<Self::Probe>, OperateError> {
        if link.ended().now_or_never().is_some() {
            return Ok(None);
        }
        let mut candidate = Some(crate::protocol::QuicBitLink::new(link));
        Ok(
            live(self.root::<Needs<T, P>, _>(authority::<T, P>(), |steps| {
                let path = P::initial_key();
                let link = candidate.as_ref().expect("before submission");
                let id = link.link().id();
                let (active, steps) = steps.next(|sides| {
                    let list_pat![ids, migration, active] = sides.get(&path)?;
                    let current = active.link()?;
                    if ids.ends_after_loan()
                        || migration.is_abandoned()
                        || migration.is_opening()
                        || expected.is_some_and(|old| old != current)
                        || id.binding != current.binding
                        || id.local != current.local
                        || id.peer == current.peer
                        || id == current
                    {
                        return None;
                    }
                    // A new address needs an unused peer ID. The sender checks
                    // the strategy's offer again for each datagram.
                    DestinationConnectionIdStrategy::<
                        LinkIdOf<T>,
                        InstantOf<T>,
                        ResetTokenRegistrarOf<T>,
                    >::offer(ids.destination(), id)
                    .any(|cid| !cid.id.is_empty() && cid.sequence != 0)
                    .then(|| current.clone())
                });
                let active = active?;
                let (closing, steps) = steps.next(|list_pat![close, bit]| {
                    close.is_written() || bit.check_capability(link).is_err()
                });
                let (present, steps) = steps.next(|entries| {
                    // LinkId equality compares only identity. An existing entry,
                    // if shared by another path, supplies the actual transport.
                    entries.get(&active).is_some()
                        && entries.get(id).is_none_or(|entry| {
                            let existing = entry.id();
                            existing.binding == id.binding
                                && existing.local == id.local
                                && existing.peer == id.peer
                        })
                });
                let (occupied, steps) =
                    steps.next(|paths| paths.get(&list![path.clone(), id.clone()]).is_some());
                let (phase, steps) = steps.next(|phase| phase);
                let (addresses, steps) =
                    steps.next(|peers| offered::<P>(peers.iter().next()?.1.known()?));
                let (local, steps) = steps.next(|local| local.get());
                if !present
                    || occupied
                    || closing
                    || phase != HandshakeConfirmation::Confirmed
                    || local == ConnectionId::EMPTY
                    || !addresses.is_some_and(|addresses| {
                        offered_addresses(addresses).any(|address| {
                            active
                                .peer
                                .try_inject_same_alternative(address)
                                .is_ok_and(|peer| peer == id.peer)
                        })
                    })
                {
                    return None;
                }
                let (accepted, steps) = steps.next(|list_pat![state, handle]| {
                    state.start(id.clone(), handle.deferred_wakes().0)
                });
                let probe = accepted?;
                let id = id.clone();
                steps.next(|requests| {
                    requests.push(NodeRequest::new(
                        KeyAddress::here(),
                        ConnectionRequest::AddLinkPath {
                            path,
                            link: id,
                            start: LinkPathStart {
                                link: candidate.take().expect("a single submission").commit(),
                                role: LinkPathInitialRole::Candidate {
                                    activate_on_validation: true,
                                },
                                peer_switched_local_id: true,
                                amplification_prepayment: 0,
                                validation: None,
                                peer_address_may_change: false,
                            },
                        },
                    ));
                });
                Some(probe)
            }))?
            .flatten(),
        )
    }

    fn preferred_address_connect_failed(
        &mut self,
        active: &LinkIdOf<T>,
        address: SocketAddr,
        error: &<T::Link as Link>::ConnectBesideError,
    ) -> Result<(), OperateError>
    where
        <T::Link as Link>::ConnectBesideError: fmt::Display,
    {
        if !<EventsOf<T, P> as ConnectionEvents<InstantOf<T>>>::ENABLED {
            return Ok(());
        }
        live(self.root::<Needs<T, P>, _>(authority::<T, P>(), |steps| {
            let (current, steps) = steps.next(|sides| {
                sides
                    .get(&P::initial_key())
                    .is_some_and(|list_pat![ids, migration, path]| {
                        !ids.ends_after_loan()
                            && !migration.is_abandoned()
                            && !migration.is_opening()
                            && path.link() == Some(active)
                    })
            });
            let (closing, steps) = steps.next(|list_pat![close, _]| close.is_written());
            let (reachable, steps) = steps.next(|entries| {
                entries
                    .get(active)
                    .is_some_and(|link| link.id().peer.try_inject_same_alternative(address).is_ok())
            });
            let (phase, steps) = steps.skip().next(|phase| phase);
            let (addresses, steps) =
                steps.next(|peers| offered::<P>(peers.iter().next()?.1.known()?));
            let (local, steps) = steps.next(|local| local.get());
            let (submitted, steps) = steps.next(|list_pat![state, _]| !state.available());
            if current
                && reachable
                && !submitted
                && !closing
                && local != ConnectionId::EMPTY
                && phase == HandshakeConfirmation::Confirmed
                && addresses
                    .is_some_and(|addresses| offered_addresses(addresses).any(|a| a == address))
            {
                steps.skip().next(|list_pat![sink, clock]| {
                    if let Some(events) = sink.active() {
                        events.preferred_address_connect_failed(clock.now(), address, error);
                    }
                });
            }
        }))?;
        Ok(())
    }
}
