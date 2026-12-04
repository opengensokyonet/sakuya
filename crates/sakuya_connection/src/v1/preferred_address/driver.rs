//! Migrate the client after handshake confirmation.

use core::{
    future::{Future, poll_fn},
    marker::PhantomData,
    pin::pin,
    task::{Poll, Waker},
};

use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, ClockOf, Composition, Declared, LoanHost, LoanNeeds},
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Clock, Members, Mut, OwnKey, Pos, Ref, Requests, Under, View},
    react::{NodeStarted, Point, Reaction},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_hetero::list::{List0, list_pat};
use sakuya_link::Link;
use sakuya_wire::parts::{List, Lookup};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    kind::{self, ConnectionPriority, ConnectionRequest, LinkPathStart},
    part::{DriverPart, position::ParameterPosition},
    role::LinkPathRole,
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, DriverConnectionArgs, EventsOf, MigrationPolicyOf, Part,
        close::CloseReasonRecord,
        common_choices::CommonSide,
        confirmation::HandshakeConfirmation,
        connection_ids::ConnectionIdsOf,
        events::{ConnectionEventSink, ConnectionEvents},
        key_phase::KeyPhaseNumbers,
        link::LinkClone,
        link_connector::{LinkConnector, OwnLinkConnector},
        migration::{
            MigrationPolicy, PreferredAddressContext, SwitchRecovery,
            rules::{ConnectionMigrationOf, LinkPathMigrationOf},
        },
        parameters::PeerTransportParameters,
    },
};

use sakuya_wire_v1::{
    connection_id::ConnectionId,
    parameters::ParametersOf,
    role::Role,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace, preferred_address::PreferredAddress,
    },
};

mod learning;

#[doc(hidden)]
pub use learning::{
    __nitori_Reaction_LearnPeerIdsOnPathStart, __nitori_Reaction_LearnPreferredAddressIdWithNeeds,
    LearnPeerIdsOnPathStart, LearnPreferredAddressIdWithNeeds,
};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct PreferredAddressMigration;
}

/// The wake for the logical path's migration call, or the candidate it requested.
pub struct PreferredAddressMigration<Id>(MigrationState<Id>);

enum MigrationState<Id> {
    Idle,
    Waiting(Waker),
    StartingLink(Id),
}

impl<Id> Numbered for PreferredAddressMigration<Id> {
    type Number = <number::PreferredAddressMigration as Numbered>::Number;
}

type Migration<T> = PreferredAddressMigration<LinkIdOf<T>>;

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for Migration<T>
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
        _: View<'_, List0, I>,
    ) -> Self {
        Self(MigrationState::Idle)
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for Migration<T>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

/// Poll pending preferred address migration after confirmation or closure.
pub struct WakePreferredAddressMigration<T, E>(PhantomData<fn() -> (T, E)>);

#[nitori_driver::export_needs(export)]
impl<T, E> Reaction<E> for WakePreferredAddressMigration<T, E>
where
    T: Choices,
    E: for<'a> Point<Payload<'a> = ()>,
{
    type Needs = Under<HandshakeConfirmation, Mut<PreferredAddressMigration<LinkIdOf<T>>>>;

    fn run<I: Pos>(mut paths: View<'_, Self::Needs, I>, _: ()) {
        for (_, state) in paths.iter_mut() {
            if let MigrationState::Waiting(waker) = &state.0 {
                waker.wake_by_ref();
                state.0 = MigrationState::Idle;
            }
        }
    }
}

/// Register the switch before any receive or send call can use the candidate.
pub struct AwaitPreferredAddressValidation<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T: Choices, P: LogicalPathKeys + 'static> Reaction<NodeStarted<kind::LinkPath<T, P>>>
    for AwaitPreferredAddressValidation<T, P>
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<PreferredAddressMigration<LinkIdOf<T>>>,
        OwnKey<LinkIdOf<T>>,
        Mut<LinkPathMigrationOf<T>>,
    ];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![preferred, link, migration]: View<
            '_,
            Self::Needs,
            I,
        >,
        _: (),
    ) {
        if matches!(&preferred.0, MigrationState::StartingLink(expected) if expected == &link) {
            migration.await_validation(SwitchRecovery::New);
            preferred.0 = MigrationState::Idle;
        }
    }
}

// Offsets of these parameters within the v1 part.
type PreferredAddressOffset = List![(), (), (), (), (), (), (), (), (), (), (), (), ()];
type PreferredAddressSlot<P> = <P as ParameterPosition<Part, PreferredAddressOffset>>::Index;

/// Migrate a logical path using its concrete side state.
#[doc(hidden)]
#[allow(
    clippy::type_complexity,
    reason = "the marker names the components and choices of the declared loan"
)]
pub struct PreferredAddressMigrationWithNeeds<T, P, O>(PhantomData<fn() -> (T, P, O)>);

macro_rules! preferred_address_needs {
    ([$($fields:tt)+]) => {
        type PreferredAddressNeeds<T, P, O, Q> = List![$($fields)+];

        #[nitori_driver::export_needs(export)]
        impl<Q, T, P, O> CallKind<Q, kind::LogicalPath<T, P>> for PreferredAddressMigrationWithNeeds<T, P, O>
        where
            Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
            T: Choices<Clock: 'static>,
            P: ConnectionErrorsOf
                + LogicalPathKeys
                + PartStarts<T, P>
                + ParametersOf<TransportParameterSpace>
                + ParameterPosition<Part, PreferredAddressOffset>
                + 'static,
            TransportParameterSlots<P>: Lookup<Option<PreferredAddress>, PreferredAddressSlot<P>> + 'static,
            O: OwnLinkConnector<T::Link> + 'static,
            MigrationPolicyOf<T>:
                MigrationPolicy<<T::Link as Link>::Local, <T::Link as Link>::Peer, InstantOf<T>>,
            EventsOf<T, P>: 'static,
        {
            type Needs = List![$($fields)+];
            type Plan = Declared<Self>;
            type Op = FollowPreferredAddress<T, P, O>;

            fn start(_: &mut ()) -> Self::Op {
                FollowPreferredAddress::new()
            }
        }
    };
}

preferred_address_needs! { [
        Mut<PreferredAddressMigration<LinkIdOf<T>>>,
        Mut<ConnectionMigrationOf<T>>,
        Ref<ConnectionIdsOf<T>>,
        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
        Ref<HandshakeConfirmation>,
        Ref<PeerTransportParameters<TransportParameterSlots<P>>>,
        Ref<O>,
        Mut<ConnectionEventSink<EventsOf<T, P>>>,
        Clock<ClockOf<Q>>,
        Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
        OwnKey<PathKey<P>>,
        Under<KeyPhaseNumbers, List![OwnKey<LinkIdOf<T>>, Ref<LinkPathRole<InstantOf<T>>>]>,
        Under<HandshakeConfirmation, List![OwnKey<LinkIdOf<T>>, Ref<LinkClone<<T as ConnectionChoices>::Link>>]>,
] }

/// Connect to the preferred address through the concrete client side state.
#[doc(hidden)]
#[call]
pub async fn follow_preferred_address<T, P, O, W>(host: &mut impl LentAccess<Family = W>)
where
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf
        + LogicalPathKeys
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + ParameterPosition<Part, PreferredAddressOffset>
        + 'static,
    TransportParameterSlots<P>: Lookup<Option<PreferredAddress>, PreferredAddressSlot<P>> + 'static,
    O: OwnLinkConnector<T::Link> + 'static,
    MigrationPolicyOf<T>:
        MigrationPolicy<<T::Link as Link>::Local, <T::Link as Link>::Peer, InstantOf<T>>,
    EventsOf<T, P>: 'static,
    W: CallFamily<
            C = PreferredAddressMigrationWithNeeds<T, P, O>,
            K = kind::LogicalPath<T, P>,
            Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
        >,
{
    migrate_to_offered_address::<T, P, O, W>(host).await;
}

async fn migrate_to_offered_address<T, P, O, W>(host: &mut impl LentAccess<Family = W>)
where
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf
        + LogicalPathKeys
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + ParameterPosition<Part, PreferredAddressOffset>
        + 'static,
    TransportParameterSlots<P>: Lookup<Option<PreferredAddress>, PreferredAddressSlot<P>> + 'static,
    O: OwnLinkConnector<T::Link> + 'static,
    MigrationPolicyOf<T>:
        MigrationPolicy<<T::Link as Link>::Local, <T::Link as Link>::Peer, InstantOf<T>>,
    EventsOf<T, P>: 'static,
    W: CallFamily<
            K = kind::LogicalPath<T, P>,
            Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
        >,
    W::C: CallKind<W::Q, W::K, Needs = PreferredAddressNeeds<T, P, O, W::Q>>,
{
    if <T::Side as CommonSide>::ROLE != Role::Client {
        return;
    }
    host.with(|mut view| view.set_wake_priority(ConnectionPriority::Normal));
    let offered =
        poll_fn(|cx| {
            host.with(|mut view| {
                let list_pat![
                    state, _, ids, closing, confirmed, peer, own, _, _, _, _, _, _
                ] = view.needs();
                if closing.is_written() {
                    state.0 = MigrationState::Idle;
                    return Poll::Ready(None);
                }
                if **confirmed != HandshakeConfirmation::Confirmed {
                    state.0 = MigrationState::Waiting(cx.waker().clone());
                    return Poll::Pending;
                }
                state.0 = MigrationState::Idle;
                let offered = peer
                    .known()
                    .and_then(|slots| *Lookup::<_, PreferredAddressSlot<P>>::get(slots))
                    .map(|preferred| preferred.addresses);
                Poll::Ready(offered.filter(|_| {
                    ids.local() != ConnectionId::EMPTY && own.link_connector().is_some()
                }))
            })
        })
        .await;
    let Some(offered) = offered else {
        return;
    };

    let mut failed = Vec::new();
    while let Some((address, connect)) = host.with(|mut view| {
        let list_pat![_, migration, _, _, _, _, own, _, _, _, _, links, entries] = view.needs();
        let address =
            migration
                .policy_mut()
                .choose_preferred_address(&PreferredAddressContext {
                    offered: &offered,
                    failed: &failed,
                })?;
        if failed.contains(&address) {
            return None;
        }
        let active = links
            .iter()
            .find_map(|(_, list_pat![id, role])| (**role == LinkPathRole::Active).then_some(id))?;
        let beside = entries
            .iter()
            .find_map(|(_, list_pat![id, entry])| (id == active).then_some(entry))?;
        Some((
            address,
            own.link_connector()?.connect_beside(&beside.0, address),
        ))
    }) {
        let mut connect = pin!(connect);
        let result = poll_fn(|cx| {
            let closed = host.with(|mut view| {
                let list_pat![state, _, _, closing, _, _, _, _, _, _, _, _, _] = view.needs();
                if closing.is_written() {
                    state.0 = MigrationState::Idle;
                    true
                } else {
                    state.0 = MigrationState::Waiting(cx.waker().clone());
                    false
                }
            });
            if closed {
                return Poll::Ready(None);
            }
            let result = connect.as_mut().poll(cx);
            if result.is_ready() {
                host.with(|mut view| {
                    let list_pat![state, _, _, _, _, _, _, _, _, _, _, _, _] = view.needs();
                    state.0 = MigrationState::Idle;
                });
            }
            result.map(Some)
        })
        .await;
        match result {
            None => return,
            Some(Ok(link)) => {
                host.with(|mut view| {
                    let list_pat![state, _, _, _, _, _, _, _, _, requests, path, links, _] =
                        view.needs();
                    let id = link.id().clone();
                    if links.iter().any(|(_, list_pat![key, _])| key == &id) {
                        return;
                    }
                    state.0 = MigrationState::StartingLink(id.clone());
                    requests.push(NodeRequest::new(
                        KeyAddress::here(),
                        ConnectionRequest::AddLinkPath {
                            path: path.clone(),
                            link: id,
                            start: LinkPathStart {
                                link,
                                role: LinkPathRole::Candidate,
                                // A new server address needs a fresh destination connection ID.
                                peer_switched_local_id: true,
                            },
                        },
                    ));
                });
                return;
            }
            Some(Err(error)) => {
                host.with(|mut view| {
                    if <EventsOf<T, P> as ConnectionEvents<InstantOf<T>>>::ENABLED {
                        let list_pat![_, _, _, _, _, _, _, events, clock, _, _, _, _] =
                            view.needs();
                        if let Some(events) = events.active() {
                            events.preferred_address_connect_failed(clock.now(), address, &error);
                        }
                    }
                });
                failed.push(address);
            }
        }
    }
}
