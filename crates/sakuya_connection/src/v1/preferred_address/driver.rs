//! Migrate the client after handshake confirmation.

use core::{
    future::{Future, poll_fn},
    marker::PhantomData,
    pin::pin,
    task::{Poll, Waker},
};

use frunk_core::{HList, hlist::HNil, hlist_pat, indices::There};
use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, LoanHost, LoanNeeds},
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{
        At, Cap, Clock, Members, Mut, OneAtATime, OwnKey, Plus, Pos, Ref, Requests, Under, View,
    },
    react::{NodeStarted, Reaction},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_link::Link;
use sakuya_wire::parts::Selector;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    connection_id::{DestinationConnectionIdStrategy, NewConnectionId},
    error::ConnectionErrorsOf,
    kind::{self, ConnectionPriority, ConnectionRequest, LinkPathStart},
    part::{DriverPart, FirstParameterPosition},
    role::LinkPathRole,
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, DriverConnectionArgs, EventsOf, MigrationPolicyOf, Part, Side,
        close::CloseReasonRecord,
        common_choices::{CommonSide, V1Choices},
        component_events::{
            CloseReasonWritten, DestinationConnectionIdsChanged, HandshakeConfirmed,
            PeerTransportParametersKnown,
        },
        confirmation::HandshakeConfirmation,
        connection_ids::{
            ConnectionIdsOf, ResetTokenRegistrarOf, timer::ConnectionIdDeadlinesChanged,
        },
        events::{ConnectionEventSink, ConnectionEvents},
        link::LinkClone,
        link_connector::{LinkConnector, OwnLinkConnector},
        migration::{
            MigrationPolicy, PreferredAddressContext, SwitchRecovery,
            rules::{ConnectionMigrationOf, LinkPathMigrationOf},
        },
        parameters::PeerTransportParameters,
        spaces::driver::PacketNumbers,
    },
};

use sakuya_wire_v1::{
    connection_id::ConnectionId,
    parameters::ParametersOf,
    role::Role,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace, preferred_address::PreferredAddress,
        stateless_reset_token::StatelessResetToken,
    },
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

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::LogicalPath<T, P>> for Migration<T>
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
        _: View<'_, HNil, I>,
    ) -> Self {
        Self(MigrationState::Idle)
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::LogicalPath<T, P>> for Migration<T>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

/// Poll pending preferred address migration after confirmation or closure.
pub struct WakePreferredAddressMigration<T>(PhantomData<fn() -> T>);

macro_rules! wake_on {
    ($point:ty) => {
        impl<T: Choices> Reaction<$point> for WakePreferredAddressMigration<T> {
            type Needs = Under<HandshakeConfirmation, Mut<Migration<T>>>;

            fn run<I: Pos>(mut paths: View<'_, Self::Needs, I>, _: ()) {
                for (_, state) in paths.iter_mut() {
                    if let MigrationState::Waiting(waker) = &state.0 {
                        waker.wake_by_ref();
                        state.0 = MigrationState::Idle;
                    }
                }
            }
        }
    };
}

wake_on!(HandshakeConfirmed);
wake_on!(CloseReasonWritten);

/// Register the switch before any receive or send call can use the candidate.
pub struct AwaitPreferredAddressValidation<T, P>(PhantomData<fn() -> (T, P)>);

impl<T: Choices, P: LogicalPathKeys + 'static> Reaction<NodeStarted<kind::LinkPath<T, P>>>
    for AwaitPreferredAddressValidation<T, P>
{
    type Needs = HList![
        Mut<Migration<T>>,
        OwnKey<LinkIdOf<T>>,
        Mut<LinkPathMigrationOf<T>>,
    ];

    fn run<I: Pos>(hlist_pat![preferred, link, migration]: View<'_, Self::Needs, I>, _: ()) {
        if matches!(&preferred.0, MigrationState::StartingLink(expected) if expected == &link) {
            migration.await_validation(SwitchRecovery::New);
            preferred.0 = MigrationState::Idle;
        }
    }
}

type Root<T, P> = kind::Connection<T, P>;
type Own<T> = <<T as V1Choices>::Side as Side>::Own;
type Closing<T, P> = Ref<CloseReasonRecord<CloseCauseOf<T, P>>>;
type State<T> = Mut<Migration<T>>;
type Wait<T, P> = HList![Closing<T, P>, State<T>];
type Peer<P> = Ref<PeerTransportParameters<TransportParameterSlots<P>>>;
type Paths<T> = Under<PacketNumbers, HList![OwnKey<LinkIdOf<T>>, Ref<LinkPathRole<InstantOf<T>>>]>;
type Links<T> = Under<
    HandshakeConfirmation,
    HList![
        OwnKey<LinkIdOf<T>>,
        Ref<LinkClone<<T as ConnectionChoices>::Link>>
    ],
>;
type Offer<T, P> = HList![
    Wait<T, P>,
    Ref<HandshakeConfirmation>,
    Ref<ConnectionIdsOf<T>>,
    Peer<P>,
    Ref<Own<T>>
];
type Connect<T> = HList![
    Paths<T>,
    Links<T>,
    Ref<Own<T>>,
    Mut<ConnectionMigrationOf<T>>
];
type Report<T, P> = HList![
    Clock<<T as ConnectionChoices>::Clock>,
    Mut<ConnectionEventSink<EventsOf<T, P>>>
];
type AddCandidate<T, P> = HList![
    OwnKey<PathKey<P>>,
    Paths<T>,
    Requests<NodeRequest<Root<T, P>, Root<T, P>>>,
    State<T>
];
type Needs<T, P> =
    Plus<HList![Wait<T, P>, Offer<T, P>, Connect<T>, Report<T, P>, AddCandidate<T, P>]>;

// preferred_address is the fourteenth slot in the v1 part.
type Next2<I> = There<There<I>>;
type Next4<I> = Next2<Next2<I>>;
type Next8<I> = Next4<Next4<I>>;
type PreferredAddressSlot<P> = There<Next4<Next8<<P as FirstParameterPosition<Part>>::Index>>>;
type HandshakeResetTokenSlot<P> = Next2<<P as FirstParameterPosition<Part>>::Index>;

type Ids<T> = Mut<ConnectionIdsOf<T>>;
type LearnId<T> = Plus<
    HList![
        Ids<T>,
        Cap<ConnectionIdDeadlinesChanged>,
        Cap<DestinationConnectionIdsChanged>
    ],
>;

/// Give the destination ID strategy the ID carried by the preferred address.
pub struct LearnPreferredAddressId<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P> Reaction<PeerTransportParametersKnown> for LearnPreferredAddressId<T, P>
where
    T: Choices,
    P: ParametersOf<TransportParameterSpace> + FirstParameterPosition<Part> + 'static,
    TransportParameterSlots<P>: Selector<Option<PreferredAddress>, PreferredAddressSlot<P>>
        + Selector<Option<StatelessResetToken>, HandshakeResetTokenSlot<P>>
        + 'static,
{
    type Needs = HList![
        Peer<P>,
        Under<HandshakeConfirmation, OneAtATime<At<PacketNumbers, LearnId<T>>>>,
    ];

    fn run<I: Pos>(hlist_pat![peer, mut paths]: View<'_, Self::Needs, I>, _: ()) {
        if <T::Side as CommonSide>::ROLE != Role::Client {
            return;
        }
        let Some(slots) = peer.known() else { return };
        let Some(preferred) = *Selector::<_, PreferredAddressSlot<P>>::get(slots) else {
            return;
        };
        let handshake_token = *Selector::<_, HandshakeResetTokenSlot<P>>::get(slots);
        let issued = NewConnectionId::preferred_address(
            preferred.connection_id,
            preferred.stateless_reset_token,
        );
        paths.for_each_mut(|_, mut needs| {
            type Strategy<T> = crate::v1::DestinationConnectionIdsOf<T>;
            let destination = needs.take::<Ids<T>, _>().destination_mut();
            // Teach the strategy the handshake token first so it can detect
            // a preferred-address ID that reuses it.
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
            needs
                .take::<Cap<ConnectionIdDeadlinesChanged>, _>()
                .fire(());
            // A rejected ID in the preferred address parameter is ignored.
            if token_changed || id_changed.unwrap_or(false) {
                needs
                    .take::<Cap<DestinationConnectionIdsChanged>, _>()
                    .fire(());
            }
        });
    }
}

/// The preferred-address call at a logical path.
pub struct PreferredAddressMigrationCall<T, P>(PhantomData<fn() -> (T, P)>);

impl<Q, T, P> CallKind<Q, kind::LogicalPath<T, P>> for PreferredAddressMigrationCall<T, P>
where
    Q: Composition<Priority = ConnectionPriority>,
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf
        + LogicalPathKeys
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + FirstParameterPosition<Part>
        + 'static,
    TransportParameterSlots<P>:
        Selector<Option<PreferredAddress>, PreferredAddressSlot<P>> + 'static,
    Own<T>: OwnLinkConnector<T::Link>,
    MigrationPolicyOf<T>:
        MigrationPolicy<<T::Link as Link>::Local, <T::Link as Link>::Peer, InstantOf<T>>,
    EventsOf<T, P>: 'static,
{
    type Needs = Needs<T, P>;
    type Op = MigrateToPreferredAddress<T, P>;

    fn start(_: &mut ()) -> Self::Op {
        MigrateToPreferredAddress::new()
    }
}

/// Try the peer's preferred address once the client confirms the handshake.
#[call]
pub async fn migrate_to_preferred_address<T, P, W>(host: &mut impl LentAccess<Family = W>)
where
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf
        + LogicalPathKeys
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + FirstParameterPosition<Part>
        + 'static,
    TransportParameterSlots<P>:
        Selector<Option<PreferredAddress>, PreferredAddressSlot<P>> + 'static,
    Own<T>: OwnLinkConnector<T::Link>,
    MigrationPolicyOf<T>:
        MigrationPolicy<<T::Link as Link>::Local, <T::Link as Link>::Peer, InstantOf<T>>,
    EventsOf<T, P>: 'static,
    W: CallFamily<
            C = PreferredAddressMigrationCall<T, P>,
            K = kind::LogicalPath<T, P>,
            Q: Composition<Priority = ConnectionPriority>,
        >,
{
    if <T::Side as CommonSide>::ROLE != Role::Client {
        return;
    }
    host.with(|mut view| view.set_wake_priority(ConnectionPriority::Normal));
    let offered =
        poll_fn(|cx| {
            host.with(|mut view| {
                let hlist_pat![hlist_pat![closing, state], confirmed, ids, peer, own] =
                    view.needs().take::<Offer<T, P>, _>();
                if closing.is_written() {
                    state.0 = MigrationState::Idle;
                    return Poll::Ready(None);
                }
                if *confirmed != HandshakeConfirmation::Confirmed {
                    state.0 = MigrationState::Waiting(cx.waker().clone());
                    return Poll::Pending;
                }
                state.0 = MigrationState::Idle;
                let offered = peer
                    .known()
                    .and_then(|slots| *Selector::<_, PreferredAddressSlot<P>>::get(slots))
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
        let hlist_pat![paths, links, own, migration] = view.needs().take::<Connect<T>, _>();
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
        let (_, hlist_pat![active, _]) = paths
            .iter()
            .find(|(_, hlist_pat![_, role])| **role == LinkPathRole::Active)?;
        let (_, hlist_pat![_, beside]) =
            links.iter().find(|(_, hlist_pat![id, _])| id == active)?;
        Some((
            address,
            own.link_connector()?.connect_beside(&beside.0, address),
        ))
    }) {
        let mut connect = pin!(connect);
        let result = poll_fn(|cx| {
            let closed = host.with(|mut view| {
                let hlist_pat![closing, state] = view.needs().take::<Wait<T, P>, _>();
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
                    let hlist_pat![_, state] = view.needs().take::<Wait<T, P>, _>();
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
                    let hlist_pat![path, paths, requests, state] =
                        view.needs().take::<AddCandidate<T, P>, _>();
                    let id = link.id().clone();
                    if paths.iter().any(|(_, hlist_pat![over, _])| over == &id) {
                        return;
                    }
                    state.0 = MigrationState::StartingLink(id.clone());
                    requests.push(NodeRequest::new(
                        KeyAddress::here(),
                        ConnectionRequest::AddLinkPath {
                            path,
                            link: id,
                            start: LinkPathStart {
                                link: Some(link),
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
                        let hlist_pat![clock, events] = view.needs().take::<Report<T, P>, _>();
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
