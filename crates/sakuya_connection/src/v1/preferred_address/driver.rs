//! Migrate the client after handshake confirmation.

use core::{
    future::{Future, poll_fn},
    marker::PhantomData,
    pin::pin,
    task::{Poll, Waker},
};

use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, Declared, LoanHost, LoanNeeds},
    component::{ArgsOf, Build, Component, PartList},
    driver::{ScopedNeed, ScopedOperation},
    id::Numbered,
    need::{LentClock, Mut, OwnKey, Pos, RequestBox, View},
    react::{NodeStarted, Reaction},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_hetero::list::List0;
use sakuya_link::Link;
use sakuya_wire::parts::{List, Lookup};

use crate::{
    clock::{InstantOf, LinkIdOf},
    connection_id::{DestinationConnectionIdStrategy, NewConnectionId},
    error::ConnectionErrorsOf,
    kind::{self, ConnectionPriority, ConnectionRequest, LinkPathStart},
    part::{DriverPart, position::ParameterPosition},
    role::LinkPathRole,
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, DriverConnectionArgs, EventsOf, MigrationPolicyOf, Part, Side,
        close::CloseReasonRecord,
        common_choices::{CommonSide, V1Choices},
        component_events::{CloseReasonWritten, HandshakeConfirmed, PeerTransportParametersKnown},
        confirmation::HandshakeConfirmation,
        connection_ids::{ConnectionIdsOf, ResetTokenRegistrarOf},
        events::{ConnectionEventSink, ConnectionEvents},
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
        _: View<'_, List0, I>,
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

/// The migration states short-borrowed by one root reaction.
#[doc(hidden)]
pub struct PreferredAddressWake<T>(PhantomData<fn() -> T>);

impl<T: Choices> nitori_driver::need::Need for PreferredAddressWake<T> {
    type View<'a, I: Pos> = Vec<&'a mut Migration<T>>;
}

macro_rules! wake_on {
    ($point:ty) => {
        impl<T: Choices> Reaction<$point> for WakePreferredAddressMigration<T> {
            type Needs = PreferredAddressWake<T>;

            fn run<I: Pos>(paths: View<'_, Self::Needs, I>, _: ()) {
                for state in paths {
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

type Root<T, P> = kind::Connection<T, P>;
type Own<T> = <<T as V1Choices>::Side as Side>::Own;

/// The static borrowing plan for preferred-address migration.
#[doc(hidden)]
pub struct PreferredAddressPlan<T, P>(PhantomData<fn() -> (T, P)>);

/// Tree fields used by one step of preferred-address migration.
#[doc(hidden)]
pub struct PreferredAddressLoan<'a, T, P>
where
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf
        + LogicalPathKeys
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
{
    pub closing: &'a CloseReasonRecord<CloseCauseOf<T, P>>,
    pub state: &'a mut Migration<T>,
    pub confirmed: &'a HandshakeConfirmation,
    pub ids: &'a ConnectionIdsOf<T>,
    pub peer: &'a PeerTransportParameters<TransportParameterSlots<P>>,
    pub own: &'a Own<T>,
    pub migration: &'a mut ConnectionMigrationOf<T>,
    pub active_link: Option<&'a LinkClone<T::Link>>,
    pub link_ids: Vec<&'a LinkIdOf<T>>,
    pub path: PathKey<P>,
    pub clock: &'a LentClock<T::Clock>,
    pub events: &'a mut ConnectionEventSink<EventsOf<T, P>>,
    pub requests: RequestBox<'a, NodeRequest<Root<T, P>, Root<T, P>>>,
}

/// Binds preferred-address migration to a connection composition's named fields.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_preferred_address {
    ($composition:ty, $choices:ty, $parts:ty) => {
        impl
            ::nitori_driver::driver::ScopedOperation<
                $composition,
                $crate::kind::LogicalPath<$choices, $parts>,
            > for $crate::v1::PreferredAddressPlan<$choices, $parts>
        {
            type View<'a> = $crate::v1::PreferredAddressLoan<'a, $choices, $parts>;

            fn lend<R>(
                root: ::nitori_driver::call::RootMut<'_, $composition>,
                at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$composition>,
                    $crate::kind::LogicalPath<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$composition>,
                f: impl for<'a> FnOnce(Self::View<'a>) -> R,
            ) -> Option<R> {
                use ::nitori_driver::driver::{
                    child_key_step, kind_operation_context, operation_context,
                };

                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;

                let root = root.into_parts();
                let key = child_key_step::<Root, Path, _>(at.route())?.key;
                let ::nitori_driver::nitori_hetero::list_pat![_, entries, paths] =
                    root.children.into_mut();
                let path = paths.get_key_mut(key)?;
                let ::nitori_driver::nitori_hetero::list_pat![links] = path.children.into_read();
                let active_link = links
                    .iter()
                    .find(|(_, link)| link.data.role == $crate::role::LinkPathRole::Active)
                    .and_then(|(id, _)| entries.find(id))
                    .and_then(|entry| entries.get(entry))
                    .map(|entry| &entry.data.link_clone);
                let context = operation_context::<$composition>(context);
                let root_context = kind_operation_context::<$composition, Root, _>(&context);
                Some(f($crate::v1::PreferredAddressLoan {
                    closing: &root.data.close_reason,
                    state: &mut path.data.preferred_address_migration,
                    confirmed: &root.data.handshake_confirmation,
                    ids: &path.data.connection_ids,
                    peer: &root.data.peer_transport_parameters,
                    own: &root.data.side_state,
                    migration: &mut path.data.migration,
                    active_link,
                    link_ids: links.iter().map(|(id, _)| id).collect(),
                    path: key.clone(),
                    clock: root_context.clock,
                    events: &mut root.data.events,
                    requests: root_context.requests,
                }))
            }
        }
    };
}

// Offsets of these parameters within the v1 part.
type PreferredAddressOffset = List![(), (), (), (), (), (), (), (), (), (), (), (), ()];
type HandshakeResetTokenOffset = List![(), ()];
type PreferredAddressSlot<P> = <P as ParameterPosition<Part, PreferredAddressOffset>>::Index;
type HandshakeResetTokenSlot<P> = <P as ParameterPosition<Part, HandshakeResetTokenOffset>>::Index;

/// The peer parameters and per-path loans that can learn its preferred address.
#[doc(hidden)]
pub trait PreferredAddressLearningPhases<T, P>
where
    T: Choices,
    P: LogicalPathKeys + ParametersOf<TransportParameterSpace>,
{
    fn peer(&mut self) -> &PeerTransportParameters<TransportParameterSlots<P>>;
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
        let Some(slots) = phases.peer().known() else {
            return;
        };
        let Some(preferred) = *Lookup::<_, PreferredAddressSlot<P>>::get(slots) else {
            return;
        };
        let handshake_token = *Lookup::<_, HandshakeResetTokenSlot<P>>::get(slots);
        let issued = NewConnectionId::preferred_address(
            preferred.connection_id,
            preferred.stateless_reset_token,
        );
        for path in phases.paths() {
            let changed = phases
                .ids(&path, |ids| {
                    type Strategy<T> = crate::v1::DestinationConnectionIdsOf<T>;
                    let destination = ids.destination_mut();
                    // Teach the handshake token before checking the preferred address's one.
                    let token_changed = handshake_token.is_some_and(|token| {
                        <Strategy<T> as DestinationConnectionIdStrategy<
                            LinkIdOf<T>,
                            InstantOf<T>,
                            ResetTokenRegistrarOf<T>,
                        >>::on_handshake_reset_token(
                            destination, token.get()
                        )
                    });
                    let id_changed =
                        <Strategy<T> as DestinationConnectionIdStrategy<
                            LinkIdOf<T>,
                            InstantOf<T>,
                            ResetTokenRegistrarOf<T>,
                        >>::on_new_connection_id(destination, issued);
                    // A rejected ID in the preferred address parameter is ignored.
                    token_changed || id_changed.unwrap_or(false)
                })
                .expect("logical paths remain live during their root reaction batch");
            phases.deadlines_changed(&path);
            if changed {
                phases.destination_changed(&path);
            }
        }
    }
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

        impl $crate::v1::operations::PreferredAddressLearningPhases<$choices, $parts>
            for PreferredAddressLearningLoan<'_>
        {
            fn peer(
                &mut self,
            ) -> &$crate::v1::parameters::PeerTransportParameters<
                ::sakuya_wire_v1::transport_parameters::TransportParameterSlots<$parts>,
            > {
                &self.root.data().peer_transport_parameters
            }

            fn paths(&mut self) -> Vec<$crate::share::PathKey<$parts>> {
                use ::nitori_driver::driver::child_storage_ref;
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                child_storage_ref::<Root, Path, _, _>(&self.root)
                    .iter()
                    .map(|(key, _)| key.clone())
                    .collect()
            }

            fn ids<R>(
                &mut self,
                path: &$crate::share::PathKey<$parts>,
                f: impl FnOnce(&mut $crate::v1::connection_ids::ConnectionIdsOf<$choices>) -> R,
            ) -> Option<R> {
                use ::nitori_driver::{driver::OperationView, structure::KeyAddress};
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                // This path key came from the same live root reaction.
                let at = KeyAddress::child::<Path, _>(path.clone());
                let view =
                    <$q as OperationView<Path>>::view(self.root.reborrow(), &at, self.context)?;
                Some(f(view.connection_ids))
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
                .flatten()
                .expect(
                    "paths enumerated by this root reaction must lend their destination notice",
                );
            }
        }
    };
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
        + ParameterPosition<Part, PreferredAddressOffset>
        + 'static,
    TransportParameterSlots<P>: Lookup<Option<PreferredAddress>, PreferredAddressSlot<P>> + 'static,
    Own<T>: OwnLinkConnector<T::Link>,
    MigrationPolicyOf<T>:
        MigrationPolicy<<T::Link as Link>::Local, <T::Link as Link>::Peer, InstantOf<T>>,
    EventsOf<T, P>: 'static,
    PreferredAddressPlan<T, P>: for<'a> ScopedOperation<
            Q,
            kind::LogicalPath<T, P>,
            View<'a> = PreferredAddressLoan<'a, T, P>,
        >,
{
    type Needs = ScopedNeed<Q, kind::LogicalPath<T, P>, PreferredAddressPlan<T, P>>;
    type Plan = Declared<PreferredAddressPlan<T, P>>;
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
        + ParameterPosition<Part, PreferredAddressOffset>
        + 'static,
    TransportParameterSlots<P>: Lookup<Option<PreferredAddress>, PreferredAddressSlot<P>> + 'static,
    Own<T>: OwnLinkConnector<T::Link>,
    MigrationPolicyOf<T>:
        MigrationPolicy<<T::Link as Link>::Local, <T::Link as Link>::Peer, InstantOf<T>>,
    EventsOf<T, P>: 'static,
    PreferredAddressPlan<T, P>: for<'a> ScopedOperation<
            <W as CallFamily>::Q,
            kind::LogicalPath<T, P>,
            View<'a> = PreferredAddressLoan<'a, T, P>,
        >,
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
                let PreferredAddressLoan {
                    closing,
                    state,
                    confirmed,
                    ids,
                    peer,
                    own,
                    ..
                } = view.needs();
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
        let PreferredAddressLoan {
            active_link,
            own,
            migration,
            ..
        } = view.needs();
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
        let beside = active_link.as_ref()?;
        Some((
            address,
            own.link_connector()?.connect_beside(&beside.0, address),
        ))
    }) {
        let mut connect = pin!(connect);
        let result = poll_fn(|cx| {
            let closed = host.with(|mut view| {
                let PreferredAddressLoan { closing, state, .. } = view.needs();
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
                    view.needs().state.0 = MigrationState::Idle;
                });
            }
            result.map(Some)
        })
        .await;
        match result {
            None => return,
            Some(Ok(link)) => {
                host.with(|mut view| {
                    let PreferredAddressLoan {
                        path,
                        link_ids,
                        requests,
                        state,
                        ..
                    } = view.needs();
                    let id = link.id().clone();
                    if link_ids.contains(&&id) {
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
                        let PreferredAddressLoan { clock, events, .. } = view.needs();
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
