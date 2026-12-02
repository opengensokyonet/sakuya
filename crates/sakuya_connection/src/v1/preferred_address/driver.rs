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
    driver::{ScopedNeed, ScopedOperation},
    id::Numbered,
    need::{Clock, Members, Mut, OwnKey, Pos, Ref, Requests, Under, View},
    react::{NodeStarted, Reaction},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_hetero::list::{List0, list_pat};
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

/// Binds the needs of preferred-address operations to the connection tree.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_preferred_address {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_preferred_address!(@tree $q, $choices, $parts;
            [$crate::v1::PreferredAddressPlan<Choices, Protocol>] on Path: [List![
                Mut<PreferredAddressMigration<LinkIdOf<Choices>>>,
                Mut<ConnectionMigrationOf<Choices>>,
                Ref<ConnectionIdsOf<Choices>>,
                Ref<CloseReasonRecord<CloseCauseOf<Choices, Protocol>>>,
                Ref<HandshakeConfirmation>,
                Ref<PeerTransportParameters<TransportParameterSlots<Protocol>>>,
                Ref<Own>,
                Mut<ConnectionEventSink<EventsOf<Choices, Protocol>>>,
                Clock<ClockOf<Q>>,
                Requests<NodeRequest<Root, Root>>,
                OwnKey<PathKey<Protocol>>,
                Under<KeyPhaseNumbers, List![OwnKey<LinkIdOf<Choices>>, Ref<LinkPathRole<InstantOf<Choices>>>]>,
                Under<HandshakeConfirmation, List![OwnKey<LinkIdOf<Choices>>, Ref<LinkClone<Transport>>]>
            ]];
        );
    };
    (@tree $q:ty, $choices:ty, $parts:ty; $([$($plan:tt)*] on $kind:ident: [$($needs:tt)*];)+) => {
        #[allow(dead_code, unused_imports, reason = "each loan uses its own fields")]
        const _: () = {
            use ::nitori_driver::{
                call::ClockOf,
                need::{Clock, EachChild, Mut, OwnKey, Ref, Requests, Under},
                nitori_hetero::List,
                request::NodeRequest,
            };
            use ::sakuya_wire_v1::transport_parameters::TransportParameterSlots;
            use $crate::{
                clock::{ConnectionChoices, InstantOf, LinkIdOf},
                role::LinkPathRole,
                share::PathKey,
                v1::{
                    CloseCauseOf, EventsOf, Part, Side,
                    close::CloseReasonRecord,
                    common_choices::V1Choices,
                    confirmation::HandshakeConfirmation,
                    connection_ids::ConnectionIdsOf,
                    events::ConnectionEventSink,
                    key_phase::KeyPhaseNumbers,
                    link::LinkClone,
                    migration::rules::ConnectionMigrationOf,
                    operations::PreferredAddressMigration,
                    parameters::PeerTransportParameters,
                },
            };

            type Q = $q;
            type Choices = $choices;
            type Protocol = $parts;
            type Root = $crate::kind::Connection<Choices, Protocol>;
            type Entry = $crate::kind::LinkEntry<Choices, Protocol>;
            type Path = $crate::kind::LogicalPath<Choices, Protocol>;
            type LinkPath = $crate::kind::LinkPath<Choices, Protocol>;
            type Owner = $crate::part::DriverPart<Part, Choices, Protocol>;
            type Own = <<Choices as V1Choices>::Side as Side>::Own;
            type Transport = <Choices as ConnectionChoices>::Link;

            $(
                ::nitori_driver::__migration_lend! {
                    tree {
                        [$($plan)*] on [$kind] needs [$($needs)*];
                        layout {
                            impl for Q: Root, ClockOf<Q>, $crate::kind::ConnectionPriority;
                            parts [Owner];
                            views {
                                RootView for Root;
                                EntryView for Entry under Root key LinkIdOf<Choices>;
                                PathView for Path under Root key PathKey<Protocol>;
                                LinkView for LinkPath under Path key LinkIdOf<Choices>;
                            }
                        }
                        fields [Owner: [
                            Root: [
                                close_reason: CloseReasonRecord<CloseCauseOf<Choices, Protocol>>,
                                handshake_confirmation: HandshakeConfirmation,
                                peer_transport_parameters: PeerTransportParameters<TransportParameterSlots<Protocol>>,
                                side_state: Own,
                                events: ConnectionEventSink<EventsOf<Choices, Protocol>>,
                            ],
                            Entry: [link_clone: LinkClone<Transport>],
                            Path: [
                                preferred_address_migration: PreferredAddressMigration<LinkIdOf<Choices>>,
                                migration: ConnectionMigrationOf<Choices>,
                                connection_ids: ConnectionIdsOf<Choices>,
                                key_phase_numbers: KeyPhaseNumbers,
                            ],
                            LinkPath: [role: LinkPathRole<InstantOf<Choices>>],
                        ]];
                    }
                }
            )+
        };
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
        let Some((preferred, handshake_token)) = phases.with_peer(|peer| {
            let slots = peer.known()?;
            let preferred = (*Lookup::<_, PreferredAddressSlot<P>>::get(slots))?;
            let handshake_token = *Lookup::<_, HandshakeResetTokenSlot<P>>::get(slots);
            Some((preferred, handshake_token))
        }) else {
            return;
        };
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
                    .flatten()
                    .expect(
                        "paths enumerated by this root reaction must lend their destination notice",
                    );
                }
            }
        };
    };
}

/// The preferred-address call at a logical path.
pub struct PreferredAddressMigrationCall<T, P>(PhantomData<fn() -> (T, P)>);

impl<Q, T, P> CallKind<Q, kind::LogicalPath<T, P>> for PreferredAddressMigrationCall<T, P>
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
    Own<T>: OwnLinkConnector<T::Link>,
    MigrationPolicyOf<T>:
        MigrationPolicy<<T::Link as Link>::Local, <T::Link as Link>::Peer, InstantOf<T>>,
    EventsOf<T, P>: 'static,
{
    type Needs = List![
        Mut<PreferredAddressMigration<LinkIdOf<T>>>,
        Mut<ConnectionMigrationOf<T>>,
        Ref<ConnectionIdsOf<T>>,
        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
        Ref<HandshakeConfirmation>,
        Ref<PeerTransportParameters<TransportParameterSlots<P>>>,
        Ref<<T::Side as Side>::Own>,
        Mut<ConnectionEventSink<EventsOf<T, P>>>,
        Clock<ClockOf<Q>>,
        Requests<NodeRequest<Root<T, P>, Root<T, P>>>,
        OwnKey<PathKey<P>>,
        Under<KeyPhaseNumbers, List![OwnKey<LinkIdOf<T>>, Ref<LinkPathRole<InstantOf<T>>>]>,
        Under<HandshakeConfirmation, List![OwnKey<LinkIdOf<T>>, Ref<LinkClone<T::Link>>]>,
    ];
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
    W: CallFamily<
            C = PreferredAddressMigrationCall<T, P>,
            K = kind::LogicalPath<T, P>,
            Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
        >,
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
