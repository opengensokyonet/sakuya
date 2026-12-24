//! Keep the migration state in step with the lifetime of a link path.

use core::marker::PhantomData;

use nitori_driver::{
    component::{ArgsOf, Build, Component, EndCause, PartList},
    id::Numbered,
    need::{Clock, Members, Mut, OwnKey, Pos, Ref, Under, View},
    react::{NodeStarted, Reaction},
};
use nitori_hetero::list::List0;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    kind::{self, PathEntryKey},
    part::DriverPart,
    role::ActiveLinkPath,
    share::LogicalPathKeys,
    v1::{
        Choices, DriverConnectionArgs, Part, common_choices::CommonSide,
        preferred_address::driver::MigrationObservers,
    },
};
use sakuya_wire_v1::role::Role;

use super::{
    AwaitingValidation, LinkPathMigration,
    rules::{ConnectionMigrationOf, LinkPathMigrationOf},
};

mod opened {
    use super::*;
    use sakuya_link::Link;

    use crate::{send_strategy::LinkPathRoleKind, v1::MigrationPolicyOf};

    /// The path columns used to check an authenticated packet's address.
    #[doc(hidden)]
    pub struct ArrivalPath<'a, T: Choices> {
        pub link: &'a LinkIdOf<T>,
        pub role: LinkPathRoleKind,
        pub migration: &'a mut LinkPathMigrationOf<T>,
    }

    #[doc(hidden)]
    pub fn note_address_arrival<T: Choices>(path: &mut LinkPathMigrationOf<T>, number: u64) {
        path.received(number);
    }

    #[doc(hidden)]
    pub fn check_current_address<T: Choices>(
        migration: &mut ConnectionMigrationOf<T>,
        link: &LinkIdOf<T>,
        number: u64,
    ) -> Option<bool> {
        migration.packet_on_current_or_answered_local(link, number)
    }

    #[doc(hidden)]
    pub fn check_old_address<T: Choices>(
        migration: &mut ConnectionMigrationOf<T>,
        link: &LinkIdOf<T>,
        number: u64,
        built: bool,
        largest: Option<u64>,
    ) -> bool
    where
        MigrationPolicyOf<T>: super::super::MigrationPolicy<
                <T::Link as Link>::Local,
                <T::Link as Link>::Peer,
                InstantOf<T>,
            >,
    {
        migration.opened_on_old_local::<InstantOf<T>>(link, number, built, largest)
    }

    /// Update the arrival path's packet number and apply the old-address policy.
    pub fn check_address<T: Choices>(
        migration: &mut ConnectionMigrationOf<T>,
        paths: &mut [ArrivalPath<'_, T>],
        link: &LinkIdOf<T>,
        number: u64,
    ) -> bool
    where
        MigrationPolicyOf<T>: super::super::MigrationPolicy<
                <T::Link as Link>::Local,
                <T::Link as Link>::Peer,
                InstantOf<T>,
            >,
    {
        let built = if let Some(path) = paths.iter_mut().find(|path| path.link == link) {
            note_address_arrival::<T>(path.migration, number);
            true
        } else {
            false
        };
        if let Some(allowed) = check_current_address::<T>(migration, link, number) {
            return allowed;
        }
        let largest = paths
            .iter()
            .find(|path| path.role == LinkPathRoleKind::Active)
            .and_then(|path| path.migration.largest_received());
        check_old_address::<T>(migration, link, number, built, largest)
    }
}

pub use opened::{
    ArrivalPath, check_address, check_current_address, check_old_address, note_address_arrival,
};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct LinkPathMigration;
}

impl<Lo, Pe, I> Numbered for LinkPathMigration<Lo, Pe, I> {
    type Number = <number::LinkPathMigration as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::LinkPath<T, P>>
    for LinkPathMigrationOf<T>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        start: &mut kind::LinkPathBuildStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self {
            awaiting: start
                .initial
                .role
                .activates_on_validation()
                .then_some(AwaitingValidation::AutoActivate { epoch: None }),
            peer_address_may_change: start.initial.peer_address_may_change,
            ..Self::default()
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LinkPath<T, P>>
    for LinkPathMigrationOf<T>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    // The migration state and active link live on the send side.
    type Needs = ::nitori_driver::nitori_hetero::List![
        Under<
            PathEntryKey<P>,
            ::nitori_driver::nitori_hetero::List![
                Mut<ConnectionMigrationOf<T>>,
                Ref<ActiveLinkPath<LinkIdOf<T>>>,
            ],
        >,
        OwnKey<LinkIdOf<T>>,
    ];

    fn end<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![mut sides, link]: View<'_, Self::Needs, I>,
        _: EndCause<'_, ()>,
    ) {
        // An abandoned path's migration state ended with its send side.
        if let Some((_, ::nitori_driver::nitori_hetero::list_pat![migration, active])) =
            sides.iter_mut().next()
        {
            if active.link().is_none() || active.is_active(&link) {
                migration.set_active_validated(false);
            }
            migration.link_path_ended(&link);
        }
    }
}

/// Record when the link path entered its initial role so migration can
/// account for how long it has held that role, give the logical path's
/// migration state what the request for its first link path said of
/// following the peer to a new address (only a client follows it so), and
/// note the handshake's link.
pub struct NoteLinkPathStarted<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T: Choices<Clock: 'static>, P: ConnectionErrorsOf + LogicalPathKeys + 'static>
    Reaction<NodeStarted<kind::LinkPath<T, P>>> for NoteLinkPathStarted<T, P>
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        OwnKey<LinkIdOf<T>>,
        Mut<LinkPathMigrationOf<T>>,
        Clock<<T as ConnectionChoices>::Clock>,
        // The migration state and active link live on the send side.
        Under<
            PathEntryKey<P>,
            ::nitori_driver::nitori_hetero::List![
                Mut<ConnectionMigrationOf<T>>,
                Ref<ActiveLinkPath<LinkIdOf<T>>>,
            ],
        >,
        Mut<MigrationObservers<T, P>>,
    ];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![link, migration, clock, mut sides, observers]: View<
            '_,
            Self::Needs,
            I,
        >,
        _: (),
    ) {
        observers.note_link(&link);
        migration.started(clock.now());
        let follows =
            <T::Side as CommonSide>::ROLE == Role::Client && migration.peer_address_may_change();
        // An abandoned path has no send side, and takes no link paths.
        if let Some((_, ::nitori_driver::nitori_hetero::list_pat![path, active])) =
            sides.iter_mut().next()
        {
            path.link_path_started(follows);
            if active.is_active(&link) {
                path.note_active();
            }
            if migration.is_auto_activate() {
                let has_validated_active =
                    path.is_active_path_validated() && active.link().is_some();
                let epoch = path.assign_auto_activate_epoch(has_validated_active);
                migration.set_auto_activate_epoch(epoch);
            }
        }
    }
}
