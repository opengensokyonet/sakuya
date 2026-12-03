//! Keep the migration state in step with the lifetime of a link path.

use core::marker::PhantomData;

use nitori_driver::{
    component::{ArgsOf, Build, Component, EndCause, PartList},
    id::Numbered,
    need::{Clock, Mut, OwnKey, Pos, View},
    react::{NodeStarted, Reaction},
};
use nitori_hetero::list::List0;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    v1::{Choices, DriverConnectionArgs, Part},
};

use super::{
    LinkPathMigration,
    rules::{ConnectionMigrationOf, LinkPathMigrationOf},
};

mod opened {
    use super::*;
    use sakuya_link::Link;

    use crate::{role::LinkPathRole, v1::MigrationPolicyOf};

    /// The path columns used to check an authenticated packet's address.
    #[doc(hidden)]
    pub struct ArrivalPath<'a, T: Choices> {
        pub link: &'a LinkIdOf<T>,
        pub role: &'a LinkPathRole<InstantOf<T>>,
        pub migration: &'a mut LinkPathMigrationOf<T>,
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
            path.migration.received(number);
            true
        } else {
            false
        };
        if let Some(allowed) = migration.packet_on_current_or_answered_local(link, number) {
            return allowed;
        }
        let largest = paths
            .iter()
            .find(|path| *path.role == LinkPathRole::Active)
            .and_then(|path| path.migration.largest_received());
        migration.opened_on_old_local::<InstantOf<T>>(link, number, built, largest)
    }
}

pub use opened::{ArrivalPath, check_address};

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
        _: &mut kind::LinkPathBuildStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self::default()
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
    type Needs =
        ::nitori_driver::nitori_hetero::List![Mut<ConnectionMigrationOf<T>>, OwnKey<LinkIdOf<T>>];

    fn end<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![migration, link]: View<'_, Self::Needs, I>,
        _: EndCause<'_, ()>,
    ) {
        migration.link_path_ended(&link);
    }
}

/// Record when the link path entered its initial role so migration can
/// account for how long it has held that role.
pub struct NoteLinkPathStarted<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T: Choices<Clock: 'static>, P: LogicalPathKeys + 'static>
    Reaction<NodeStarted<kind::LinkPath<T, P>>> for NoteLinkPathStarted<T, P>
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<LinkPathMigrationOf<T>>,
        Clock<<T as ConnectionChoices>::Clock>
    ];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![migration, clock]: View<'_, Self::Needs, I>,
        _: (),
    ) {
        migration.started(clock.now());
    }
}
