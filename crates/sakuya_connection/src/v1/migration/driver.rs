//! Keep the migration state in step with the lifetime of a link path.

use core::marker::PhantomData;

use frunk_core::{HList, hlist::HNil, hlist_pat};
use nitori_driver::{
    component::{ArgsOf, Build, Component, ComponentView, EndCause, PartList},
    id::Numbered,
    need::{Clock, Mut, OwnKey, Pos, View},
    react::{NodeStarted, Reaction},
};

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

#[cfg(feature = "test-util")]
mod opened {
    use super::*;
    use nitori_driver::need::{Members, Ref, Under};
    use sakuya_link::Link;

    use crate::{
        role::LinkPathRole,
        v1::{MigrationPolicyOf, spaces::driver::PacketNumbers},
    };

    /// State used to check an opened packet's local address on this path.
    pub type CheckAddress<T> = HList![
        Mut<ConnectionMigrationOf<T>>,
        Under<PacketNumbers, HList![
            OwnKey<LinkIdOf<T>>, Ref<LinkPathRole<InstantOf<T>>>, Mut<LinkPathMigrationOf<T>>,
        ]>,
    ];

    /// Update the arrival path's packet number and apply the old-address policy.
    pub fn check_address<T, I: Pos>(
        hlist_pat![migration, mut paths]: View<'_, CheckAddress<T>, I>,
        link: &LinkIdOf<T>,
        number: u64,
    ) -> bool
    where
        T: Choices,
        MigrationPolicyOf<T>: super::super::MigrationPolicy<
                <T::Link as Link>::Local,
                <T::Link as Link>::Peer,
                InstantOf<T>,
            >,
    {
        let built = if let Some((_, hlist_pat![_, _, path])) = paths
            .iter_mut()
            .find(|(_, hlist_pat![over, _, _])| over == link)
        {
            path.received(number);
            true
        } else {
            false
        };
        if let Some(allowed) = migration.packet_on_current_or_answered_local(link, number) {
            return allowed;
        }
        let largest = paths
            .iter()
            .find(|(_, hlist_pat![_, role, _])| **role == LinkPathRole::Active)
            .and_then(|(_, hlist_pat![_, _, path])| path.largest_received());
        migration.opened_on_old_local::<InstantOf<T>>(link, number, built, largest)
    }
}

#[cfg(feature = "test-util")]
pub use opened::{CheckAddress, check_address};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct LinkPathMigration;
}

impl<Lo, Pe, I> Numbered for LinkPathMigration<Lo, Pe, I> {
    type Number = <number::LinkPathMigration as Numbered>::Number;
}

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::LinkPath<T, P>> for LinkPathMigrationOf<T>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut kind::LinkPathStart<T::Link, InstantOf<T>>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, HNil, I>,
    ) -> Self {
        Self::default()
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::LinkPath<T, P>> for LinkPathMigrationOf<T>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = HList![Mut<ConnectionMigrationOf<T>>, OwnKey<LinkIdOf<T>>];

    fn end<I: Pos>(
        hlist_pat![_, migration, link]: ComponentView<'_, Self, Self::Needs, I>,
        _: EndCause<'_, ()>,
    ) {
        migration.link_path_ended(&link);
    }
}

pub struct NoteLinkPathStarted<T, P>(PhantomData<fn() -> (T, P)>);

impl<T: Choices<Clock: 'static>, P: LogicalPathKeys + 'static>
    Reaction<NodeStarted<kind::LinkPath<T, P>>> for NoteLinkPathStarted<T, P>
{
    type Needs = HList![
        Mut<LinkPathMigrationOf<T>>,
        Clock<<T as ConnectionChoices>::Clock>
    ];

    fn run<I: Pos>(hlist_pat![migration, clock]: View<'_, Self::Needs, I>, _: ()) {
        migration.started(clock.now());
    }
}
