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
