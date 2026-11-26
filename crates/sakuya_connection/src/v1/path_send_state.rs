//! Build the passive state read by link-path frame sources and dispatch.

use frunk_core::hlist::HNil;
use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Pos, View},
};

use crate::{clock::InstantOf, kind, part::DriverPart, share::LogicalPathKeys};

use super::{
    Choices, DriverConnectionArgs, Part, connection_ids::LocalConnectionIdUsedByPeer,
    path_response::PendingPathResponse, pmtu_probe::PendingPmtuProbe,
};

mod number {
    use nitori_driver::id::Numbered;

    #[derive(Numbered)]
    pub struct PendingPathResponse;
    #[derive(Numbered)]
    pub struct PendingPmtuProbe;
    #[derive(Numbered)]
    pub struct LocalConnectionIdUsedByPeer;
}

macro_rules! passive_link_path_state {
    ($state:ident) => {
        impl Numbered for $state {
            type Number = <number::$state as Numbered>::Number;
        }

        impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::LinkPath<T, P>> for $state
        where
            T: Choices,
            P: LogicalPathKeys + 'static,
            L: PartList<L>,
            DriverPart<Part, T, P>:
                nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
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

        impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::LinkPath<T, P>> for $state
        where
            T: Choices,
            P: LogicalPathKeys + 'static,
            L: PartList<L>,
            DriverPart<Part, T, P>:
                nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
        {
        }
    };
}

passive_link_path_state!(PendingPathResponse);
passive_link_path_state!(PendingPmtuProbe);
passive_link_path_state!(LocalConnectionIdUsedByPeer);
