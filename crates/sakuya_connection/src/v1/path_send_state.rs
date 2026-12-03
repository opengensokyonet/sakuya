//! Build the passive state read by link-path frame sources and dispatch.

use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Pos, View},
    react::ReactionPoint,
};
use nitori_hetero::list::List0;

use crate::{kind, part::DriverPart, share::LogicalPathKeys};

use super::{
    Choices, DriverConnectionArgs, Part, component_events::PathResponsePendingChanged,
    connection_ids::LocalConnectionIdUsedByPeer, path_response::PendingPathResponse,
    pmtu_probe::PendingPmtuProbe,
};

mod number {
    use nitori_driver::id::Numbered;

    #[derive(Numbered)]
    pub struct PendingPathResponse;
    #[derive(Numbered)]
    pub struct PathResponsePendingChanged;
    #[derive(Numbered)]
    pub struct PendingPmtuProbe;
    #[derive(Numbered)]
    pub struct LocalConnectionIdUsedByPeer;
}

impl Numbered for PathResponsePendingChanged {
    type Number = <number::PathResponsePendingChanged as Numbered>::Number;
}

impl ReactionPoint for PathResponsePendingChanged {
    type Payload<'a> = ();
}

macro_rules! passive_link_path_state {
    ($state:ident) => {
        impl Numbered for $state {
            type Number = <number::$state as Numbered>::Number;
        }

        #[nitori_driver::export_needs(export)]
        impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::LinkPath<T, P>>
            for $state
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
            for $state
        where
            T: Choices,
            P: LogicalPathKeys + 'static,
            L: PartList<L>,
            DriverPart<Part, T, P, Layout>:
                nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
        {
        }
    };
}

passive_link_path_state!(PendingPathResponse);
passive_link_path_state!(PendingPmtuProbe);
passive_link_path_state!(LocalConnectionIdUsedByPeer);
