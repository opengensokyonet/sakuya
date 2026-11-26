//! Keep and release the driver's connection exporter.

use core::marker::PhantomData;

use frunk_core::{HList, hlist::HNil, hlist_pat};
use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Mut, Pos, View},
    react::Reaction,
};

use crate::{
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{Choices, DriverConnectionArgs, Part, component_events::CloseReasonWritten},
};

use super::ConnectionExporter;

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct ConnectionExporter;
}

impl<X> Numbered for ConnectionExporter<X> {
    type Number = <number::ConnectionExporter as Numbered>::Number;
}

impl<T, P, L, X> Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>> for ConnectionExporter<X>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    X: 'static,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, HNil, I>,
    ) -> Self {
        Self::NotYet
    }
}

impl<T, P, L, X> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for ConnectionExporter<X>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    X: 'static,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

pub struct ReleaseExporter<X>(PhantomData<fn() -> X>);

impl<X: 'static> Reaction<CloseReasonWritten> for ReleaseExporter<X> {
    type Needs = HList![Mut<ConnectionExporter<X>>];

    fn run<I: Pos>(hlist_pat![exporter]: View<'_, Self::Needs, I>, _: ()) {
        *exporter = ConnectionExporter::Released;
    }
}
