//! The reason recorded by the connection driver.

use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Pos, View},
    react::ReactionPoint,
};
use nitori_hetero::list::List0;

use crate::{
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{Choices, DriverConnectionArgs, Part, component_events::CloseReasonWritten},
};

use super::CloseReasonRecord;

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct CloseReasonRecord;

    #[derive(nitori_driver::id::Numbered)]
    pub struct CloseReasonWritten;
}

impl<C> Numbered for CloseReasonRecord<C> {
    type Number = <number::CloseReasonRecord as Numbered>::Number;
}

impl Numbered for CloseReasonWritten {
    type Number = <number::CloseReasonWritten as Numbered>::Number;
}

impl ReactionPoint for CloseReasonWritten {
    type Payload<'a> = ();
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, C, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for CloseReasonRecord<C>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    C: 'static,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self::new()
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, C, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for CloseReasonRecord<C>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    C: 'static,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
