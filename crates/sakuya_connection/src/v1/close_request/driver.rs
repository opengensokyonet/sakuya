//! The application's close request and whether the link accepted a datagram.

use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Pos, View},
};
use nitori_hetero::list::List0;

use crate::{
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{Choices, DriverConnectionArgs, Part, common_choices::ApplicationErrorOf},
};

use super::{CloseRequestCell, DatagramAcceptance};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct CloseRequestCell;
    #[derive(nitori_driver::id::Numbered)]
    pub struct DatagramAcceptance;
}

impl<A> Numbered for CloseRequestCell<A> {
    type Number = <number::CloseRequestCell as Numbered>::Number;
}

impl Numbered for DatagramAcceptance {
    type Number = <number::DatagramAcceptance as Numbered>::Number;
}

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for CloseRequestCell<ApplicationErrorOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        args: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        args.common.close_request.clone()
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for CloseRequestCell<ApplicationErrorOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>> for DatagramAcceptance
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self::NoneAccepted
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>> for DatagramAcceptance
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
