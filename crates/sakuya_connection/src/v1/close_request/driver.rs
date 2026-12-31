//! The application's close request and whether the link accepted a datagram.

use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Cap, Mut, Pos, SequentialNeeds, View},
};
use nitori_hetero::{List, list::List0};

use crate::{
    error::ConnectionErrorsOf,
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{Choices, DriverConnectionArgs, Part, close::roles_driver::CloseFromAnyNode},
};

use super::{ApplicationCloseRequest, DatagramAcceptance, begin_closing_in_driver};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct ApplicationCloseRequest;
    #[derive(nitori_driver::id::Numbered)]
    pub struct DatagramAcceptance;
}

impl Numbered for ApplicationCloseRequest {
    type Number = <number::ApplicationCloseRequest as Numbered>::Number;
}

impl Numbered for DatagramAcceptance {
    type Number = <number::DatagramAcceptance as Numbered>::Number;
}

impl nitori_driver::need::AtTarget for DatagramAcceptance {
    type Count = nitori_driver::need::ExactlyOne;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, O> Build<O, L, kind::Connection<T, P>> for DatagramAcceptance
where
    T: crate::clock::ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    O: nitori_driver::component::Part<L>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        _: &O::Args,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self::NoneAccepted
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, O> Component<O, L, kind::Connection<T, P>> for DatagramAcceptance
where
    T: crate::clock::ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    O: nitori_driver::component::Part<L>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for ApplicationCloseRequest
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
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

/// Its wake, once the connection handle marked it: tell the reactions of
/// the reason the handle wrote, and begin closing.
#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for ApplicationCloseRequest
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = SequentialNeeds<List![Mut<Self>, Cap<CloseFromAnyNode<T, P>>]>;

    fn wake<I: Pos>(steps: View<'_, Self::Needs, I>) {
        let (begin, steps) = steps.next(|request| request.take_begin());
        if begin {
            steps.next(|closing| begin_closing_in_driver::<T, P>(closing));
        }
    }
}
