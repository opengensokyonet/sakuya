//! Construct the driver state specific to a client or a server.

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
    start::{ConnectionStartOf, FindPartStart, PartStarts, part_start},
    v1::{
        Choices, Client, DriverConnectionArgs, Part, Side,
        component_events::HandshakeDonePendingChanged,
    },
};

use super::{ClientOnlyStart, ClientOnlyState, HandshakeDoneSource};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct ClientOnlyState;
    #[derive(nitori_driver::id::Numbered)]
    pub struct HandshakeDoneSource;
    #[derive(nitori_driver::id::Numbered)]
    pub struct HandshakeDonePendingChanged;
}

impl Numbered for HandshakeDonePendingChanged {
    type Number = <number::HandshakeDonePendingChanged as Numbered>::Number;
}

impl ReactionPoint for HandshakeDonePendingChanged {
    type Payload<'a> = ();
}

impl<Tk, Rp, Lc> Numbered for ClientOnlyState<Tk, Rp, Lc> {
    type Number = <number::ClientOnlyState as Numbered>::Number;
}

impl Numbered for HandshakeDoneSource {
    type Number = <number::HandshakeDoneSource as Numbered>::Number;
}

impl<T, P, L, Tls, Tk, Rp, Lc> Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for ClientOnlyState<Tk, Rp, Lc>
where
    T: Choices<Side = Client<Tls, Tk, Rp, Lc>>,
    Client<Tls, Tk, Rp, Lc>: Side<Start = ClientOnlyStart<Tk, Rp, Lc>>,
    Tk: 'static,
    Rp: 'static,
    Lc: 'static,
    P: LogicalPathKeys + FindPartStart<Part, T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        start: &mut ConnectionStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self::take_start(&mut part_start::<Part, T, P>(start).side)
    }
}

impl<T, P, L, Tk, Rp, Lc> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for ClientOnlyState<Tk, Rp, Lc>
where
    T: Choices,
    Tk: 'static,
    Rp: 'static,
    Lc: 'static,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>> for HandshakeDoneSource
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
        Self::NotDue
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>> for HandshakeDoneSource
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
