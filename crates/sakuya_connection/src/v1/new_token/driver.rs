//! Construct the side's NEW_TOKEN source.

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
        Choices, DriverConnectionArgs, Part, Server, Side, component_events::NewTokenPendingChanged,
    },
};

use super::{NewTokenSource, NoNewTokens, ServerOnlyStart};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct NewTokenSource;
    #[derive(nitori_driver::id::Numbered)]
    pub struct NoNewTokens;
    #[derive(nitori_driver::id::Numbered)]
    pub struct NewTokenPendingChanged;
}

impl Numbered for NewTokenPendingChanged {
    type Number = <number::NewTokenPendingChanged as Numbered>::Number;
}

impl ReactionPoint for NewTokenPendingChanged {
    type Payload<'a> = ();
}

impl<Ti> Numbered for NewTokenSource<Ti> {
    type Number = <number::NewTokenSource as Numbered>::Number;
}

impl Numbered for NoNewTokens {
    type Number = <number::NoNewTokens as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Tls, Ti, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for NewTokenSource<Ti>
where
    T: Choices<Side = Server<Tls, Ti>>,
    Server<Tls, Ti>: Side<Start = ServerOnlyStart<Ti>>,
    Ti: 'static,
    P: LogicalPathKeys + FindPartStart<Part, T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        start: &mut ConnectionStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        let issuer = part_start::<Part, T, P>(start).side.take_issuer();
        Self::new(issuer)
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Ti, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for NewTokenSource<Ti>
where
    T: Choices,
    Ti: 'static,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for NoNewTokens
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
        Self
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for NoNewTokens
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
