//! The starting close state and the policy for sealing a close packet.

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
    v1::{
        Choices, DriverConnectionArgs, ImmediateClosePolicyOf, Part,
        component_events::ClosePacketChanged,
    },
};

use super::{ClosePacket, ConnectionImmediateClosePolicy};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct ClosePacket;
    #[derive(nitori_driver::id::Numbered)]
    pub struct ConnectionImmediateClosePolicy;
    #[derive(nitori_driver::id::Numbered)]
    pub struct ClosePacketChanged;
}

impl Numbered for ClosePacket {
    type Number = <number::ClosePacket as Numbered>::Number;
}

impl<P> Numbered for ConnectionImmediateClosePolicy<P> {
    type Number = <number::ConnectionImmediateClosePolicy as Numbered>::Number;
}

impl Numbered for ClosePacketChanged {
    type Number = <number::ClosePacketChanged as Numbered>::Number;
}

impl ReactionPoint for ClosePacketChanged {
    type Payload<'a> = ();
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::LinkPath<T, P>> for ClosePacket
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
        Self::Unsealed
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LinkPath<T, P>>
    for ClosePacket
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for ConnectionImmediateClosePolicy<ImmediateClosePolicyOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        args: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self::new(args.immediate_close_policy.clone())
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for ConnectionImmediateClosePolicy<ImmediateClosePolicyOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

use crate::protocol::{QuicBitStart, QuicBitState};
#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for QuicBitState<P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    P::QuicBit: QuicBitStart<T, P>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        start: &mut ConnectionStartOf<T, P>,
        args: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self(P::QuicBit::start(start, &args.state.crypto))
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for QuicBitState<P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    P::QuicBit: QuicBitStart<T, P>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
