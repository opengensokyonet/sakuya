//! Construction of the logical path's packet-space retirement state.

use frunk_core::hlist::HNil;
use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Pos, View},
    react::ReactionPoint,
};

use crate::{
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    v1::{
        Choices, DriverConnectionArgs, Part, component_events::ZeroRttRejected,
        space_retirement::PacketNumberSpaceRetirement, zero_rtt_rejection::ZeroRttRejection,
    },
};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct PacketNumberSpaceRetirement;
    #[derive(nitori_driver::id::Numbered)]
    pub struct ZeroRttRejection;
    #[derive(nitori_driver::id::Numbered)]
    pub struct ZeroRttRejected;
}

impl Numbered for ZeroRttRejected {
    type Number = <number::ZeroRttRejected as Numbered>::Number;
}

impl ReactionPoint for ZeroRttRejected {
    type Payload<'a> = ();
}

impl Numbered for PacketNumberSpaceRetirement {
    type Number = <number::PacketNumberSpaceRetirement as Numbered>::Number;
}

impl Numbered for ZeroRttRejection {
    type Number = <number::ZeroRttRejection as Numbered>::Number;
}

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::LogicalPath<T, P>>
    for PacketNumberSpaceRetirement
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut (),
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, HNil, I>,
    ) -> Self {
        Self
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::LogicalPath<T, P>>
    for PacketNumberSpaceRetirement
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::LogicalPath<T, P>> for ZeroRttRejection
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut (),
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, HNil, I>,
    ) -> Self {
        Self::NotRejected
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::LogicalPath<T, P>> for ZeroRttRejection
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
