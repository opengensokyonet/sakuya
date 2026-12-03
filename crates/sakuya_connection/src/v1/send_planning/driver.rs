//! Construct the connection's send strategy and publisher as a group.

use core::marker::PhantomData;

use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Pos, View},
};

use nitori_hetero::{List, list};

use crate::{
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{Choices, DriverConnectionArgs, Part, SendTypes},
};

use super::{
    HostSendStrategyTypes, PublisherOf, SendStrategyCore, SendStrategyOf, SendStrategyPublisher,
    StrategyComponents,
};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct SendStrategyCore;
    #[derive(nitori_driver::id::Numbered)]
    pub struct SendStrategyPublisher;
}

impl<S> Numbered for SendStrategyCore<S> {
    type Number = <number::SendStrategyCore as Numbered>::Number;
}

impl<R> Numbered for SendStrategyPublisher<R> {
    type Number = <number::SendStrategyPublisher as Numbered>::Number;
}

/// Constructs the send strategy and publisher together.
pub struct BuildSendStrategy<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for BuildSendStrategy<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    SendTypes<T, P>: HostSendStrategyTypes,
    SendStrategyOf<T, P>: 'static,
    PublisherOf<T, P>: 'static,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Output = List![
        SendStrategyCore<SendStrategyOf<T, P>>,
        SendStrategyPublisher<PublisherOf<T, P>>,
    ];

    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self::Output {
        let StrategyComponents {
            strategy,
            publisher,
        } = super::make_strategy::<T, P>();
        list![strategy, publisher]
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, S, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for SendStrategyCore<S>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    S: 'static,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, R, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for SendStrategyPublisher<R>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    R: 'static,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
