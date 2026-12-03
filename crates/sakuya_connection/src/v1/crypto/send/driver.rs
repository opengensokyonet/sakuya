//! Construct the CRYPTO send buffers.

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
        Choices, DriverConnectionArgs, Part, component_events::CryptoOutputChanged,
        state_choices::CryptoSendBufferOf,
    },
};

use super::CryptoSender;

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct CryptoSender;
    #[derive(nitori_driver::id::Numbered)]
    pub struct CryptoOutputChanged;
}

impl Numbered for CryptoOutputChanged {
    type Number = <number::CryptoOutputChanged as Numbered>::Number;
}

impl ReactionPoint for CryptoOutputChanged {
    type Payload<'a> = ();
}

impl<B> Numbered for CryptoSender<B> {
    type Number = <number::CryptoSender as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for CryptoSender<CryptoSendBufferOf<T>>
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

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for CryptoSender<CryptoSendBufferOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
