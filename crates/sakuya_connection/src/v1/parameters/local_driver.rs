//! Combine what every part sends in the connection's transport parameters.

use core::{marker::PhantomData, ops::Add};

use frunk_core::{
    HList,
    hlist::{HCons, HNil, Selector},
    hlist_pat,
};
use nitori_driver::{
    capability::{Contribute, ContributedView, ContributionNeeds, EachPart, EachRun},
    need::{Mut, Pos, View},
};
use sakuya_wire_v1::{
    parameters::{ParameterList, ParametersOf, ParametersPart},
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};

use crate::{
    component_event::Happened, part::position::PartPosition,
    v1::component_events::LocalTransportParametersSent,
};

use super::{LocalTransportParameters, PartSlots, send_configured_parameters};

/// The contributions that write the protocol parts' local parameters.
#[derive(nitori_driver::id::Numbered)]
pub struct LocalParameterWriters;

/// The contribution of a part that keeps [`LocalTransportParameters`].
pub struct WritePartParameters<O>(PhantomData<fn() -> O>);

type PartNeeds<O> = HList![Mut<LocalTransportParameters<O>>];

impl<O> Contribute<LocalParameterWriters> for WritePartParameters<O>
where
    O: ParametersPart<TransportParameterSpace> + 'static,
    PartSlots<O>: 'static,
{
    type Needs = PartNeeds<O>;
}

struct WrittenSlots<O: ParametersPart<TransportParameterSpace>>(PartSlots<O>);

struct WritingParameters<P: ParameterParts> {
    slots: P::ByPart,
    sent: Option<Happened<LocalTransportParametersSent>>,
}

impl<O, P> EachRun<LocalParameterWriters, WritingParameters<P>> for WritePartParameters<O>
where
    O: ParametersPart<TransportParameterSpace> + 'static,
    PartSlots<O>: Clone + 'static,
    P: ParameterParts + PartPosition<O>,
    P::ByPart: Selector<WrittenSlots<O>, P::Index>,
{
    fn each_run<I: Pos>(
        hlist_pat![local]: View<'_, Self::Needs, I>,
        writing: &mut WritingParameters<P>,
    ) {
        let (slots, sent) = send_configured_parameters(local);
        Selector::<WrittenSlots<O>, P::Index>::get_mut(&mut writing.slots).0 = slots;
        writing.sent = writing.sent.take().or(sent);
    }
}

/// The local parameters sent by the protocol parts `P`, in protocol order.
pub trait WriteLocalParameters<P: ParametersOf<TransportParameterSpace>>:
    ContributionNeeds<LocalParameterWriters>
{
    /// Run each writer in order, join the slots, and report whether any part
    /// sent its values for the first time.
    fn write_parameters<I: Pos>(
        writers: ContributedView<'_, LocalParameterWriters, Self, I>,
    ) -> (
        TransportParameterSlots<P>,
        Option<Happened<LocalTransportParametersSent>>,
    )
    where
        Self: Sized;
}

impl<P, Q> WriteLocalParameters<P> for Q
where
    P: ParameterParts,
    Q: EachPart<LocalParameterWriters, WritingParameters<P>>,
    Q::Needs: ParameterWriterNeeds<P>,
{
    fn write_parameters<I: Pos>(
        mut writers: ContributedView<'_, LocalParameterWriters, Q, I>,
    ) -> (
        TransportParameterSlots<P>,
        Option<Happened<LocalTransportParametersSent>>,
    ) {
        let mut writing = WritingParameters::<P> {
            slots: P::empty(),
            sent: None,
        };
        writers.each_part(&mut writing);
        (P::join(writing.slots), writing.sent)
    }
}

// Keep a typed output for each writer, then join the slots in wire order.
trait ParameterParts: ParametersOf<TransportParameterSpace> {
    type ByPart;

    fn empty() -> Self::ByPart;

    fn join(slots: Self::ByPart) -> TransportParameterSlots<Self>;
}

impl ParameterParts for HNil {
    type ByPart = HNil;

    fn empty() -> Self::ByPart {
        HNil
    }

    fn join(_: Self::ByPart) -> TransportParameterSlots<Self> {
        HNil
    }
}

impl<O, Ps> ParameterParts for HCons<O, Ps>
where
    O: ParametersPart<TransportParameterSpace>,
    Ps: ParameterParts,
    Self: ParametersOf<TransportParameterSpace>,
    PartSlots<O>: Add<TransportParameterSlots<Ps>, Output = TransportParameterSlots<Self>>,
{
    type ByPart = HCons<WrittenSlots<O>, Ps::ByPart>;

    fn empty() -> Self::ByPart {
        HCons {
            head: WrittenSlots(O::Parameters::empty()),
            tail: Ps::empty(),
        }
    }

    fn join(slots: Self::ByPart) -> TransportParameterSlots<Self> {
        slots.head.0 + Ps::join(slots.tail)
    }
}

// A part with parameters must have its writer. Driver-only parts after
// the protocol parts must have no writer.
trait ParameterWriterNeeds<P> {}

impl ParameterWriterNeeds<HNil> for HNil {}

impl<Tail: ParameterWriterNeeds<HNil>> ParameterWriterNeeds<HNil> for HCons<HNil, Tail> {}

impl<O, Ps, Tail> ParameterWriterNeeds<HCons<O, Ps>> for HCons<PartNeeds<O>, Tail>
where
    O: ParametersPart<TransportParameterSpace> + 'static,
    PartSlots<O>: 'static,
    Tail: ParameterWriterNeeds<Ps>,
{
}

impl<O, Ps, Tail> ParameterWriterNeeds<HCons<O, Ps>> for HCons<HNil, Tail>
where
    O: ParametersPart<TransportParameterSpace, Parameters = HNil>,
    Tail: ParameterWriterNeeds<Ps>,
{
}
