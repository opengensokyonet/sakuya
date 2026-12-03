//! Combine what every part sends in the connection's transport parameters.

use core::marker::PhantomData;

use nitori_driver::{
    capability::{CompositionContributions, Contribute, ContributionsOf, EachRun},
    export_needs,
    need::{Mut, Pos, View},
};
use nitori_hetero::list::{
    Concat, FullList, HeadTail, List1, List2, List3, List4, List5, List6, List7, NonEmpty,
    for_list_shapes,
};
use sakuya_wire::parts::{List, List0, Lookup};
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

#[export_needs(export)]
impl<O> Contribute<LocalParameterWriters> for WritePartParameters<O>
where
    O: ParametersPart<TransportParameterSpace> + 'static,
    PartSlots<O>: 'static,
{
    type Needs = Mut<LocalTransportParameters<O>>;
}

/// The local parameter slots assigned to one protocol part.
#[doc(hidden)]
pub struct WrittenSlots<O: ParametersPart<TransportParameterSpace>>(PartSlots<O>);

/// The slots and first-send notification accumulated by the parameter writers.
#[doc(hidden)]
pub struct WritingParameters<P: ParameterParts> {
    slots: P::ByPart,
    sent: Option<Happened<LocalTransportParametersSent>>,
}

impl<P: ParameterParts> WritingParameters<P> {
    fn new() -> Self {
        Self {
            slots: P::empty(),
            sent: None,
        }
    }

    /// Accumulate the declared writers' slots while checking protocol coverage.
    pub fn with_declared_writers<Q>(
        write: impl FnOnce(&mut Self),
    ) -> (
        TransportParameterSlots<P>,
        Option<Happened<LocalTransportParametersSent>>,
    )
    where
        Q: CompositionContributions<LocalParameterWriters>,
        ContributionsOf<Q, LocalParameterWriters>: ParameterWriterCoverage<P>,
    {
        let mut writing = Self::new();
        write(&mut writing);
        writing.finish()
    }

    fn finish(
        self,
    ) -> (
        TransportParameterSlots<P>,
        Option<Happened<LocalTransportParametersSent>>,
    ) {
        (P::join(self.slots), self.sent)
    }
}

impl<O, P> EachRun<LocalParameterWriters, WritingParameters<P>> for WritePartParameters<O>
where
    O: ParametersPart<TransportParameterSpace> + 'static,
    PartSlots<O>: Clone + 'static,
    P: ParameterParts + PartPosition<O>,
    P::ByPart: Lookup<WrittenSlots<O>, P::Index>,
{
    fn each_run<I: Pos>(local: View<'_, Self::Needs, I>, writing: &mut WritingParameters<P>) {
        let (slots, sent) = send_configured_parameters(local);
        Lookup::<WrittenSlots<O>, P::Index>::get_mut(&mut writing.slots).0 = slots;
        writing.sent = writing.sent.take().or(sent);
    }
}

/// The parameter slots of each protocol part before they are joined.
#[doc(hidden)]
pub trait ParameterParts: ParametersOf<TransportParameterSpace> {
    /// One set of parameter slots per part, in protocol order.
    type ByPart: List;

    /// Prepare the empty slots every writer may fill.
    fn empty() -> Self::ByPart;

    /// Join the parameter slots in wire order.
    fn join(slots: Self::ByPart) -> TransportParameterSlots<Self>;
}

impl ParameterParts for List0 {
    type ByPart = List0;

    fn empty() -> Self::ByPart {
        List0
    }

    fn join(_: Self::ByPart) -> TransportParameterSlots<Self> {
        List0
    }
}

/// Every protocol part has its own writer, unless its parameter list is empty.
trait ParameterWriterFor<O> {}

impl<O: ParametersPart<TransportParameterSpace>> ParameterWriterFor<O> for WritePartParameters<O> {}

impl<O: ParametersPart<TransportParameterSpace, Parameters = List0>> ParameterWriterFor<O> for () {}

/// The resolved writer slots cover the protocol's local parameters.
#[doc(hidden)]
pub trait ParameterWriterCoverage<P> {}

impl ParameterWriterCoverage<List0> for List0 {}

// Once all protocol parts have been checked, each remaining driver part must be empty.
macro_rules! driver_only_slots {
    (empty $empty:path) => {};
    (
        segment $krate:ident::list::$shape:ident; $rest:ident $tail:ident;
        $(($slot:ident $field:ident))+
    ) => {
        impl<$($slot,)+ $rest: FullList> ParameterWriterCoverage<List0>
            for $krate::list::$shape<$($slot,)+ $rest>
        where
            Self: NonEmpty<Head = (), Tail: ParameterWriterCoverage<List0>>,
        {}
    };
}

for_list_shapes!(driver_only_slots);

type WrittenParts<P> = <P as ParameterParts>::ByPart;
type PrependedSlots<P, O> = <WrittenParts<P> as List>::Prepended<WrittenSlots<O>>;

macro_rules! parameter_parts {
    ($shape:ident, $tail:ty; $head:ident $(, $part:ident)*) => {
        impl<$head, $($part,)* R: FullList> ParameterParts for $shape<$head, $($part,)* R>
        where
            Self: ParametersOf<TransportParameterSpace>,
            $head: ParametersPart<TransportParameterSpace>,
            $tail: ParameterParts,
            TransportParameterSlots<$tail>: List,
            PartSlots<$head>: Concat<TransportParameterSlots<$tail>, Output = TransportParameterSlots<Self>>,
            PrependedSlots<$tail, $head>:
                NonEmpty<Head = WrittenSlots<$head>, Tail = WrittenParts<$tail>>,
        {
            type ByPart = PrependedSlots<$tail, $head>;

            fn empty() -> Self::ByPart {
                <$tail as ParameterParts>::empty().prepend(WrittenSlots($head::Parameters::empty()))
            }

            fn join(slots: Self::ByPart) -> TransportParameterSlots<Self> {
                let HeadTail { head, tail } = slots.pop_head();
                head.0.concat(<$tail as ParameterParts>::join(tail))
            }
        }

        impl<$head, $($part,)* R: FullList, Writers>
            ParameterWriterCoverage<$shape<$head, $($part,)* R>> for Writers
        where
            Writers: NonEmpty<
                Head: ParameterWriterFor<$head>,
                Tail: ParameterWriterCoverage<$tail>,
            >,
        {}
    };
}

parameter_parts!(List1, R; A);
parameter_parts!(List2, List1<B, R>; A, B);
parameter_parts!(List3, List2<B, C, R>; A, B, C);
parameter_parts!(List4, List3<B, C, D, R>; A, B, C, D);
parameter_parts!(List5, List4<B, C, D, E, R>; A, B, C, D, E);
parameter_parts!(List6, List5<B, C, D, E, F, R>; A, B, C, D, E, F);
parameter_parts!(List7, List6<B, C, D, E, F, G, R>; A, B, C, D, E, F, G);
