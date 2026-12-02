//! How transport parameters are written into `parameters_set`
//! (quic-events §5.3): each part of qlog's writer writes the parameter
//! types of the part of the connection it stands for
//! ([`QlogParameter`]), and a list of qlog's parts writes the slots of the
//! connection's list, each part the slots of its own types
//! ([`QlogParameterSlots`]).
//!
//! The slots of a list of parts are one flat list, the parameter types of
//! each part in the order of the parts
//! ([`ParametersOf`](sakuya_wire_v1::parameters::ParametersOf)). A part of
//! qlog's writer writes as many slots from the front as its part of the
//! connection has parameter types ([`QlogParameterList`]) and leaves the
//! rest to the next part.

use nitori_hetero::list::{FullList, HeadTail, List, List0, NonEmpty, ToRef, for_list_shapes};
use sakuya_wire_v1::parameters::ParametersPart;
use sakuya_wire_v1::transport_parameters::TransportParameterSpace;

use crate::{QlogPart, json::ObjectWriter};

/// How the part of qlog's writer `Self` writes the transport parameter
/// type `H` of the part of the connection it stands for: as one or more
/// members of the data of `parameters_set`.
pub trait QlogParameter<H> {
    /// Writes the members of `parameter` into `data`.
    fn write(parameter: &H, data: &mut ObjectWriter<'_>);
}

/// A list of parameter types whose slots lead the list of slot references
/// `S`. The part of qlog's writer `Q` writes each parameter these slots
/// hold ([`QlogParameter`]) and returns the remaining slot references.
pub trait QlogParameterList<Q, S: List> {
    /// The canonical list of references to the slots after those of the
    /// part.
    type Rest: List;

    /// Writes the parameters the leading slots of `slots` hold into
    /// `data`, in the order of the slots, and returns the rest.
    fn write_leading(slots: S, data: &mut ObjectWriter<'_>) -> Self::Rest;
}

impl<Q, S: List> QlogParameterList<Q, S> for List0 {
    type Rest = S;

    fn write_leading(slots: S, _: &mut ObjectWriter<'_>) -> S {
        slots
    }
}

/// A list of qlog's parts that writes the slots `S` of the transport
/// parameters of the list of parts of the connection it stands for: each
/// part writes the slots of its part's parameter types, from the front,
/// and the next part the slots after them.
pub trait QlogParameterSlots<S> {
    /// Writes the members of every parameter `slots` hold into `data`, in
    /// the order of the slots.
    fn write_parameters(slots: &S, data: &mut ObjectWriter<'_>);
}

/// The parameter types of the part of the connection the part of qlog's
/// writer `Q` stands for.
type PartParameters<Q> =
    <<Q as QlogPart>::Connection as ParametersPart<TransportParameterSpace>>::Parameters;

trait WriteParameterReferences<S> {
    fn write_references(slots: S, data: &mut ObjectWriter<'_>);
}

impl WriteParameterReferences<List0> for List0 {
    fn write_references(_: List0, _: &mut ObjectWriter<'_>) {}
}

type TailOf<L> = <L as NonEmpty>::Tail;

macro_rules! write_parameters {
    (empty $empty:path) => {};
    (segment $krate:ident::list::$shape:ident; $rest:ident $tail:ident;
     ($first:ident $head:ident) $(($item:ident $value:ident))*) => {
        impl<'s, Q, S, $first, $($item,)* $rest: FullList> QlogParameterList<Q, S>
            for $krate::list::$shape<$first, $($item,)* $rest>
        where
            Q: QlogParameter<$first>,
            $first: 's,
            Self: NonEmpty,
            S: NonEmpty<Head = &'s Option<$first>>,
            TailOf<Self>: QlogParameterList<Q, S::Tail>,
        {
            type Rest = <TailOf<Self> as QlogParameterList<Q, S::Tail>>::Rest;

            fn write_leading(slots: S, data: &mut ObjectWriter<'_>) -> Self::Rest {
                let HeadTail { head, tail } = slots.pop_head();
                if let Some(parameter) = head {
                    Q::write(parameter, data);
                }
                TailOf::<Self>::write_leading(tail, data)
            }
        }

        impl<S, $first, $($item,)* $rest: FullList> WriteParameterReferences<S>
            for $krate::list::$shape<$first, $($item,)* $rest>
        where
            $first: QlogPart<Connection: ParametersPart<TransportParameterSpace>>,
            Self: NonEmpty,
            S: List,
            PartParameters<$first>: QlogParameterList<$first, S>,
            TailOf<Self>: WriteParameterReferences<
                <PartParameters<$first> as QlogParameterList<$first, S>>::Rest
            >,
        {
            fn write_references(slots: S, data: &mut ObjectWriter<'_>) {
                let rest = PartParameters::<$first>::write_leading(slots, data);
                TailOf::<Self>::write_references(rest, data);
            }
        }
    };
}

for_list_shapes!(write_parameters);

trait WriteParameterSlots<Q> {
    fn write_slots(self, data: &mut ObjectWriter<'_>);
}

impl<'s, Q, S> WriteParameterSlots<Q> for &'s S
where
    S: ToRef<'s>,
    Q: WriteParameterReferences<S::Output>,
{
    fn write_slots(self, data: &mut ObjectWriter<'_>) {
        Q::write_references(self.to_ref(), data);
    }
}

impl<Q: List, S> QlogParameterSlots<S> for Q
where
    for<'s> &'s S: WriteParameterSlots<Q>,
{
    fn write_parameters(slots: &S, data: &mut ObjectWriter<'_>) {
        slots.write_slots(data);
    }
}
