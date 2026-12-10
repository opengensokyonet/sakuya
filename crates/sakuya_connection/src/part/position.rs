//! Find the position of a protocol part in the composition's sums.

use nitori_driver::id::{False, NumberEq, Numbered, True};
use nitori_hetero::list::{Concat, FullList, NonEmpty};
use sakuya_wire::parts::{In, List, List0, Next, for_list_shapes};
use sakuya_wire_v1::{
    parameters::{KeyedParameter, ParameterOffset, ParametersOf},
    transport_parameters::{TransportParameterList, TransportParameterSpace},
};

/// The position of the protocol part `O` in a list of parts.
pub trait PartPosition<O> {
    /// The part's index in the list and in sums lined up with it.
    type Index;
}

// Find a numbered part within a segment before consulting the next segment.
pub trait SegmentPosition<O> {
    type Index;
}

pub struct NextSegment<R>(core::marker::PhantomData<R>);

impl<O, R: PartPosition<O>> SegmentPosition<O> for NextSegment<R> {
    type Index = sakuya_wire::parts::Next<R::Index>;
}

impl<O, H, I, Tail> SegmentPosition<O> for (H, I, Tail)
where
    O: Numbered,
    H: Numbered<Number: NumberEq<O::Number>>,
    <H::Number as NumberEq<O::Number>>::Out: MatchPosition<O, I, Tail>,
{
    type Index = <<H::Number as NumberEq<O::Number>>::Out as MatchPosition<O, I, Tail>>::Index;
}

pub trait MatchPosition<O, I, Tail> {
    type Index;
}

impl<O, I, Tail> MatchPosition<O, I, Tail> for True {
    type Index = I;
}

impl<O, I, Tail: SegmentPosition<O>> MatchPosition<O, I, Tail> for False {
    type Index = Tail::Index;
}

macro_rules! part_position {
    (empty $list:path) => {};
    (segment $root:tt::list::$list:ident; $rest:ident $tail:ident; $(($part:ident $value:ident))+) => {
        impl<O, $($part,)+ $rest: sakuya_wire::parts::FullList> PartPosition<O>
            for $root::list::$list<$($part,)+ $rest>
        where
            part_position!(@positions $rest [0 1 2 3 4 5 6]; $($part),+): SegmentPosition<O>,
        {
            type Index = <part_position!(
                @positions $rest [0 1 2 3 4 5 6]; $($part),+
            ) as SegmentPosition<O>>::Index;
        }
    };
    (@positions $rest:ident [$($unused:literal)*];) => { NextSegment<$rest> };
    (@positions $rest:ident [$index:literal $($remaining:literal)*]; $head:ident $(, $part:ident)*) => {
        ($head, sakuya_wire::parts::In<$index>,
            part_position!(@positions $rest [$($remaining)*]; $($part),*))
    };
}

sakuya_wire::parts::for_list_shapes!(part_position);

/// The first transport parameter slot of the protocol part `O` in a list of parts.
pub trait FirstParameterPosition<O> {
    /// The slot's index in the combined transport parameters.
    type Index;
}

macro_rules! first_parameter_position {
    (empty $shape:path) => {};
    (segment $root:tt::list::$shape:ident; $R:ident $tail:ident; $(($item:ident $slot:ident))+) => {
        impl<O, $($item,)+ $R: FullList> FirstParameterPosition<O> for $root::list::$shape<$($item,)+ $R>
        where
            Self: ParameterPosition<O, List0>,
        {
            type Index = <Self as ParameterPosition<O, List0>>::Index;
        }
    };
}

for_list_shapes!(first_parameter_position);

/// The position in the combined list at `Offset` slots from the start of `O`.
/// The offset is given by the length of a canonical list. Callers use a
/// typed lookup to verify that the position selects their parameter.
pub trait ParameterPosition<O, Offset: List> {
    /// The position in the normalized wire slots.
    type Index: 'static;
}

/// The position of transport parameter `P` defined by protocol part `O` in a
/// list of parts.
pub trait TransportParameterPosition<O, P> {
    /// The parameter's slot index in the combined transport parameters.
    type Index: 'static;
}

impl<Parts, O, P> TransportParameterPosition<O, P> for Parts
where
    P: KeyedParameter<Space = TransportParameterSpace>,
    O: ParameterOffset<TransportParameterSpace, P>,
    Parts: ParameterPosition<O, O::Offset>,
{
    type Index = <Parts as ParameterPosition<O, O::Offset>>::Index;
}

impl<O, Parts, Offset> ParameterPosition<O, Offset> for Parts
where
    Offset: List,
    Parts: ParametersOf<TransportParameterSpace> + PartsBefore<O>,
    Parts::Before: ParametersOf<TransportParameterSpace>,
    TransportParameterList<Parts::Before>: Concat<Offset>,
    TransportParameterList<Parts>:
        PositionAfter<<TransportParameterList<Parts::Before> as Concat<Offset>>::Output>,
{
    type Index = <TransportParameterList<Parts> as PositionAfter<
        <TransportParameterList<Parts::Before> as Concat<Offset>>::Output,
    >>::Index;
}

pub trait PartsBefore<O> {
    type Before: List;
}

impl<O, Parts> PartsBefore<O> for Parts
where
    O: Numbered,
    Parts: NonEmpty<Head: Numbered<Number: NumberEq<O::Number>>>,
    <<Parts::Head as Numbered>::Number as NumberEq<O::Number>>::Out:
        PartPrefix<Parts::Head, Parts::Tail, O>,
{
    type Before = <<<Parts::Head as Numbered>::Number as NumberEq<O::Number>>::Out as PartPrefix<
        Parts::Head,
        Parts::Tail,
        O,
    >>::Before;
}

pub trait PartPrefix<H, Tail, O> {
    type Before: List;
}

impl<H, Tail, O> PartPrefix<H, Tail, O> for True {
    type Before = List0;
}

impl<H, Tail: PartsBefore<O>, O> PartPrefix<H, Tail, O> for False {
    type Before = <Tail::Before as List>::Prepended<H>;
}

// Remove one element from the full list for each element of the prefix.
// Rebase the index on each return so it refers to the original segment.
pub trait PositionAfter<Prefix> {
    type Index: 'static;
}

impl<L: NonEmpty> PositionAfter<List0> for L {
    type Index = In<0>;
}

macro_rules! position_after {
    ($prefix:ty => $tail:ty; $($item:ident),+) => {
        impl<L, $($item,)+ R: FullList> PositionAfter<$prefix> for L
        where
            L: NonEmpty,
            L::Tail: PositionAfter<$tail>,
            L: RestoreHead<<L::Tail as PositionAfter<$tail>>::Index>,
        {
            type Index = <L as RestoreHead<<L::Tail as PositionAfter<$tail>>::Index>>::Index;
        }
    };
}

position_after!(nitori_hetero::list::List1<A, R> => R; A);
position_after!(nitori_hetero::list::List2<A, B, R> => nitori_hetero::list::List1<B, R>; A, B);
position_after!(nitori_hetero::list::List3<A, B, C, R> => nitori_hetero::list::List2<B, C, R>; A, B, C);
position_after!(nitori_hetero::list::List4<A, B, C, D, R> => nitori_hetero::list::List3<B, C, D, R>; A, B, C, D);
position_after!(nitori_hetero::list::List5<A, B, C, D, E, R> => nitori_hetero::list::List4<B, C, D, E, R>; A, B, C, D, E);
position_after!(nitori_hetero::list::List6<A, B, C, D, E, F, R> => nitori_hetero::list::List5<B, C, D, E, F, R>; A, B, C, D, E, F);
position_after!(nitori_hetero::list::List7<A, B, C, D, E, F, G, R> => nitori_hetero::list::List6<B, C, D, E, F, G, R>; A, B, C, D, E, F, G);

pub trait RestoreHead<I> {
    type Index: 'static;
}

macro_rules! restore_head {
    (empty $shape:path) => {};
    // A one-element leading segment disappears when its head is removed.
    (segment $root:tt::list::List1; $R:ident $tail:ident; ($item:ident $slot:ident)) => {
        impl<$item, $R: FullList, I: 'static> RestoreHead<I> for $root::list::List1<$item, $R> {
            type Index = Next<I>;
        }
    };
    // Other leading segments lose one slot; later segments stay aligned.
    (segment $root:tt::list::$shape:ident; $R:ident $tail:ident; $(($item:ident $slot:ident))+) => {
        impl<$($item,)+ $R: FullList, I: ShiftWithinSegment> RestoreHead<I> for $root::list::$shape<$($item,)+ $R> {
            type Index = I::Index;
        }
    };
}

for_list_shapes!(restore_head);

pub trait ShiftWithinSegment {
    type Index: 'static;
}

impl<I: 'static> ShiftWithinSegment for Next<I> {
    type Index = Self;
}

macro_rules! shift_slot {
    ($($from:literal => $to:literal),+) => {
        $(impl ShiftWithinSegment for In<$from> { type Index = In<$to>; })+
    };
}

shift_slot!(0 => 1, 1 => 2, 2 => 3, 3 => 4, 4 => 5, 5 => 6);
