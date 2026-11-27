//! Find the position of a protocol part in the composition's sums.

use frunk_core::{
    hlist::{HCons, HNil},
    indices::{Here, There},
};
use nitori_driver::id::{False, NumberEq, Numbered, True};
use sakuya_wire_v1::{parameters::ParametersPart, transport_parameters::TransportParameterSpace};

/// The position of the protocol part `O` in a list of parts.
pub trait PartPosition<O> {
    /// The part's index in the list and in sums lined up with it.
    type Index;
}

impl<O, H, Tail> PartPosition<O> for HCons<H, Tail>
where
    O: Numbered,
    H: Numbered<Number: NumberEq<O::Number>>,
    <H::Number as NumberEq<O::Number>>::Out: PositionInTail<O, Tail>,
{
    type Index = <<H::Number as NumberEq<O::Number>>::Out as PositionInTail<O, Tail>>::Index;
}

pub trait PositionInTail<O, Tail> {
    type Index;
}

impl<O, Tail> PositionInTail<O, Tail> for True {
    type Index = Here;
}

impl<O, Tail: PartPosition<O>> PositionInTail<O, Tail> for False {
    type Index = There<Tail::Index>;
}

/// The first transport parameter slot of the protocol part `O` in a list of parts.
pub trait FirstParameterPosition<O> {
    /// The slot's index in the combined transport parameters.
    type Index;
}

impl<O, H, Tail> FirstParameterPosition<O> for HCons<H, Tail>
where
    O: Numbered,
    H: Numbered<Number: NumberEq<O::Number>>,
    <H::Number as NumberEq<O::Number>>::Out: FirstParameterPositionIn<O, H, Tail>,
{
    type Index =
        <<H::Number as NumberEq<O::Number>>::Out as FirstParameterPositionIn<O, H, Tail>>::Index;
}

pub trait FirstParameterPositionIn<O, H, Tail> {
    type Index;
}

impl<O, H, Tail> FirstParameterPositionIn<O, H, Tail> for True {
    type Index = Here;
}

impl<O, H, Tail> FirstParameterPositionIn<O, H, Tail> for False
where
    H: ParametersPart<TransportParameterSpace, Parameters: AdvanceSlot<Tail::Index>>,
    Tail: FirstParameterPosition<O>,
{
    type Index = <H::Parameters as AdvanceSlot<Tail::Index>>::Index;
}

pub trait AdvanceSlot<I> {
    type Index;
}

impl<I> AdvanceSlot<I> for HNil {
    type Index = I;
}

impl<H, Tail: AdvanceSlot<I>, I> AdvanceSlot<I> for HCons<H, Tail> {
    type Index = There<Tail::Index>;
}
