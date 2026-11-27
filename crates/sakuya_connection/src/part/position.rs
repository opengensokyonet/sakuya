//! Find the position of a protocol part in the composition's sums.

use frunk_core::{
    hlist::HCons,
    indices::{Here, There},
};
use nitori_driver::id::{False, NumberEq, Numbered, True};

pub trait PartPosition<O> {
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
