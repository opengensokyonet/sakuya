//! The values each protocol part can take when the connection is built.

use frunk_core::hlist::{HCons, HNil};
use nitori_driver::id::{False, NumberEq, Numbered, True};

/// What a protocol part can move into the root's components and calls.
pub trait PartStart<T, P> {
    /// The part's start value, or `()` when it needs none.
    type Start: 'static = ();
}

/// The root's start for connection choices `T` and protocol parts `P`,
/// one value per protocol part in order.
pub type ConnectionStartOf<T, P> = <P as PartStarts<T, P>>::Starts;

/// The starts of the parts `Self` in the full protocol list `P`.
pub trait PartStarts<T, P> {
    /// The starts in protocol order.
    type Starts: 'static;
}

impl<T, P> PartStarts<T, P> for HNil {
    type Starts = HNil;
}

impl<O: PartStart<T, P>, Rest: PartStarts<T, P>, T, P> PartStarts<T, P> for HCons<O, Rest> {
    type Starts = HCons<O::Start, Rest::Starts>;
}

/// The start of part `O` in the root's start, found by the part's number.
/// The part must be in the protocol list.
pub fn part_start<O, T, P>(start: &mut ConnectionStartOf<T, P>) -> &mut O::Start
where
    O: PartStart<T, P>,
    P: FindPartStart<O, T, P>,
{
    P::find(start)
}

/// A list of parts that contains `O` and can lend its start.
pub trait FindPartStart<O: PartStart<T, P>, T, P>: PartStarts<T, P> {
    /// Borrow the start of `O` among these parts' starts.
    fn find(starts: &mut Self::Starts) -> &mut O::Start;
}

impl<O, T, P, H, Tail> FindPartStart<O, T, P> for HCons<H, Tail>
where
    O: PartStart<T, P> + Numbered,
    H: PartStart<T, P> + Numbered,
    Tail: PartStarts<T, P>,
    H::Number: NumberEq<O::Number>,
    <H::Number as NumberEq<O::Number>>::Out: PickStart<O, T, P, H, Tail>,
{
    fn find(starts: &mut Self::Starts) -> &mut O::Start {
        <<H::Number as NumberEq<O::Number>>::Out as PickStart<O, T, P, H, Tail>>::pick(starts)
    }
}

trait PickStart<O: PartStart<T, P>, T, P, H: PartStart<T, P>, Tail: PartStarts<T, P>> {
    fn pick(starts: &mut HCons<H::Start, Tail::Starts>) -> &mut O::Start;
}

impl<O, T, P, H, Tail> PickStart<O, T, P, H, Tail> for True
where
    O: PartStart<T, P>,
    H: PartStart<T, P, Start = O::Start>,
    Tail: PartStarts<T, P>,
{
    fn pick(starts: &mut HCons<H::Start, Tail::Starts>) -> &mut O::Start {
        &mut starts.head
    }
}

impl<O, T, P, H, Tail> PickStart<O, T, P, H, Tail> for False
where
    O: PartStart<T, P>,
    H: PartStart<T, P>,
    Tail: FindPartStart<O, T, P>,
{
    fn pick(starts: &mut HCons<H::Start, Tail::Starts>) -> &mut O::Start {
        Tail::find(&mut starts.tail)
    }
}
