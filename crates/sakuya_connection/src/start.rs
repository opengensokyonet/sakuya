//! The values each protocol part can take when the connection is built.

use nitori_hetero::list::{At, FullList, List, List0, NonEmpty, for_list_shapes};

use crate::part::PartPosition;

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
    type Starts: List + 'static;
}

impl<T, P> PartStarts<T, P> for List0 {
    type Starts = List0;
}

type First<L> = <L as NonEmpty>::Head;
type Rest<L> = <L as NonEmpty>::Tail;
type PartStartValue<T, P, O> = <O as PartStart<T, P>>::Start;
type Starts<T, P, L> = <L as PartStarts<T, P>>::Starts;
type WithFirstStart<T, P, L> =
    <Starts<T, P, Rest<L>> as List>::Prepended<PartStartValue<T, P, First<L>>>;

macro_rules! part_starts {
    (empty $empty:path) => {};
    (segment $krate:ident::list::$shape:ident; $rest:ident $tail:ident; $(($part:ident $value:ident))+) => {
        impl<T, P, $($part,)+ $rest: FullList> PartStarts<T, P> for $krate::list::$shape<$($part,)+ $rest>
        where
            Self: NonEmpty<Head: PartStart<T, P>, Tail: PartStarts<T, P>>,
            WithFirstStart<T, P, Self>: 'static,
        {
            type Starts = WithFirstStart<T, P, Self>;
        }
    };
}

for_list_shapes!(part_starts);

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

impl<O, T, P, L> FindPartStart<O, T, P> for L
where
    O: PartStart<T, P>,
    L: PartStarts<T, P> + PartPosition<O>,
    L::Starts: At<L::Index, Item = O::Start>,
{
    fn find(starts: &mut Self::Starts) -> &mut O::Start {
        starts.at_mut()
    }
}
