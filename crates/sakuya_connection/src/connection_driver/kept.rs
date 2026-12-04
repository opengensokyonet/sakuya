//! What each protocol part keeps outside the connection's tree
//! ([`PartKeeps`]): the slot its components in the tree fill as they end,
//! or as they are dropped with the tree after a panic, and that the
//! application's handles read once the tree ended. The connection's driver
//! takes each part's slot as it is made ([`RetainPart`]) and holds them
//! with it ([`ConnectionDriver::parts_kept`](super::ConnectionDriver::parts_kept)),
//! so that every operation through the connection reads them, also one
//! that first runs after the tree ended.

use nitori_driver::{call::Composition, driver::Driver};
use nitori_hetero::list::{At, FullList, List, List0, NonEmpty, for_list_shapes};

use crate::part::PartPosition;

/// What the protocol part keeps outside the connection's tree
/// (`PartKeeps`), for the choices `T` and the protocol parts `P`: the
/// slot its components fill as they end, or as they are dropped with the
/// tree after a panic, which the handles read once the tree ended. A part
/// that keeps nothing keeps `()`. A clone is the same slot.
#[doc(hidden)]
pub trait PartKeeps<T, P> {
    /// The part's slot, or `()`.
    type Kept: Clone + 'static;
}

/// What the parts `P` keep outside the tree for the choices `T`, one slot
/// per protocol part in order.
#[doc(hidden)]
pub type PartsKeptOf<T, P> = <P as PartsKeep<T, P>>::Kept;

/// What the parts `Self` of the full protocol list `P` keep outside the
/// tree (`PartsKeep`).
#[doc(hidden)]
pub trait PartsKeep<T, P> {
    /// The slots in protocol order.
    type Kept: List + Clone + 'static;
}

impl<T, P> PartsKeep<T, P> for List0 {
    type Kept = List0;
}

type First<L> = <L as NonEmpty>::Head;
type Rest<L> = <L as NonEmpty>::Tail;
type PartKept<T, P, O> = <O as PartKeeps<T, P>>::Kept;
type Kept<T, P, L> = <L as PartsKeep<T, P>>::Kept;
type WithFirstKept<T, P, L> = <Kept<T, P, Rest<L>> as List>::Prepended<PartKept<T, P, First<L>>>;

macro_rules! parts_keep {
    (empty $empty:path) => {};
    (segment $krate:ident::list::$shape:ident; $rest:ident $tail:ident; $(($part:ident $value:ident))+) => {
        impl<T, P, $($part,)+ $rest: FullList> PartsKeep<T, P> for $krate::list::$shape<$($part,)+ $rest>
        where
            Self: NonEmpty<Head: PartKeeps<T, P>, Tail: PartsKeep<T, P>>,
            WithFirstKept<T, P, Self>: Clone + 'static,
        {
            type Kept = WithFirstKept<T, P, Self>;
        }
    };
}

for_list_shapes!(parts_keep);

/// How the protocol part takes its slot from the driver of the
/// composition `Q` as the connection's driver is made (`RetainPart`):
/// borrowed from its components at the root, which fill it. A part that
/// keeps nothing borrows nothing.
#[doc(hidden)]
pub trait RetainPart<T, P, Q: Composition>: PartKeeps<T, P> {
    /// Take the part's slot from the fresh `driver`.
    fn retain(driver: &mut Driver<Q>) -> Self::Kept;
}

/// The parts `Self` take their slots from the driver of the composition
/// `Q`, each in turn (`PartsRetain`).
#[doc(hidden)]
pub trait PartsRetain<T, P, Q: Composition>: PartsKeep<T, P> {
    /// Take the parts' slots from the fresh `driver`, in protocol order.
    fn retain(driver: &mut Driver<Q>) -> Self::Kept;
}

impl<T, P, Q: Composition> PartsRetain<T, P, Q> for List0 {
    fn retain(_: &mut Driver<Q>) -> List0 {
        List0
    }
}

macro_rules! parts_retain {
    (empty $empty:path) => {};
    (segment $krate:ident::list::$shape:ident; $rest:ident $tail:ident; $(($part:ident $value:ident))+) => {
        impl<T, P, Q: Composition, $($part,)+ $rest: FullList> PartsRetain<T, P, Q>
            for $krate::list::$shape<$($part,)+ $rest>
        where
            Self: NonEmpty<Head: RetainPart<T, P, Q>, Tail: PartsRetain<T, P, Q>>
                + PartsKeep<T, P, Kept = WithFirstKept<T, P, Self>>,
        {
            fn retain(driver: &mut Driver<Q>) -> Self::Kept {
                let first = <First<Self> as RetainPart<T, P, Q>>::retain(driver);
                <Rest<Self> as PartsRetain<T, P, Q>>::retain(driver).prepend(first)
            }
        }
    };
}

for_list_shapes!(parts_retain);

/// The slot of part `O` among what the parts keep, found by the part's
/// number. The part must be in the protocol list.
#[doc(hidden)]
pub fn part_kept<O, T, P>(kept: &PartsKeptOf<T, P>) -> &O::Kept
where
    O: PartKeeps<T, P>,
    P: FindPartKept<O, T, P>,
{
    P::find(kept)
}

/// A list of parts that contains `O` and can lend its slot
/// (`FindPartKept`).
#[doc(hidden)]
pub trait FindPartKept<O: PartKeeps<T, P>, T, P>: PartsKeep<T, P> {
    /// Borrow the slot of `O` among these parts' slots.
    fn find(kept: &Self::Kept) -> &O::Kept;
}

impl<O, T, P, L> FindPartKept<O, T, P> for L
where
    O: PartKeeps<T, P>,
    L: PartsKeep<T, P> + PartPosition<O>,
    L::Kept: At<L::Index, Item = O::Kept>,
{
    fn find(kept: &Self::Kept) -> &O::Kept {
        kept.at()
    }
}
