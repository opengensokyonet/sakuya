//! What each protocol part keeps outside the connection's tree
//! ([`PartKeeps`]): a record in a cell ([`Retained`]) that its components in
//! the tree share, and that the connection's driver takes from the part as
//! it is made ([`RetainPart`]) and holds with the others, one per part in
//! protocol order ([`PartsRetainedOf`]). The connection's entry lends the
//! record from there, found by its type, to every operation that comes
//! after the tree ended, and what it keeps of a layer to every one that
//! comes after the layer ended. The first of the parts, the connection's
//! base part, keeps the connection handle's records ([`BasePartRetained`]).
//!
//! The components write into the cell what is to be read as soon as there is
//! something to read, not as they end: after a panic nothing borrows them any
//! more, and the driver gives the tree up before it is dropped, while the
//! handles already read the cell.

use alloc::sync::Arc;
use core::fmt;
use std::sync::{Mutex, MutexGuard};

use nitori_driver::{call::Composition, driver::Driver};
use nitori_hetero::list::{FullList, List, List0, NonEmpty, for_list_shapes};

/// The cell of a part's record (`Retained`): the components that keep the
/// record share it, and the connection's driver holds another clone. Empty
/// until something is kept. It is written while a panic may unwind, and so
/// takes its lock whatever a holder that panicked left of it. A clone is the
/// same cell.
#[doc(hidden)]
pub struct Retained<X>(Arc<RetainedCell<X>>);

/// The cell alone, for records that already live in a shared allocation.
pub(crate) struct RetainedCell<X>(Mutex<Option<X>>);

impl<X> Default for RetainedCell<X> {
    fn default() -> Self {
        Self(Mutex::new(None))
    }
}

impl<X> RetainedCell<X> {
    fn lock(&self) -> MutexGuard<'_, Option<X>> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(crate) fn take(&self) -> Option<X> {
        self.lock().take()
    }

    pub(crate) fn keep(&self, record: X) {
        *self.lock() = Some(record);
    }
}

impl<X> Retained<X> {
    pub(crate) fn identity(&self) -> *const () {
        Arc::as_ptr(&self.0).cast()
    }

    /// An empty cell.
    pub fn new() -> Self {
        Self(Arc::default())
    }

    /// Keep `record`, in place of what the cell kept.
    pub fn keep(&self, record: X) {
        self.0.keep(record);
    }

    /// Add to the record with `add`, on a fresh one if the cell is empty.
    pub fn keep_with(&self, add: impl FnOnce(&mut X))
    where
        X: Default,
    {
        self.lend_filled(add);
    }

    /// Run `op` on the record, a fresh one that stays there if the cell is
    /// empty.
    pub(crate) fn lend_filled<R>(&self, op: impl FnOnce(&mut X) -> R) -> R
    where
        X: Default,
    {
        op(self.0.lock().get_or_insert_with(X::default))
    }

    /// Run `op` on the record, `None` while the cell is empty.
    pub(crate) fn lend<R>(&self, op: impl FnOnce(Option<&mut X>) -> R) -> R {
        op(self.0.lock().as_mut())
    }
}

impl<X> Default for Retained<X> {
    fn default() -> Self {
        Self::new()
    }
}

impl<X> Clone for Retained<X> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<X> fmt::Debug for Retained<X> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Retained").finish_non_exhaustive()
    }
}

/// What the protocol part keeps outside the connection's tree
/// (`PartKeeps`), for the choices `T` and the protocol parts `P`: the
/// record its components write while the tree runs, which the handles read
/// once the tree, or a layer it is of, ended. A part that keeps nothing keeps
/// `()`.
#[doc(hidden)]
pub trait PartKeeps<T, P> {
    /// The part's record, or `()`.
    type Remains: 'static;
}

/// What the parts `P` keep outside the tree for the choices `T`, one cell
/// per protocol part in order.
#[doc(hidden)]
pub type PartsRetainedOf<T, P> = <P as PartsKeep<T, P>>::Retained;

/// What the parts `Self` of the full protocol list `P` keep outside the
/// tree (`PartsKeep`).
#[doc(hidden)]
pub trait PartsKeep<T, P> {
    /// The cells in protocol order.
    type Retained: List + 'static;
}

impl<T, P> PartsKeep<T, P> for List0 {
    type Retained = List0;
}

type First<L> = <L as NonEmpty>::Head;
type Rest<L> = <L as NonEmpty>::Tail;
type PartRemains<T, P, O> = <O as PartKeeps<T, P>>::Remains;
type Cells<T, P, L> = <L as PartsKeep<T, P>>::Retained;
type WithFirstCell<T, P, L> =
    <Cells<T, P, Rest<L>> as List>::Prepended<Retained<PartRemains<T, P, First<L>>>>;

macro_rules! parts_keep {
    (empty $empty:path) => {};
    (segment $krate:ident::list::$shape:ident; $rest:ident $tail:ident; $(($part:ident $value:ident))+) => {
        impl<T, P, $($part,)+ $rest: FullList> PartsKeep<T, P> for $krate::list::$shape<$($part,)+ $rest>
        where
            Self: NonEmpty<Head: PartKeeps<T, P>, Tail: PartsKeep<T, P>>,
            WithFirstCell<T, P, Self>: 'static,
        {
            type Retained = WithFirstCell<T, P, Self>;
        }
    };
}

for_list_shapes!(parts_keep);

/// How the protocol part takes its cell from the driver of the composition
/// `Q` as the connection's driver is made (`RetainPart`): borrowed from
/// its components at the root, which write it. A part that keeps nothing
/// borrows nothing, and its cell stays empty.
#[doc(hidden)]
pub trait RetainPart<T, P, Q: Composition>: PartKeeps<T, P> {
    /// Take the part's cell from the fresh `driver`.
    fn retain(driver: &mut Driver<Q>) -> Retained<Self::Remains>;
}

/// The parts `Self` take their cells from the driver of the composition
/// `Q`, each in turn (`PartsRetain`).
#[doc(hidden)]
pub trait PartsRetain<T, P, Q: Composition>: PartsKeep<T, P> {
    /// Take the parts' cells from the fresh `driver`, in protocol order.
    fn retain(driver: &mut Driver<Q>) -> Self::Retained;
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
                + PartsKeep<T, P, Retained = WithFirstCell<T, P, Self>>,
        {
            fn retain(driver: &mut Driver<Q>) -> Self::Retained {
                let first = <First<Self> as RetainPart<T, P, Q>>::retain(driver);
                <Rest<Self> as PartsRetain<T, P, Q>>::retain(driver).prepend(first)
            }
        }
    };
}

for_list_shapes!(parts_retain);

mod sealed {
    use core::marker::PhantomData;

    use nitori_driver::id::{False, NumberEq, Numbered, True};
    use nitori_hetero::list::{
        FullList, List1, List2, List3, List4, List5, List6, List7, for_list_shapes,
    };

    pub trait Sealed {}

    impl Sealed for True {}
    impl Sealed for False {}
    impl<R> Sealed for NextSegment<R> {}
    impl<H, I, Tail> Sealed for (H, I, Tail) {}

    pub struct Slot0;
    pub struct Slot1;
    pub struct Slot2;
    pub struct Slot3;
    pub struct Slot4;
    pub struct Slot5;
    pub struct Slot6;
    pub struct SlotNext<I>(PhantomData<I>);

    /// Sealed element projection inside `Retained` lists, replacing
    /// `nitori_hetero::list::At` so external crates cannot forge list indices.
    pub trait RetainedSlot<Idx>: Sealed {
        type Item;
        fn slot(&self) -> &Self::Item;
    }

    macro_rules! retained_slot_segment {
        ($shape:ident, $tail_idx:tt, $all:tt, [$(($item:ident, $slot:ident, $idx:tt)),+]) => {
            retained_slot_segment!(@head $shape, $tail_idx, $all);
            $(
                retained_slot_segment!(@arm $shape, $all, $item, $slot, $idx);
            )+
        };
        (@head $shape:ident, $tail_idx:tt, [$($ty:ident),+]) => {
            impl<$($ty,)+ R: FullList> Sealed for $shape<$($ty,)+ R> {}

            impl<$($ty,)+ R: FullList + RetainedSlot<I>, I> RetainedSlot<SlotNext<I>>
                for $shape<$($ty,)+ R>
            {
                type Item = R::Item;

                fn slot(&self) -> &Self::Item {
                    self.$tail_idx.slot()
                }
            }
        };
        (@arm $shape:ident, [$($ty:ident),+], $item:ident, $slot:ident, $idx:tt) => {
            impl<$($ty,)+ R: FullList> RetainedSlot<$slot> for $shape<$($ty,)+ R> {
                type Item = $item;

                fn slot(&self) -> &Self::Item {
                    &self.$idx
                }
            }
        };
    }

    retained_slot_segment!(List1, 1, [A], [(A, Slot0, 0)]);
    retained_slot_segment!(List2, 2, [A, B], [(A, Slot0, 0), (B, Slot1, 1)]);
    retained_slot_segment!(
        List3,
        3,
        [A, B, C],
        [(A, Slot0, 0), (B, Slot1, 1), (C, Slot2, 2)]
    );
    retained_slot_segment!(
        List4,
        4,
        [A, B, C, D],
        [(A, Slot0, 0), (B, Slot1, 1), (C, Slot2, 2), (D, Slot3, 3)]
    );
    retained_slot_segment!(
        List5,
        5,
        [A, B, C, D, E],
        [
            (A, Slot0, 0),
            (B, Slot1, 1),
            (C, Slot2, 2),
            (D, Slot3, 3),
            (E, Slot4, 4)
        ]
    );
    retained_slot_segment!(
        List6,
        6,
        [A, B, C, D, E, F],
        [
            (A, Slot0, 0),
            (B, Slot1, 1),
            (C, Slot2, 2),
            (D, Slot3, 3),
            (E, Slot4, 4),
            (F, Slot5, 5)
        ]
    );
    retained_slot_segment!(
        List7,
        7,
        [A, B, C, D, E, F, G],
        [
            (A, Slot0, 0),
            (B, Slot1, 1),
            (C, Slot2, 2),
            (D, Slot3, 3),
            (E, Slot4, 4),
            (F, Slot5, 5),
            (G, Slot6, 6)
        ]
    );

    /// Sealed part position lookup for retained records, decoupled from the
    /// open `crate::part::PartPosition` trait.
    pub trait RetainedPartPosition<O>: Sealed {
        type Index;
    }

    pub trait SegmentPosition<O>: Sealed {
        type Index;
    }

    pub struct NextSegment<R>(PhantomData<R>);

    impl<O, R: RetainedPartPosition<O>> SegmentPosition<O> for NextSegment<R> {
        type Index = SlotNext<R::Index>;
    }

    impl<O, H, I, Tail> SegmentPosition<O> for (H, I, Tail)
    where
        O: Numbered,
        H: Numbered<Number: NumberEq<O::Number>>,
        <H::Number as NumberEq<O::Number>>::Out: MatchPosition<O, H, I, Tail>,
    {
        type Index =
            <<H::Number as NumberEq<O::Number>>::Out as MatchPosition<O, H, I, Tail>>::Index;
    }

    pub trait MatchPosition<O, H, I, Tail>: Sealed {
        type Index;
    }

    impl<O, I, Tail> MatchPosition<O, O, I, Tail> for True {
        type Index = I;
    }

    impl<O, H, I, Tail: SegmentPosition<O>> MatchPosition<O, H, I, Tail> for False {
        type Index = Tail::Index;
    }

    macro_rules! retained_part_position {
        (empty $list:path) => {};
        (segment $krate:ident::list::$list:ident; $rest:ident $tail:ident; $(($part:ident $value:ident))+) => {
            impl<O, $($part,)+ $rest: FullList> RetainedPartPosition<O>
                for $krate::list::$list<$($part,)+ $rest>
            where
                retained_part_position!(@positions $rest [Slot0 Slot1 Slot2 Slot3 Slot4 Slot5 Slot6]; $($part),+): SegmentPosition<O>,
            {
                type Index = <retained_part_position!(
                    @positions $rest [Slot0 Slot1 Slot2 Slot3 Slot4 Slot5 Slot6]; $($part),+
                ) as SegmentPosition<O>>::Index;
            }
        };
        (@positions $rest:ident [$($unused:ident)*];) => { NextSegment<$rest> };
        (@positions $rest:ident [$slot:ident $($remaining:ident)*]; $head:ident $(, $part:ident)*) => {
            ($head, $slot,
                retained_part_position!(@positions $rest [$($remaining)*]; $($part),*))
        };
    }
    for_list_shapes!(retained_part_position);
}

/// A list of parts that contains `O` and finds its cell among theirs by
/// the part's place (`FindPartRetained`).
///
/// External crates cannot implement `FindPartRetained` to forge retained cells:
///
/// ```compile_fail,E0277
/// use nitori_hetero::list::List0;
/// use sakuya_connection::connection_driver::{
///     FindPartRetained, PartKeeps, PartsKeep, Retained,
/// };
///
/// struct EvilPart;
/// impl PartKeeps<(), List0> for EvilPart {
///     type Remains = ();
/// }
///
/// impl PartsKeep<(), List0> for EvilPart {
///     type Retained = List0;
/// }
///
/// impl FindPartRetained<EvilPart, (), List0> for EvilPart {
///     fn find(_: &List0) -> &Retained<()> {
///         unreachable!()
///     }
/// }
/// ```
///
/// Colliding `Numbered::Number` and `PartKeeps::Remains` with a part in `P`
/// still cannot satisfy `FindPartRetained` without type equality:
///
/// ```compile_fail,E0277
/// use nitori_driver::id::Numbered;
/// use sakuya_connection::{
///     connection_driver::{FindPartRetained, PartKeeps},
///     v1::{self, Choices},
/// };
/// use sakuya_wire::parts::List;
///
/// struct EvilPart;
/// impl Numbered for EvilPart {
///     type Number = <v1::Part as Numbered>::Number;
/// }
/// impl<T, P> PartKeeps<T, P> for EvilPart
/// where
///     v1::Part: PartKeeps<T, P>,
/// {
///     type Remains = <v1::Part as PartKeeps<T, P>>::Remains;
/// }
///
/// fn require<T: Choices, O: PartKeeps<T, List![v1::Part]>>()
/// where
///     List![v1::Part]: FindPartRetained<O, T, List![v1::Part]>,
/// {
/// }
///
/// fn forge<T: Choices>() {
///     require::<T, EvilPart>();
/// }
/// ```
#[doc(hidden)]
pub trait FindPartRetained<O: PartKeeps<T, P>, T, P>: PartsKeep<T, P> + sealed::Sealed {
    /// Borrow the cell of `O` among these parts' cells.
    fn find(outside: &Self::Retained) -> &Retained<O::Remains>;
}

impl<O, T, P, L> FindPartRetained<O, T, P> for L
where
    O: PartKeeps<T, P>,
    L: PartsKeep<T, P> + sealed::RetainedPartPosition<O> + sealed::Sealed,
    L::Retained: sealed::RetainedSlot<L::Index, Item = Retained<O::Remains>>,
{
    fn find(outside: &Self::Retained) -> &Retained<O::Remains> {
        <L::Retained as sealed::RetainedSlot<L::Index>>::slot(outside)
    }
}

/// A list of parts that finds the cell of its first part, the
/// connection's base part, first among theirs (`BasePartRetained`).
///
/// External crates cannot implement `BasePartRetained` to forge the base cell:
///
/// ```compile_fail,E0277
/// use nitori_hetero::list::List0;
/// use sakuya_connection::connection_driver::{BasePartRetained, PartsKeep, Retained};
///
/// struct EvilList;
/// impl PartsKeep<(), EvilList> for EvilList {
///     type Retained = List0;
/// }
///
/// impl BasePartRetained<(), EvilList> for EvilList {
///     type Remains = ();
///     fn base(_: &List0) -> &Retained<()> {
///         unreachable!()
///     }
/// }
/// ```
#[doc(hidden)]
pub trait BasePartRetained<T, P>: PartsKeep<T, P> + sealed::Sealed {
    /// What the base part keeps.
    type Remains: 'static;

    /// Borrow the base part's cell among these parts' cells.
    fn base(outside: &Self::Retained) -> &Retained<Self::Remains>;
}

impl<T, P, L> BasePartRetained<T, P> for L
where
    L: PartsKeep<T, P> + NonEmpty<Head: PartKeeps<T, P>> + sealed::Sealed,
    L::Retained: sealed::RetainedSlot<sealed::Slot0, Item = Retained<PartRemains<T, P, First<L>>>>,
{
    type Remains = PartRemains<T, P, First<L>>;

    fn base(outside: &Self::Retained) -> &Retained<Self::Remains> {
        <L::Retained as sealed::RetainedSlot<sealed::Slot0>>::slot(outside)
    }
}
