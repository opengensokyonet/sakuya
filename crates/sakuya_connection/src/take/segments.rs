//! Borrowing and reassembling canonical list segments.

use nitori_hetero::{
    list::{FullList, NonEmpty, for_list_shapes},
    position::Next,
};

use super::*;
use crate::component::NonemptyComponentTypeList;

type TailOf<L> = <L as NonEmpty>::Tail;

macro_rules! take_reads {
    (empty $empty:path) => {};
    (segment $root:ident::list::$shape:ident; $rest:ident $tail:ident;
        ($head:ident $first:ident) $(($item:ident $pos:ident))*
    ) => {
        #[allow(non_camel_case_types)]
        impl<'a, V, $head: 'a, $($item: 'a,)* I, $($pos,)* $rest: FullList, Positions: FullList>
            TakeEach<'a, $root::list::$shape<$head, $($item,)* $rest>,
                $root::list::$shape<I, $($pos,)* Positions>> for V
        where
            V: TakeAt<'a, $head, I>,
            $root::list::$shape<$head, $($item,)* $rest>: NonemptyRefsOf<'a, Head = $head>,
            <V as TakeAt<'a, $head, I>>::Rest: TakeEach<'a,
                TailOf<$root::list::$shape<$head, $($item,)* $rest>>,
                TailOf<$root::list::$shape<I, $($pos,)* Positions>>>,
        {
            type Rest = <<V as TakeAt<'a, $head, I>>::Rest as TakeEach<'a,
                TailOf<$root::list::$shape<$head, $($item,)* $rest>>,
                TailOf<$root::list::$shape<I, $($pos,)* Positions>>>>::Rest;

            #[inline]
            #[allow(private_interfaces)]
            fn take_each(
                self, sink: Sink<'a>,
            ) -> (<$root::list::$shape<$head, $($item,)* $rest> as RefsOf<'a>>::Out, Self::Rest) {
                let (head, rest) = <V as TakeAt<'a, $head, I>>::take_at(self);
                let head = ComponentMut::new(head, sink, <V as TakeAt<'a, $head, I>>::AT);
                let (tail, rest) = rest.take_each(sink);
                let taken = <$root::list::$shape<$head, $($item,)* $rest> as NonemptyRefsOf<'a>>::join_taken(head, tail);
                (taken, rest)
            }
        }

        #[allow(non_camel_case_types)]
        impl<V, $head: 'static, $($item: 'static,)* I, $($pos,)* $rest: FullList + ComponentTypeList, Positions: FullList>
            ReadEach<$root::list::$shape<$head, $($item,)* $rest>,
                $root::list::$shape<I, $($pos,)* Positions>> for V
        where
            $root::list::$shape<$head, $($item,)* $rest>: NonemptyComponentTypeList<Head = $head>,
            V: GetAt<$head, I> + ReadEach<
                TailOf<$root::list::$shape<$head, $($item,)* $rest>>,
                TailOf<$root::list::$shape<I, $($pos,)* Positions>>>,
        {
            #[inline]
            fn read_each(&self) -> <$root::list::$shape<$head, $($item,)* $rest> as ComponentTypeList>::Refs<'_> {
                <$root::list::$shape<$head, $($item,)* $rest> as NonemptyComponentTypeList>::join_refs(
                    self.get_at(),
                    <V as ReadEach<
                        TailOf<$root::list::$shape<$head, $($item,)* $rest>>,
                        TailOf<$root::list::$shape<I, $($pos,)* Positions>>>>::read_each(self),
                )
            }
        }
    };
}
for_list_shapes!(take_reads);

#[doc(hidden)]
pub trait NonemptyRefsOf<'a>: RefsOf<'a> + NonEmpty<Head: 'a, Tail: RefsOf<'a>> {
    fn join_taken(
        head: ComponentMut<'a, Self::Head>,
        tail: <Self::Tail as RefsOf<'a>>::Out,
    ) -> Self::Out;
}

#[doc(hidden)]
pub trait FullRefsOf<'a>: RefsOf<'a, Out = Self::FullOut> {
    type FullOut: FullList;
}

impl<'a> FullRefsOf<'a> for List0 {
    type FullOut = List0;
}

#[doc(hidden)]
pub trait FullOptionalRefs: OptionalRefs {
    type FullOptional<'a>: FullList;
    fn spread_full<'a>(refs: Option<<Self as RefsOf<'a>>::Out>) -> Self::FullOptional<'a>
    where
        Self: 'a;
    fn reborrow_full<'s, 'a: 's>(refs: &'s mut Self::FullOptional<'a>) -> Self::FullOptional<'s>;
}

impl FullOptionalRefs for List0 {
    type FullOptional<'a> = List0;
    fn spread_full<'a>(_: Option<List0>) -> List0
    where
        Self: 'a,
    {
        List0
    }
    fn reborrow_full<'s, 'a: 's>(_: &'s mut List0) -> List0 {
        List0
    }
}

#[doc(hidden)]
pub trait FullReborrow<'s>: Reborrow<'s, Out = Self::FullOut> {
    type FullOut: FullList;
}

impl<'s> FullReborrow<'s> for List0 {
    type FullOut = List0;
}

#[doc(hidden)]
pub trait ReborrowSlot<'s> {
    type Out;
    fn reborrow_slot(&'s mut self) -> Self::Out;
}

impl<'s, X: 's> ReborrowSlot<'s> for &mut X {
    type Out = &'s mut X;
    fn reborrow_slot(&'s mut self) -> Self::Out {
        self
    }
}

impl<'s, X: 's> ReborrowSlot<'s> for Option<ComponentMut<'_, X>> {
    type Out = Option<ComponentMut<'s, X>>;
    fn reborrow_slot(&'s mut self) -> Self::Out {
        self.as_mut().map(ComponentMut::reborrow)
    }
}

impl<'s> ReborrowSlot<'s> for TakenOut {
    type Out = TakenOut;
    fn reborrow_slot(&'s mut self) -> Self::Out {
        TakenOut
    }
}

macro_rules! loan_segments {
    (@ignore $value:ident) => { _ };
    (empty $empty:path) => {};
    (segment $root:ident::list::$shape:ident; $rest:ident $tail:ident;
        $(($ty:ident $slot:ident))+
    ) => {
        impl<'a, $($ty,)+ $rest: FullList> RefsOf<'a> for $root::list::$shape<$($ty,)+ $rest>
        where
            Self: NonEmpty<Head: 'a, Tail: RefsOf<'a>>,
        {
            type Out = <<<Self as NonEmpty>::Tail as RefsOf<'a>>::Out as List>::Prepended<ComponentMut<'a, <Self as NonEmpty>::Head>>;
        }

        impl<'a, $($ty,)+ $rest: FullList> NonemptyRefsOf<'a> for $root::list::$shape<$($ty,)+ $rest>
        where
            Self: NonEmpty<Head: 'a, Tail: RefsOf<'a>>,
        {
            fn join_taken(head: ComponentMut<'a, Self::Head>, tail: <Self::Tail as RefsOf<'a>>::Out) -> Self::Out {
                tail.prepend(head)
            }
        }

        impl<$($ty: 'static,)+ $rest> OptionalRefs for $root::list::$shape<$($ty,)+ $rest>
        where
            $rest: FullList + FullOptionalRefs,
            for<'a> $rest: FullRefsOf<'a>,
            for<'a> Self: RefsOf<'a, Out = $root::list::$shape<
                $(ComponentMut<'a, $ty>,)+ <$rest as FullRefsOf<'a>>::FullOut
            >>,
        {
            type Optional<'a> = $root::list::$shape<
                $(Option<ComponentMut<'a, $ty>>,)+ $rest::FullOptional<'a>
            >;
            fn spread<'a>(refs: Option<<Self as RefsOf<'a>>::Out>) -> Self::Optional<'a> where Self: 'a {
                match refs {
                    Some($root::list::$shape($($slot,)+ $tail)) =>
                        $root::list::$shape($(Some($slot),)+ $rest::spread_full(Some($tail))),
                    None => $root::list::$shape(
                        $({ let _ = core::marker::PhantomData::<$ty>; None },)+
                        $rest::spread_full(None),
                    ),
                }
            }
            fn reborrow<'s, 'a: 's>(refs: &'s mut Self::Optional<'a>) -> Self::Optional<'s> {
                let $root::list::$shape($($slot,)+ $tail) = refs;
                $root::list::$shape(
                    $($slot.as_mut().map(ComponentMut::reborrow),)+
                    $rest::reborrow_full($tail),
                )
            }
        }

        impl<'s, $($ty: ReborrowSlot<'s>,)+ $rest: FullList + FullReborrow<'s>> Reborrow<'s>
            for $root::list::$shape<$($ty,)+ $rest>
        {
            type Out = $root::list::$shape<$($ty::Out,)+ $rest::FullOut>;
            fn reborrow(&'s mut self) -> Self::Out {
                let Self($($slot,)+ $tail) = self;
                $root::list::$shape($($slot.reborrow_slot(),)+ $tail.reborrow())
            }
        }

        impl<'a, $($ty: 'a,)+ $rest: FullList + FullShareEach> ShareEach
            for $root::list::$shape<$(ComponentMut<'a, $ty>,)+ $rest>
        {
            type Out = $root::list::$shape<$(&'a $ty,)+ $rest::FullOut>;
            fn share_each(self) -> Self::Out {
                let Self($($slot,)+ $tail) = self;
                $root::list::$shape($(&*$slot.value,)+ $tail.share_each())
            }
        }

        impl<I, $($ty,)+ $rest: FullList> PositionIndex<$root::list::$shape<$($ty,)+ $rest>> for Next<I>
        where
            I: PositionIndex<$rest>,
        {
            const VALUE: usize =
                <$root::list::$shape<$($ty,)+ $rest> as List>::LEN - $rest::LEN + I::VALUE;
        }

        impl<'a, X: 'a, I, $($ty,)+ $rest> TakeAt<'a, X, Next<I>>
            for $root::list::$shape<$($ty,)+ $rest>
        where
            $rest: FullList + TakeAt<'a, X, I, Rest: FullList>,
        {
            type Rest = $root::list::$shape<$($ty,)+ $rest::Rest>;
            const AT: usize = Self::LEN - $rest::LEN + $rest::AT;
            fn take_at(self) -> (&'a mut X, Self::Rest) {
                let Self($($slot,)+ $tail) = self;
                let (value, tail) = $tail.take_at();
                (value, $root::list::$shape($($slot,)+ tail))
            }
        }

        impl<X, I, $($ty,)+ $rest: FullList + GetAt<X, I>> GetAt<X, Next<I>>
            for $root::list::$shape<$($ty,)+ $rest>
        {
            const AT: usize = Self::LEN - $rest::LEN + $rest::AT;
            fn get_at(&self) -> &X {
                let Self($(loan_segments!(@ignore $slot),)+ $tail) = self;
                $tail.get_at()
            }
            fn get_at_mut(&mut self) -> &mut X {
                let Self($(loan_segments!(@ignore $slot),)+ $tail) = self;
                $tail.get_at_mut()
            }
        }

        impl<X, I, $($ty,)+ $rest: FullList + GetOptionalAt<X, I>> GetOptionalAt<X, Next<I>>
            for $root::list::$shape<$($ty,)+ $rest>
        {
            const AT: usize = Self::LEN - $rest::LEN + $rest::AT;
            fn get_optional_at_mut(&mut self) -> Option<ComponentMut<'_, X>> {
                let Self($(loan_segments!(@ignore $slot),)+ $tail) = self;
                $tail.get_optional_at_mut()
            }
        }

        loan_segments!(@slots $root $shape $rest $tail [0 1 2 3 4 5 6] [];
            $(($ty $slot))+
        );
        loan_segments!(@full $root $shape $rest [$($ty),+]);
    };
    (@slots $root:ident $shape:ident $rest:ident $tail:ident
        [$at:tt $($positions:tt)*] [$(($prior:ident $left:ident))*];
        ($ty:ident $slot:ident) $(($after:ident $right:ident))*
    ) => {
        impl<'a, X: 'a, $($prior,)* $($after,)* $rest: FullList> TakeAt<'a, X, In<$at>>
            for $root::list::$shape<$($prior,)* &'a mut X, $($after,)* $rest>
        {
            type Rest = $root::list::$shape<$($prior,)* TakenOut, $($after,)* $rest>;
            const AT: usize = $at;
            fn take_at(self) -> (&'a mut X, Self::Rest) {
                let Self($($left,)* $slot, $($right,)* $tail) = self;
                ($slot, $root::list::$shape($($left,)* TakenOut, $($right,)* $tail))
            }
        }
        impl<X, $($prior,)* $($after,)* $rest: FullList> GetAt<X, In<$at>>
            for $root::list::$shape<$($prior,)* &mut X, $($after,)* $rest>
        {
            const AT: usize = $at;
            fn get_at(&self) -> &X {
                self.$at
            }
            fn get_at_mut(&mut self) -> &mut X {
                self.$at
            }
        }
        impl<X, $($prior,)* $($after,)* $rest: FullList> GetOptionalAt<X, In<$at>>
            for $root::list::$shape<$($prior,)* Option<ComponentMut<'_, X>>, $($after,)* $rest>
        {
            const AT: usize = $at;
            fn get_optional_at_mut(&mut self) -> Option<ComponentMut<'_, X>> {
                self.$at.as_mut().map(ComponentMut::reborrow)
            }
        }
        loan_segments!(@slots $root $shape $rest $tail [$($positions)*]
            [$(($prior $left))* ($ty $slot)]; $(($after $right))*
        );
    };
    (@slots $root:ident $shape:ident $rest:ident $tail:ident
        [$($positions:tt)*] [$($done:tt)*];
    ) => {};
    (@full $root:ident List7 $rest:ident [$($ty:ident),+]) => {
        impl<'a, $($ty,)+ $rest: FullList> FullRefsOf<'a>
            for $root::list::List7<$($ty,)+ $rest>
        where
            Self: RefsOf<'a, Out: FullList>,
        {
            type FullOut = <Self as RefsOf<'a>>::Out;
        }

        impl<$($ty: 'static,)+ $rest> FullOptionalRefs for $root::list::List7<$($ty,)+ $rest>
        where
            $rest: FullList + FullOptionalRefs,
            for<'a> $rest: FullRefsOf<'a>,
            for<'a> Self: RefsOf<'a, Out = $root::list::List7<
                $(ComponentMut<'a, $ty>,)+ <$rest as FullRefsOf<'a>>::FullOut
            >>,
        {
            type FullOptional<'a> = <Self as OptionalRefs>::Optional<'a>;
            fn spread_full<'a>(refs: Option<<Self as RefsOf<'a>>::Out>) -> Self::FullOptional<'a> where Self: 'a {
                Self::spread(refs)
            }
            fn reborrow_full<'s, 'a: 's>(
                refs: &'s mut Self::FullOptional<'a>,
            ) -> Self::FullOptional<'s> {
                Self::reborrow(refs)
            }
        }

        impl<'s, $($ty: ReborrowSlot<'s>,)+ $rest: FullList + FullReborrow<'s>> FullReborrow<'s>
            for $root::list::List7<$($ty,)+ $rest>
        {
            type FullOut = <Self as Reborrow<'s>>::Out;
        }

        impl<'a, $($ty: 'a,)+ $rest: FullList + FullShareEach> FullShareEach
            for $root::list::List7<$(ComponentMut<'a, $ty>,)+ $rest>
        {
            type FullOut = <Self as ShareEach>::Out;
        }
    };
    (@full $root:ident $shape:ident $rest:ident [$($ty:ident),+]) => {};
}

pub(crate) trait FullShareEach: ShareEach<Out = Self::FullOut> {
    type FullOut: FullList;
}

impl FullShareEach for List0 {
    type FullOut = List0;
}

for_list_shapes!(loan_segments);
