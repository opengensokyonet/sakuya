//! Extension frame-writer columns lent during slot 5 of the v1 send path.

use nitori_driver::{
    need::{
        At, AtTarget, ExactlyOne, FromPart, MemberNeed, Mut, Need, Optional, Pos, Ref, Shape,
        Single, SingleView, Under, View,
    },
    nitori_hetero::{for_list_shapes, list::List0, list::List7},
};

/// Optional extension writer columns lent as slot 5 of
/// [`DeclaredSendPathLoan`](super::DeclaredSendPathLoan)'s fill phase.
///
/// Currently supports at most 14 extension writers (two 7-item segments, bounded
/// by the underlying `nitori_driver` list tail recursion boundary).
#[doc(hidden)]
pub trait SendExtraWriter: Need {
    type Loan<'a>;

    fn reborrow_loan<'s>(loan: &'s mut Self::Loan<'_>) -> Self::Loan<'s>;
}

/// Extracts [`SendExtraWriter::Loan`] from slot 5's view once its `Under` shape is fixed.
#[doc(hidden)]
pub trait ExtractSendExtraWriter<P: Pos>: SendExtraWriter {
    fn extract_extra<'a>(view: View<'a, Self, P>) -> Self::Loan<'a>;
}

/// Maps `Under`'s member view shape (`Optional` or `Single`) into an optional extension loan.
#[doc(hidden)]
pub trait ExtractUnderShape<V>: Shape {
    fn extract_under<'a>(out: Self::Out<'a, V>) -> Option<V>;
}

impl<V> ExtractUnderShape<V> for Optional {
    fn extract_under<'a>(out: Option<V>) -> Option<V> {
        out
    }
}

impl<V> ExtractUnderShape<V> for Single {
    fn extract_under<'a>(out: SingleView<V>) -> Option<V> {
        Some(out.into_inner())
    }
}

impl<Q: 'static> SendExtraWriter for Mut<Q> {
    type Loan<'a> = &'a mut Q;

    fn reborrow_loan<'s>(loan: &'s mut Self::Loan<'_>) -> Self::Loan<'s> {
        &mut **loan
    }
}

impl<Q: 'static, P: Pos> ExtractSendExtraWriter<P> for Mut<Q> {
    fn extract_extra<'a>(view: View<'a, Self, P>) -> Self::Loan<'a> {
        view
    }
}

impl<Q: 'static> SendExtraWriter for Ref<Q> {
    type Loan<'a> = &'a Q;

    fn reborrow_loan<'s>(loan: &'s mut Self::Loan<'_>) -> Self::Loan<'s> {
        *loan
    }
}

impl<Q: 'static, P: Pos> ExtractSendExtraWriter<P> for Ref<Q> {
    fn extract_extra<'a>(view: View<'a, Self, P>) -> Self::Loan<'a> {
        view
    }
}

impl<B: AtTarget<Count = ExactlyOne> + 'static, T: SendExtraWriter> SendExtraWriter for At<B, T> {
    type Loan<'a> = T::Loan<'a>;

    fn reborrow_loan<'s>(loan: &'s mut Self::Loan<'_>) -> Self::Loan<'s> {
        T::reborrow_loan(loan)
    }
}

impl<B: AtTarget<Count = ExactlyOne> + 'static, T: ExtractSendExtraWriter<P::Inner>, P: Pos>
    ExtractSendExtraWriter<P> for At<B, T>
{
    fn extract_extra<'a>(view: View<'a, Self, P>) -> Self::Loan<'a> {
        T::extract_extra(view)
    }
}

impl<Part: 'static, N: SendExtraWriter> SendExtraWriter for FromPart<Part, N> {
    type Loan<'a> = N::Loan<'a>;

    fn reborrow_loan<'s>(loan: &'s mut Self::Loan<'_>) -> Self::Loan<'s> {
        N::reborrow_loan(loan)
    }
}

impl<Part: 'static, N: ExtractSendExtraWriter<P>, P: Pos> ExtractSendExtraWriter<P>
    for FromPart<Part, N>
{
    fn extract_extra<'a>(view: View<'a, Self, P>) -> Self::Loan<'a> {
        N::extract_extra(view)
    }
}

/// Extracts `Option<Self::Loan<'a>>` from an `Under<Anchor, Self>` member collection.
#[doc(hidden)]
pub trait UnderMemberExtra<P: Pos>: MemberNeed + SendExtraWriter {
    fn extract_under_member<'a>(collected: Self::Collected<'a, P>) -> Option<Self::Loan<'a>>;
}

impl<Q: 'static, P: Pos> UnderMemberExtra<P> for Mut<Q>
where
    P::Shape: for<'a> ExtractUnderShape<&'a mut Q>,
{
    fn extract_under_member<'a>(collected: Self::Collected<'a, P>) -> Option<Self::Loan<'a>> {
        <P::Shape as ExtractUnderShape<_>>::extract_under(collected)
    }
}

impl<Q: 'static, P: Pos> UnderMemberExtra<P> for Ref<Q>
where
    P::Shape: for<'a> ExtractUnderShape<&'a Q>,
{
    fn extract_under_member<'a>(collected: Self::Collected<'a, P>) -> Option<Self::Loan<'a>> {
        <P::Shape as ExtractUnderShape<_>>::extract_under(collected)
    }
}

impl<B, T, P> UnderMemberExtra<P> for At<B, T>
where
    B: AtTarget<Count = ExactlyOne> + 'static,
    T: ExtractSendExtraWriter<<P::Inner as Pos>::Inner>,
    P: Pos,
    P::Shape: for<'a> ExtractUnderShape<View<'a, T, <P::Inner as Pos>::Inner>>,
{
    fn extract_under_member<'a>(collected: Self::Collected<'a, P>) -> Option<Self::Loan<'a>> {
        <P::Shape as ExtractUnderShape<_>>::extract_under(collected).map(T::extract_extra)
    }
}

impl<Part, N, P> UnderMemberExtra<P> for FromPart<Part, N>
where
    Part: 'static,
    N: MemberNeed + ExtractSendExtraWriter<P::Inner>,
    P: Pos,
    P::Shape: for<'a> ExtractUnderShape<View<'a, N, P::Inner>>,
{
    fn extract_under_member<'a>(collected: Self::Collected<'a, P>) -> Option<Self::Loan<'a>> {
        <P::Shape as ExtractUnderShape<_>>::extract_under(collected).map(N::extract_extra)
    }
}

impl<Anchor, T, P> UnderMemberExtra<P> for Under<Anchor, T>
where
    Anchor: 'static,
    T: UnderMemberExtra<P::Inner>,
    P: Pos,
    P::Shape: for<'a> ExtractUnderShape<View<'a, Under<Anchor, T>, P::Inner>>,
{
    fn extract_under_member<'a>(collected: Self::Collected<'a, P>) -> Option<Self::Loan<'a>> {
        <P::Shape as ExtractUnderShape<_>>::extract_under(collected).map(T::extract_under_member)
    }
}

impl<Anchor: 'static, T: MemberNeed + SendExtraWriter> SendExtraWriter for Under<Anchor, T> {
    type Loan<'a> = Option<T::Loan<'a>>;

    fn reborrow_loan<'s>(loan: &'s mut Self::Loan<'_>) -> Self::Loan<'s> {
        loan.as_mut().map(T::reborrow_loan)
    }
}

impl<Anchor: 'static, T: UnderMemberExtra<P>, P: Pos> ExtractSendExtraWriter<P>
    for Under<Anchor, T>
{
    fn extract_extra<'a>(view: View<'a, Self, P>) -> Self::Loan<'a> {
        T::extract_under_member(view)
    }
}

macro_rules! send_extra_list {
    (empty $empty:path) => {
        impl SendExtraWriter for $empty {
            type Loan<'a> = $empty;

            fn reborrow_loan<'s>(_: &'s mut Self::Loan<'_>) -> Self::Loan<'s> {
                $empty
            }
        }

        impl<P: Pos> ExtractSendExtraWriter<P> for $empty {
            fn extract_extra<'a>(_: View<'a, Self, P>) -> Self::Loan<'a> {
                $empty
            }
        }
    };
    (segment $krate:ident::list::$shape:ident; $r:ident $tail:ident; $(($ty:ident $val:ident))+) => {
        send_extra_list!(@depth
            [$krate::list::$shape] $tail [$(($ty $val))+]
            tail [List0] [] [] [List0]
            reborrow [List0]
            tail_mode [empty]
        );
        send_extra_list!(@depth
            [$krate::list::$shape] $tail [$(($ty $val))+]
            tail [List7<T0, T1, T2, T3, T4, T5, T6, List0>]
            [T0, T1, T2, T3, T4, T5, T6]
            [
                T0: SendExtraWriter, T1: SendExtraWriter, T2: SendExtraWriter,
                T3: SendExtraWriter, T4: SendExtraWriter, T5: SendExtraWriter,
                T6: SendExtraWriter,
            ]
            [List7<T0::Loan<'a>, T1::Loan<'a>, T2::Loan<'a>, T3::Loan<'a>, T4::Loan<'a>, T5::Loan<'a>, T6::Loan<'a>, List0>]
            reborrow [<List7<T0, T1, T2, T3, T4, T5, T6, List0> as SendExtraWriter>::reborrow_loan($tail)]
            tail_mode [list7 (T0 t0) (T1 t1) (T2 t2) (T3 t3) (T4 t4) (T5 t5) (T6 t6)]
        );
    };
    (
        @depth [$($shape:tt)+] $tail:ident [$(($ty:ident $val:ident))+]
        tail [$tail_ty:ty]
        [$($tail_params:ident),*]
        [$($tail_bounds:tt)*]
        [$loan_a:ty]
        reborrow [$reborrow_tail:expr]
        tail_mode $tail_mode:tt
    ) => {
        impl<$($ty: SendExtraWriter,)+ $($tail_params,)*> SendExtraWriter
            for $($shape)+<$($ty,)+ $tail_ty>
        where
            $($tail_bounds)*
        {
            type Loan<'a> = $($shape)+<$($ty::Loan<'a>,)+ $loan_a>;

            fn reborrow_loan<'s>(loan: &'s mut Self::Loan<'_>) -> Self::Loan<'s> {
                let $($shape)+($($val,)+ $tail) = loan;
                let _ = $tail;
                $($shape)+($($ty::reborrow_loan($val),)+ $reborrow_tail)
            }
        }

        send_extra_list!(
            @extract [$($shape)+] $tail [P] [] [] [$(($ty $val))+] [$(($ty $val))+]
            $tail_mode
        );
    };
    (
        @extract [$($shape:tt)+] $tail:ident [$pos:ty]
        [$($bounds:tt)*] [$($exprs:expr),*]
        [($head_ty:ident $head_val:ident) $($rest:tt)*] $items:tt
        $tail_mode:tt
    ) => {
        send_extra_list!(
            @extract [$($shape)+] $tail [<$pos as Pos>::Tail]
            [$($bounds)* $head_ty: ExtractSendExtraWriter<<$pos as Pos>::Head>,]
            [$($exprs,)* $head_ty::extract_extra($head_val)]
            [$($rest)*] $items
            $tail_mode
        );
    };
    (
        @extract [$($shape:tt)+] $tail:ident [$tail_pos:ty]
        [$($bounds:tt)*] [$($exprs:expr),*] [] [$(($ty:ident $val:ident))+]
        [empty]
    ) => {
        impl<P: Pos, $($ty: SendExtraWriter,)+> ExtractSendExtraWriter<P>
            for $($shape)+<$($ty,)+ List0>
        where
            $($bounds)*
        {
            fn extract_extra<'a>(view: View<'a, Self, P>) -> Self::Loan<'a> {
                let $($shape)+($($val,)+ $tail) = view;
                let _ = $tail;
                $($shape)+($($exprs,)* List0)
            }
        }
    };
    (
        @extract [$($shape:tt)+] $tail:ident [$tail_pos:ty]
        [$($bounds:tt)*] [$($exprs:expr),*] [] [$(($ty:ident $val:ident))+]
        [list7 $(($t_ty:ident $t_val:ident))+]
    ) => {
        send_extra_list!(
            @extract_tail [$($shape)+] $tail [$tail_pos]
            [$($bounds)*] [$($exprs),*] [$(($ty $val))+]
            [$(($t_ty $t_val))+] [$(($t_ty $t_val))+] [] []
        );
    };
    (
        @extract_tail [$($shape:tt)+] $tail:ident [$pos:ty]
        [$($bounds:tt)*] [$($exprs:expr),*] $items:tt
        [($t_head:ident $t_val:ident) $($t_rest:tt)*] $t_all:tt
        [$($t_bounds:tt)*] [$($t_exprs:expr),*]
    ) => {
        send_extra_list!(
            @extract_tail [$($shape)+] $tail [<$pos as Pos>::Tail]
            [$($bounds)*] [$($exprs),*] $items
            [$($t_rest)*] $t_all
            [$($t_bounds)* $t_head: ExtractSendExtraWriter<<$pos as Pos>::Head>,]
            [$($t_exprs,)* $t_head::extract_extra($t_val)]
        );
    };
    (
        @extract_tail [$($shape:tt)+] $tail:ident [$end_pos:ty]
        [$($bounds:tt)*] [$($exprs:expr),*] [$(($ty:ident $val:ident))+]
        [] [$(($t_ty:ident $t_val:ident))+]
        [$($t_bounds:tt)*] [$($t_exprs:expr),*]
    ) => {
        impl<P: Pos, $($ty: SendExtraWriter,)+ $($t_ty: SendExtraWriter,)+> ExtractSendExtraWriter<P>
            for $($shape)+<$($ty,)+ List7<$($t_ty,)+ List0>>
        where
            $($bounds)*
            $($t_bounds)*
        {
            fn extract_extra<'a>(view: View<'a, Self, P>) -> Self::Loan<'a> {
                let $($shape)+($($val,)+ List7($($t_val,)+ _)) = view;
                $($shape)+($($exprs,)* List7($($t_exprs,)* List0))
            }
        }
    };
}

for_list_shapes!(send_extra_list);

#[cfg(test)]
mod tests {
    use nitori_driver::need::{
        At, EmptyPos, FromPart, Mut, Optional, Ref, Single, SingleView, TreePosition, Under,
    };
    use nitori_hetero::{
        List,
        list::{At as ListAt, list},
        position::{In, Next},
    };

    use super::{ExtractSendExtraWriter, SendExtraWriter};

    #[derive(nitori_driver::id::Numbered)]
    struct TestAnchor;

    #[derive(nitori_driver::id::Numbered)]
    struct TestPart;

    #[test]
    fn single_extra_writer_needs_extract_and_reborrow() {
        let mut a = 1u8;
        let b = 2u16;
        let mut c = 3u32;
        let mut d = 4u64;
        let mut e = 5i16;
        let mut f = 6i32;

        type Extra = List![
            Mut<u8>,
            Ref<u16>,
            Under<TestAnchor, Mut<u32>>,
            Under<TestAnchor, Mut<u64>>,
            At<TestAnchor, Mut<i16>>,
            FromPart<TestPart, Mut<i32>>,
        ];
        type P = List![
            EmptyPos,
            EmptyPos,
            TreePosition<Optional, EmptyPos>,
            TreePosition<Single, EmptyPos>,
            EmptyPos,
            EmptyPos,
        ];

        let mut loan = <Extra as ExtractSendExtraWriter<P>>::extract_extra(list![
            &mut a,
            &b,
            Some(&mut c),
            SingleView::new(&mut d),
            &mut e,
            &mut f,
        ]);

        {
            let mut reborrowed = <Extra as SendExtraWriter>::reborrow_loan(&mut loan);
            **ListAt::<In<0>>::at_mut(&mut reborrowed) += 10;
            assert_eq!(**ListAt::<In<1>>::at(&reborrowed), 2);
            *ListAt::<In<2>>::at_mut(&mut reborrowed)
                .as_deref_mut()
                .unwrap() += 20;
            *ListAt::<In<3>>::at_mut(&mut reborrowed)
                .as_deref_mut()
                .unwrap() += 30;
            **ListAt::<In<4>>::at_mut(&mut reborrowed) += 40;
            **ListAt::<In<5>>::at_mut(&mut reborrowed) += 50;
        }

        assert_eq!((a, b, c, d, e, f), (11, 2, 23, 34, 45, 56));
    }

    #[test]
    fn extra_writer_list_crosses_seven_item_segment_boundary() {
        let mut values = [0u8, 1, 2, 3, 4, 5, 6, 7, 8];
        let [v0, v1, v2, v3, v4, v5, v6, v7, v8] = values.each_mut();

        type Extra = List![
            Mut<u8>,
            Mut<u8>,
            Mut<u8>,
            Mut<u8>,
            Mut<u8>,
            Mut<u8>,
            Mut<u8>,
            Under<TestAnchor, Mut<u8>>,
            Mut<u8>,
        ];
        type P = List![
            EmptyPos,
            EmptyPos,
            EmptyPos,
            EmptyPos,
            EmptyPos,
            EmptyPos,
            EmptyPos,
            TreePosition<Optional, EmptyPos>,
            EmptyPos,
        ];

        let mut loan = <Extra as ExtractSendExtraWriter<P>>::extract_extra(list![
            v0,
            v1,
            v2,
            v3,
            v4,
            v5,
            v6,
            Some(v7),
            v8,
        ]);

        {
            let mut reborrowed = <Extra as SendExtraWriter>::reborrow_loan(&mut loan);
            **ListAt::<In<0>>::at_mut(&mut reborrowed) += 100;
            *ListAt::<Next<In<5>>>::at_mut(&mut reborrowed)
                .as_deref_mut()
                .unwrap() += 100;
            **ListAt::<Next<In<6>>>::at_mut(&mut reborrowed) += 100;
        }

        assert_eq!(values, [100, 1, 2, 3, 4, 5, 6, 107, 108]);
    }
}
