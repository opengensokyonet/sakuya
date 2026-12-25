//! Short loans for passing an item to its protocol part's contribution.

use nitori_driver::{
    capability::{Capability, Contribute, DispatchRun},
    need::{BranchList, BranchSource, Cap, Pos, Sequential},
};
use nitori_hetero::{
    for_list_sum_shapes,
    list::{FullList, List0},
    sum::{FullSum, Sum0},
};
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_wire_v1::frame::set::FrameSet;

use crate::{
    clock::InstantOf,
    dispatch::DispatchFacts,
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    feedback::{FeedbackRunOf, FeedbackSummariesOf, FeedbackSummaryOf},
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    v1::{Choices, driver_declarations::Contributed},
};

/// Dispatches one decoded frame through a composition's frame capability.
#[doc(hidden)]
pub trait DispatchFrameCapability<T: Choices, P>: Capability
where
    P: FrameSet + crate::dispatch::FrameFieldsErrors<P> + LogicalPathKeys + ConnectionErrorsOf,
{
    fn dispatch_frame<I: Pos>(
        loan: &mut Self::Object<'_, I>,
        frame: <P as FrameSet>::Run<&[u8]>,
        facts: (
            &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
            bool,
        ),
    ) -> Result<(), ConnectionErrorOf<P>>;
}

/// Dispatches packet summary delivery or loss feedback through a composition's feedback capability.
///
/// The receipt of an ACK returns the frames of the version 1 stream set to
/// the set itself, not through this capability.
#[doc(hidden)]
pub trait DispatchFeedbackCapability<T: Choices, P: FeedbackSummariesOf>: Capability
where
    FeedbackSummaryOf<T, P>: 'static,
{
    fn dispatch_feedback<I: Pos>(
        loan: &mut Self::Object<'_, I>,
        feedback: FeedbackRunOf<'_, FeedbackSummaryOf<T, P>>,
        facts: (InstantOf<T>, PacketNumberSpaceKind),
    );
}

/// Dispatches a segmented sum item to the matching protocol part's sequential loan step.
#[doc(hidden)]
pub trait DispatchParts<Contributions, Family, Item, Arg, R> {
    fn dispatch_parts(self, item: Item, arg: Arg) -> R;
}

impl<Family, P: Pos, S: BranchSource, Arg, R> DispatchParts<List0, Family, Sum0, Arg, R>
    for Sequential<'_, List0, P, S>
{
    fn dispatch_parts(self, item: Sum0, _: Arg) -> R {
        match item {}
    }
}

macro_rules! dispatch_parts_segment {
    (empty $empty_list:path, $empty_sum:path) => {};
    (
        segment $klist:ident::list::$list:ident, $ksum:ident::sum::$sum:ident;
        $crest:ident $tail:ident, $srest:ident $next:ident;
        $(($contrib:ident $item:ident $val:ident $variant:ident $idx:literal))+
    ) => {
        dispatch_parts_segment! {
            @accum
            $klist, $list, $ksum, $sum, $crest, $srest, $next;
            [];
            P;
            [$(($contrib, $item, $val, $variant))+];
            []
        }
    };
    (
        @accum $klist:ident, $list:ident, $ksum:ident, $sum:ident, $crest:ident, $srest:ident, $next:ident;
        [$($skips:ident)*];
        $tail_pos:ty;
        [($contrib:ident, $item:ident, $val:ident, $variant:ident) $($rest:tt)*];
        [$($done:tt)*]
    ) => {
        dispatch_parts_segment! {
            @accum $klist, $list, $ksum, $sum, $crest, $srest, $next;
            [$($skips)* skip];
            <$tail_pos as Pos>::Tail;
            [$($rest)*];
            [$($done)* ($contrib, $item, $val, $variant, [$($skips)*])]
        }
    };
    (
        @accum $klist:ident, $list:ident, $ksum:ident, $sum:ident, $crest:ident, $srest:ident, $next:ident;
        [$($total_skip:ident)+];
        $tail_pos:ty;
        [];
        [$(($contrib:ident, $item:ident, $val:ident, $variant:ident, [$($skip:ident)*]))+]
    ) => {
        impl<
            't,
            Family,
            P: Pos,
            Src: BranchSource,
            Arg,
            Ret,
            $($item,)+
            $srest: FullSum,
            $($contrib,)+
            $crest: FullList,
            LRest: FullList + BranchList + 'static,
        >
            DispatchParts<
                $klist::list::$list<$($contrib,)+ $crest>,
                Family,
                $ksum::sum::$sum<$($item,)+ $srest>,
                Arg,
                Ret,
            >
            for Sequential<
                't,
                $klist::list::$list<$(Cap<Contributed<<$contrib as Contribute<Family>>::Needs>>,)+ LRest>,
                P,
                Src,
            >
        where
            $(
                $contrib: Contribute<Family> + DispatchRun<Family, $item, Arg, Ret>,
                <$contrib as Contribute<Family>>::Needs: 'static,
            )+
            Sequential<'t, LRest, $tail_pos, Src>:
                DispatchParts<$crest, Family, $srest, Arg, Ret>,
        {
            fn dispatch_parts(self, item: $ksum::sum::$sum<$($item,)+ $srest>, arg: Arg) -> Ret {
                match item {
                    $(
                        $ksum::sum::$sum::$variant($val) => self$(.$skip())*.next(|view| {
                            view.dispatch::<Family, $contrib, _, _, _>($val, arg)
                        }).0,
                    )+
                    $ksum::sum::$sum::$next(rest) => self$(.$total_skip())*.dispatch_parts(rest, arg),
                }
            }
        }
    };
}

for_list_sum_shapes!(dispatch_parts_segment);

/// Declares one non-overlapping loan per protocol part in protocol order.
/// The family name matches the registration; the macro imports it from the
/// path supplied after `from`.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_part_loans {
    (
        for $q:ty; $capability:ident, $loan:ident;
        family [$family:ident from $family_path:path]; parts [$([$($owner:tt)+]),+ $(,)?];
        use $mode:ident;
    ) => {
        $crate::__v1_part_loans! {
            @gen [[] [] [] []];
            for $q; $capability, $loan;
            family [$family from $family_path]; parts [$([$($owner)+]),+];
            use $mode;
        }
    };
    (
        @gen [[$($g_decl_trail:tt)*] [$($g_decl_lead:tt)*] [$($g_args:tt)*] [$($g_args_lead:tt)*]];
        for $q:ty; $capability:ident, $loan:ident;
        family [$family:ident from $family_path:path]; parts [$([$($owner:tt)+]),+ $(,)?];
        use $mode:ident;
    ) => {
        use $family_path as $family;

        $crate::__v1_part_loans! { @marker [[$($g_decl_trail)*]] $capability; [$q] }

        #[$crate::composition::__private::nitori_driver::export_needs]
        impl<$($g_decl_trail)*> $crate::composition::__private::nitori_driver::capability::Capability for $capability $($g_args)* {
            type Needs = $crate::composition::__private::nitori_driver::need::SequentialNeeds<$crate::composition::__private::nitori_driver::nitori_hetero::List![
                $($crate::composition::__private::nitori_driver::need::Cap<$crate::v1::driver_declarations::Contributed<
                    $crate::composition::__private::nitori_driver::capability::PartNeeds<$family, $q, $($owner)+>>>),+
            ]>;
            type Object<'a, I: $crate::composition::__private::nitori_driver::need::Pos> = $loan<'a, I $($g_args_lead)*>;

            fn assemble<'a, I: $crate::composition::__private::nitori_driver::need::Pos>(steps: $crate::composition::__private::nitori_driver::need::View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
                $loan { steps }
            }
        }

        #[doc(hidden)]
        pub struct $loan<'a, I: $crate::composition::__private::nitori_driver::need::Pos $($g_decl_lead)*> {
            steps: $crate::composition::__private::nitori_driver::need::View<'a, <$capability $($g_args)* as $crate::composition::__private::nitori_driver::capability::Capability>::Needs, I>,
        }

        $crate::__v1_part_loans! {
            @$mode [[$($g_decl_lead)*] [$($g_args_lead)*]] $loan, $q; [$family]; $([$($owner)+]),+
        }
    };
    (@marker [[]] $capability:ident; [$q:ty]) => {
        #[doc(hidden)]
        pub struct $capability<Scope = $q>(::core::marker::PhantomData<fn() -> Scope>);
    };
    (@marker [[$($g_decl_trail:tt)+]] $capability:ident; [$q:ty]) => {
        #[doc(hidden)]
        pub struct $capability<$($g_decl_trail)+>(::core::marker::PhantomData<fn() -> $q>);
    };
    (@dispatch [[$($g_decl_lead:tt)*] [$($g_args_lead:tt)*]] $loan:ident, $q:ty; [$family:ident]; $([$($owner:tt)+]),+) => {
        impl<'loan, I: $crate::composition::__private::nitori_driver::need::Pos $($g_decl_lead)*>
            $loan<'loan, I $($g_args_lead)*>
        {
            /// Give a frame or summary to its contributing part.
            #[doc(hidden)]
            pub fn dispatch<'call, Item, Arg, R>(
                &'call mut self,
                item: Item,
                arg: Arg,
            ) -> R
            where
                $crate::composition::__private::nitori_driver::need::Sequential<
                    'call,
                    $crate::composition::__private::nitori_driver::nitori_hetero::List![
                        $($crate::composition::__private::nitori_driver::need::Cap<$crate::v1::driver_declarations::Contributed<
                            $crate::composition::__private::nitori_driver::capability::PartNeeds<$family, $q, $($owner)+>>>),+
                    ],
                    I::Inner,
                    I::Branches,
                >: $crate::v1::driver_declarations::DispatchParts<
                    $crate::composition::__private::nitori_driver::nitori_hetero::List![
                        $($crate::composition::__private::nitori_driver::capability::ContributionOf<$($owner)+, $family, $q>),+
                    ],
                    $family,
                    Item,
                    Arg,
                    R,
                >,
            {
                $crate::v1::driver_declarations::DispatchParts::dispatch_parts(
                    self.steps.reborrow(),
                    item,
                    arg,
                )
            }
        }
    };
    (@each [[$($g_decl_lead:tt)*] [$($g_args_lead:tt)*]] $loan:ident, $q:ty; [$family:ident]; $([$($owner:tt)+]),+) => {
        impl<I: $crate::composition::__private::nitori_driver::need::Pos $($g_decl_lead)*> $loan<'_, I $($g_args_lead)*> {
            /// Visit the contributing parts in order.
            pub fn each<Arg>(&mut self, arg: &mut Arg)
            where
                $($crate::composition::__private::nitori_driver::capability::ContributionOf<$($owner)+, $family, $q>:
                    $crate::composition::__private::nitori_driver::capability::EachRun<$family, Arg>,)+
            {
                let steps = self.steps.reborrow();
                $(
                    let (_, steps) = steps.next(|view| view.each::<
                        $family,
                        $crate::composition::__private::nitori_driver::capability::ContributionOf<$($owner)+, $family, $q>,
                        _,
                    >(arg));
                )+
                let _ = steps;
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use nitori_driver::{
        capability::{Capability, Contribute, DispatchRun},
        need::{BranchList, Cap, EmptyPos, Pos, Sequential, View},
    };
    use nitori_hetero::{
        List, Sum,
        list::List0,
        sum::{Sum1, Sum7},
    };

    use super::DispatchParts;
    use crate::v1::driver_declarations::Contributed;

    struct TestFamily;
    struct PartHandler<const N: usize>;

    impl<const N: usize> Contribute<TestFamily> for PartHandler<N> {
        type Needs = List0;
    }

    impl<const N: usize> DispatchRun<TestFamily, u8, usize, (usize, u8, usize)> for PartHandler<N> {
        fn dispatch_run<I: Pos>(_: View<'_, List0, I>, item: u8, arg: usize) -> (usize, u8, usize) {
            (N, item, arg)
        }
    }

    type EightContributions = List![
        PartHandler<0>,
        PartHandler<1>,
        PartHandler<2>,
        PartHandler<3>,
        PartHandler<4>,
        PartHandler<5>,
        PartHandler<6>,
        PartHandler<7>,
    ];
    type EightNeeds = List![
        Cap<Contributed<List0>>,
        Cap<Contributed<List0>>,
        Cap<Contributed<List0>>,
        Cap<Contributed<List0>>,
        Cap<Contributed<List0>>,
        Cap<Contributed<List0>>,
        Cap<Contributed<List0>>,
        Cap<Contributed<List0>>,
    ];
    type EightItems = Sum![u8, u8, u8, u8, u8, u8, u8, u8];

    fn empty_loan(_: &mut ()) -> View<'_, Cap<Contributed<List0>>, EmptyPos> {
        Contributed::<List0>::assemble::<EmptyPos>(List0)
    }

    static TABLE: <EightNeeds as BranchList>::Table<EmptyPos, EmptyPos> = (
        empty_loan,
        (
            empty_loan,
            (
                empty_loan,
                (
                    empty_loan,
                    (empty_loan, (empty_loan, (empty_loan, (empty_loan, ())))),
                ),
            ),
        ),
    );

    #[test]
    fn dispatch_parts_crosses_seven_item_segment_boundary() {
        let lead: EightItems = Sum1::V0(10);
        let first_tail: EightItems = Sum1::Next(Sum7::V0(20));
        let last_tail: EightItems = Sum1::Next(Sum7::V6(70));

        assert_eq!(
            <Sequential<'_, EightNeeds, EmptyPos, EmptyPos> as DispatchParts<
                EightContributions,
                TestFamily,
                _,
                _,
                _,
            >>::dispatch_parts(Sequential::new((), &TABLE), lead, 100),
            (0, 10, 100)
        );
        assert_eq!(
            <Sequential<'_, EightNeeds, EmptyPos, EmptyPos> as DispatchParts<
                EightContributions,
                TestFamily,
                _,
                _,
                _,
            >>::dispatch_parts(Sequential::new((), &TABLE), first_tail, 200),
            (1, 20, 200)
        );
        assert_eq!(
            <Sequential<'_, EightNeeds, EmptyPos, EmptyPos> as DispatchParts<
                EightContributions,
                TestFamily,
                _,
                _,
                _,
            >>::dispatch_parts(Sequential::new((), &TABLE), last_tail, 300),
            (7, 70, 300)
        );
    }
}
