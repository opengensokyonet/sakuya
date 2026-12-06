//! Short loans for passing an item to its protocol part's contribution.

/// Declares one non-overlapping loan per protocol part in protocol order.
/// The family name matches the registration; the macro imports it from the
/// path supplied after `from`. Dispatch supports sums of up to three parts.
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
        pub struct $capability<$($g_decl_trail)+>(::core::marker::PhantomData<fn() -> Choices>);
    };
    (@dispatch [[$($g_decl_lead:tt)*] [$($g_args_lead:tt)*]] $loan:ident, $q:ty; [$family:ident]; [$($first:tt)+]) => {
        impl<I: $crate::composition::__private::nitori_driver::need::Pos $($g_decl_lead)*> $loan<'_, I $($g_args_lead)*> {
            /// Give a frame or summary to its contributing part.
            pub fn dispatch<A, Arg, R>(
                &mut self,
                item: $crate::composition::__private::nitori_driver::nitori_hetero::sum::Sum1<A>,
                arg: Arg,
            ) -> R
            where
                $crate::composition::__private::nitori_driver::capability::ContributionOf<$($first)+, $family, $q>:
                    $crate::composition::__private::nitori_driver::capability::DispatchRun<$family, A, Arg, R>,
            {
                self.steps.reborrow().next(|view| {
                    view.dispatch::<
                        $family,
                        $crate::composition::__private::nitori_driver::capability::ContributionOf<$($first)+, $family, $q>,
                        _, _, _,
                    >(item.extract(), arg)
                }).0
            }
        }
    };
    (@dispatch $gen:tt $loan:ident, $q:ty; [$family:ident]; [$($first:tt)+], [$($second:tt)+]) => {
        $crate::__v1_part_loans! {
            @sum_dispatch $gen $loan, $q; [$family]; Sum2;
            A V0 [] [$($first)+], B V1 [.skip()] [$($second)+]
        }
    };
    (@dispatch $gen:tt $loan:ident, $q:ty; [$family:ident];
        [$($first:tt)+], [$($second:tt)+], [$($third:tt)+]
    ) => {
        $crate::__v1_part_loans! {
            @sum_dispatch $gen $loan, $q; [$family]; Sum3;
            A V0 [] [$($first)+], B V1 [.skip()] [$($second)+], C V2 [.skip().skip()] [$($third)+]
        }
    };
    (@sum_dispatch [[$($g_decl_lead:tt)*] [$($g_args_lead:tt)*]] $loan:ident, $q:ty; [$family:ident]; $sum:ident;
        $($item:ident $variant:ident [$($skip:tt)*] [$($owner:tt)+]),+
    ) => {
        impl<I: $crate::composition::__private::nitori_driver::need::Pos $($g_decl_lead)*> $loan<'_, I $($g_args_lead)*> {
            /// Give a frame or summary to its contributing part.
            #[doc(hidden)]
            pub fn dispatch<$($item,)+ Arg, R>(
                &mut self,
                item: $crate::composition::__private::nitori_driver::nitori_hetero::sum::$sum<$($item),+>,
                arg: Arg,
            ) -> R
            where
                $($crate::composition::__private::nitori_driver::capability::ContributionOf<$($owner)+, $family, $q>:
                    $crate::composition::__private::nitori_driver::capability::DispatchRun<$family, $item, Arg, R>,)+
            {
                let steps = self.steps.reborrow();
                match item {
                    $($crate::composition::__private::nitori_driver::nitori_hetero::sum::$sum::$variant(item) => {
                        steps$($skip)*.next(|view| {
                            view.dispatch::<
                                $family,
                                $crate::composition::__private::nitori_driver::capability::ContributionOf<$($owner)+, $family, $q>,
                                _, _, _,
                            >(item, arg)
                        }).0
                    },)+
                    $crate::composition::__private::nitori_driver::nitori_hetero::sum::$sum::Next(never) => match never {},
                }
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
