//! Short loans for passing an item to its protocol part's contribution.

/// Declares one non-overlapping loan per protocol part in protocol order.
/// The family name matches the registration; the macro imports it from the
/// path supplied after `from`. Dispatch supports sums of up to three parts.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_part_loans {
    (
        for $q:ident; $capability:ident, $loan:ident;
        family [$family:ident from $family_path:path]; parts [$([$($owner:tt)+]),+ $(,)?];
        use $mode:ident;
    ) => {
        use $family_path as $family;

        #[doc(hidden)]
        pub struct $capability;

        #[::nitori_driver::export_needs]
        impl ::nitori_driver::capability::Capability for $capability {
            type Needs = ::nitori_driver::need::SequentialNeeds<::nitori_driver::nitori_hetero::List![
                $(::nitori_driver::need::Cap<$crate::v1::driver_declarations::Contributed<
                    ::nitori_driver::capability::PartNeeds<$family, $q, $($owner)+>>>),+
            ]>;
            type Object<'a, I: ::nitori_driver::need::Pos> = $loan<'a, I>;

            fn assemble<'a, I: ::nitori_driver::need::Pos>(steps: ::nitori_driver::need::View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
                $loan { steps }
            }
        }

        #[doc(hidden)]
        pub struct $loan<'a, I: ::nitori_driver::need::Pos> {
            steps: ::nitori_driver::need::View<'a, <$capability as ::nitori_driver::capability::Capability>::Needs, I>,
        }

        $crate::__v1_part_loans! {
            @$mode $loan, $q; [$family]; $([$($owner)+]),+
        }
    };
    (@dispatch $loan:ident, $q:ident; [$family:ident]; [$($first:tt)+]) => {
        impl<I: ::nitori_driver::need::Pos> $loan<'_, I> {
            /// Give a frame or summary to its contributing part.
            pub fn dispatch<A, Arg, R>(
                &mut self,
                item: ::nitori_driver::nitori_hetero::sum::Sum1<A>,
                arg: Arg,
            ) -> R
            where
                ::nitori_driver::capability::ContributionOf<$($first)+, $family, $q>:
                    ::nitori_driver::capability::DispatchRun<$family, A, Arg, R>,
            {
                self.steps.reborrow().next(|view| {
                    view.dispatch::<
                        $family,
                        ::nitori_driver::capability::ContributionOf<$($first)+, $family, $q>,
                        _, _, _,
                    >(item.extract(), arg)
                }).0
            }
        }
    };
    (@dispatch $loan:ident, $q:ident; [$family:ident]; [$($first:tt)+], [$($second:tt)+]) => {
        $crate::__v1_part_loans! {
            @sum_dispatch $loan, $q; [$family]; Sum2;
            A V0 [] [$($first)+], B V1 [.skip()] [$($second)+]
        }
    };
    (@dispatch $loan:ident, $q:ident; [$family:ident];
        [$($first:tt)+], [$($second:tt)+], [$($third:tt)+]
    ) => {
        $crate::__v1_part_loans! {
            @sum_dispatch $loan, $q; [$family]; Sum3;
            A V0 [] [$($first)+], B V1 [.skip()] [$($second)+], C V2 [.skip().skip()] [$($third)+]
        }
    };
    (@sum_dispatch $loan:ident, $q:ident; [$family:ident]; $sum:ident;
        $($item:ident $variant:ident [$($skip:tt)*] [$($owner:tt)+]),+
    ) => {
        impl<I: ::nitori_driver::need::Pos> $loan<'_, I> {
            /// Give a frame or summary to its contributing part.
            #[doc(hidden)]
            pub fn dispatch<$($item,)+ Arg, R>(
                &mut self,
                item: ::nitori_driver::nitori_hetero::sum::$sum<$($item),+>,
                arg: Arg,
            ) -> R
            where
                $(::nitori_driver::capability::ContributionOf<$($owner)+, $family, $q>:
                    ::nitori_driver::capability::DispatchRun<$family, $item, Arg, R>,)+
            {
                let steps = self.steps.reborrow();
                match item {
                    $(::nitori_driver::nitori_hetero::sum::$sum::$variant(item) => {
                        steps$($skip)*.next(|view| {
                            view.dispatch::<
                                $family,
                                ::nitori_driver::capability::ContributionOf<$($owner)+, $family, $q>,
                                _, _, _,
                            >(item, arg)
                        }).0
                    },)+
                    ::nitori_driver::nitori_hetero::sum::$sum::Next(never) => match never {},
                }
            }
        }
    };
    (@each $loan:ident, $q:ident; [$family:ident]; $([$($owner:tt)+]),+) => {
        impl<I: ::nitori_driver::need::Pos> $loan<'_, I> {
            /// Visit the contributing parts in order.
            pub fn each<Arg>(&mut self, arg: &mut Arg)
            where
                $(::nitori_driver::capability::ContributionOf<$($owner)+, $family, $q>:
                    ::nitori_driver::capability::EachRun<$family, Arg>,)+
            {
                let steps = self.steps.reborrow();
                $(
                    let (_, steps) = steps.next(|view| view.each::<
                        $family,
                        ::nitori_driver::capability::ContributionOf<$($owner)+, $family, $q>,
                        _,
                    >(arg));
                )+
                let _ = steps;
            }
        }
    };
}
