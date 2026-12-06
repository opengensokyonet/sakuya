//! Name short-loan branches at their declared positions.

/// Declares one sequential capability and accessors for its short-loan branches.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_receive_branches {
    (
        $(@gen $gen:tt;)?
        $capability:ident, $loan:ident;
        $(@scope [$scope:ty];)?
        $($method:ident => [$($needs:tt)+];)+
    ) => {
        $crate::__v1_receive_branches! {
            @expand [$($gen)?] $capability, $loan;
            [$($scope)?];
            $($method => [$($needs)+];)+
        }
    };
    (
        @expand [] $capability:ident, $loan:ident;
        $scope:tt;
        $($method:ident => [$($needs:tt)+];)+
    ) => {
        $crate::__v1_receive_branches! {
            @emit [[] [] [] []] $capability, $loan;
            $scope;
            $($method => [$($needs)+];)+
        }
    };
    (
        @expand [$gen:tt] $capability:ident, $loan:ident;
        $scope:tt;
        $($method:ident => [$($needs:tt)+];)+
    ) => {
        $crate::__v1_receive_branches! {
            @emit $gen $capability, $loan;
            $scope;
            $($method => [$($needs)+];)+
        }
    };
    (
        @emit [[$($g_decl_trail:tt)*] [$($g_decl_lead:tt)*] [$($g_args:tt)*] [$($g_args_lead:tt)*]]
        $capability:ident, $loan:ident;
        [$($scope:ty)?];
        $($method:ident => [$($needs:tt)+];)+
    ) => {
        $crate::__v1_receive_branches! { @marker [[$($g_decl_trail)*]] $capability; [$($scope)?] }

        #[$crate::composition::__private::nitori_driver::export_needs]
        impl<$($g_decl_trail)*> $crate::composition::__private::nitori_driver::capability::Capability for $capability $($g_args)* {
            type Needs = $crate::composition::__private::nitori_driver::need::SequentialNeeds<
                $crate::composition::__private::nitori_driver::nitori_hetero::List![$($($needs)+,)+],
            >;
            type Object<'a, I: $crate::composition::__private::nitori_driver::need::Pos> = $loan<'a, I $($g_args_lead)*>;
            fn assemble<'a, I: $crate::composition::__private::nitori_driver::need::Pos>(
                steps: $crate::composition::__private::nitori_driver::need::View<'a, Self::Needs, I>,
            ) -> Self::Object<'a, I> {
                $loan { steps }
            }
        }

        pub struct $loan<'a, I: $crate::composition::__private::nitori_driver::need::Pos $($g_decl_lead)*> {
            steps: $crate::composition::__private::nitori_driver::need::View<
                'a, <$capability $($g_args)* as $crate::composition::__private::nitori_driver::capability::Capability>::Needs, I,
            >,
        }

        $crate::__v1_receive_branches! {
            @access [impl<'a, I: $crate::composition::__private::nitori_driver::need::Pos $($g_decl_lead)*> $loan<'a, I $($g_args_lead)*>]
                [<I as $crate::composition::__private::nitori_driver::need::Pos>::Inner] [];
            $($method => [$($needs)+];)+
        }
    };
    (@marker [[]] $capability:ident; []) => {
        #[doc(hidden)]
        pub struct $capability;
    };
    (@marker [[]] $capability:ident; [$scope:ty]) => {
        #[doc(hidden)]
        pub struct $capability<Scope = $scope>(::core::marker::PhantomData<fn() -> Scope>);
    };
    (@marker [[$($g_decl_trail:tt)+]] $capability:ident; [$($scope:ty)?]) => {
        #[doc(hidden)]
        pub struct $capability<$($g_decl_trail)+>(::core::marker::PhantomData<fn() -> Choices>);
    };
    (
        @access [$($impl:tt)+] [$($position:tt)+] [$($skip:tt)*];
        $method:ident => [$($needs:tt)+];
        $($rest:tt)*
    ) => {
        $($impl)+ {
            fn $method<R>(
                &mut self,
                use_fields: impl for<'s> FnOnce($crate::composition::__private::nitori_driver::need::View<
                    's, $($needs)+, <$($position)+ as $crate::composition::__private::nitori_driver::need::Pos>::Head,
                >) -> R,
            ) -> R {
                self.steps.reborrow() $($skip)* .next(use_fields).0
            }
        }
        $crate::__v1_receive_branches! {
            @access [$($impl)+]
                [<$($position)+ as $crate::composition::__private::nitori_driver::need::Pos>::Tail] [$($skip)* .skip()];
            $($rest)*
        }
    };
    (@access [$($impl:tt)+] [$($position:tt)+] [$($skip:tt)*];) => {};
}
