//! Name short-loan branches at their declared positions.

/// Declares one sequential capability and accessors for its short-loan branches.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_receive_branches {
    (
        $capability:ident, $loan:ident;
        $(@scope [$scope:ty];)?
        $($method:ident => [$($needs:tt)+];)+
    ) => {
        $crate::__v1_receive_branches! { @marker $capability; [$($scope)?] }

        #[$crate::composition::__private::nitori_driver::export_needs]
        impl $crate::composition::__private::nitori_driver::capability::Capability for $capability {
            type Needs = $crate::composition::__private::nitori_driver::need::SequentialNeeds<
                $crate::composition::__private::nitori_driver::nitori_hetero::List![$($($needs)+,)+],
            >;
            type Object<'a, I: $crate::composition::__private::nitori_driver::need::Pos> = $loan<'a, I>;
            fn assemble<'a, I: $crate::composition::__private::nitori_driver::need::Pos>(
                steps: $crate::composition::__private::nitori_driver::need::View<'a, Self::Needs, I>,
            ) -> Self::Object<'a, I> {
                $loan { steps }
            }
        }

        pub struct $loan<'a, I: $crate::composition::__private::nitori_driver::need::Pos> {
            steps: $crate::composition::__private::nitori_driver::need::View<
                'a, <$capability as $crate::composition::__private::nitori_driver::capability::Capability>::Needs, I,
            >,
        }

        $crate::__v1_receive_branches! {
            @access [impl<'a, I: $crate::composition::__private::nitori_driver::need::Pos> $loan<'a, I>]
                [<I as $crate::composition::__private::nitori_driver::need::Pos>::Inner] [];
            $($method => [$($needs)+];)+
        }
    };
    (@marker $capability:ident; []) => {
        #[doc(hidden)]
        pub struct $capability;
    };
    (@marker $capability:ident; [$scope:ty]) => {
        #[doc(hidden)]
        pub struct $capability<Scope = $scope>(::core::marker::PhantomData<fn() -> Scope>);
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
