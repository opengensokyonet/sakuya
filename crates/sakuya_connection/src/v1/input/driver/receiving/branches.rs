//! Name short-loan branches at their declared positions.

/// Declares one sequential capability and accessors for its short-loan branches.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_receive_branches {
    (
        $capability:ident, $loan:ident;
        $($method:ident => [$($needs:tt)+];)+
    ) => {
        pub struct $capability;

        #[::nitori_driver::export_needs]
        impl ::nitori_driver::capability::Capability for $capability {
            type Needs = ::nitori_driver::need::SequentialNeeds<
                ::nitori_driver::nitori_hetero::List![$($($needs)+,)+],
            >;
            type Object<'a, I: ::nitori_driver::need::Pos> = $loan<'a, I>;
            fn assemble<'a, I: ::nitori_driver::need::Pos>(
                steps: ::nitori_driver::need::View<'a, Self::Needs, I>,
            ) -> Self::Object<'a, I> {
                $loan { steps }
            }
        }

        pub struct $loan<'a, I: ::nitori_driver::need::Pos> {
            steps: ::nitori_driver::need::View<
                'a, <$capability as ::nitori_driver::capability::Capability>::Needs, I,
            >,
        }

        $crate::__v1_receive_branches! {
            @access [impl<'a, I: ::nitori_driver::need::Pos> $loan<'a, I>]
                [<I as ::nitori_driver::need::Pos>::Inner] [];
            $($method => [$($needs)+];)+
        }
    };
    (
        @access [$($impl:tt)+] [$($position:tt)+] [$($skip:tt)*];
        $method:ident => [$($needs:tt)+];
        $($rest:tt)*
    ) => {
        $($impl)+ {
            fn $method<R>(
                &mut self,
                use_fields: impl for<'s> FnOnce(::nitori_driver::need::View<
                    's, $($needs)+, <$($position)+ as ::nitori_driver::need::Pos>::Head,
                >) -> R,
            ) -> R {
                self.steps.reborrow() $($skip)* .next(use_fields).0
            }
        }
        $crate::__v1_receive_branches! {
            @access [$($impl)+]
                [<$($position)+ as ::nitori_driver::need::Pos>::Tail] [$($skip)* .skip()];
            $($rest)*
        }
    };
    (@access [$($impl:tt)+] [$($position:tt)+] [$($skip:tt)*];) => {};
}
