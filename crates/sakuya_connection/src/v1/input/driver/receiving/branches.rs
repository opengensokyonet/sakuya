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

/// Declares one balanced 4-ary sequential capability and depth-bounded accessors.
macro_rules! __v1_branch_tree {
    (
        cap [$cap_ty:ty] [$($params:tt)*];
        loan [$($fn_vis:tt)*] $loan:ident [$($args:tt)*] $({ $($init:tt)* })?;
        where [$($bounds:tt)*];
        branches {
            $($method:ident => [$($needs:tt)+];)+
        }
    ) => {
        crate::v1::input::driver::__v1_branch_tree! {
            @group
            [$cap_ty; [$($params)*]; [$($fn_vis)*]; $loan; [$($args)*]; [$($($init)*)?]; [$($bounds)*]]
            [];
            $({
                [::nitori_driver::need::BranchLeaf<$($needs)+>]
                [ ( [] $method [$($needs)+] ) ]
            })+
        }
    };
    (@group $ctx:tt [$($acc:tt)*]; $a:tt $b:tt $c:tt $d:tt $($rest:tt)+) => {
        crate::v1::input::driver::__v1_branch_tree! {
            @merge4 [$ctx] [$($acc)*] [$($rest)+]; $a $b $c $d
        }
    };
    (@group $ctx:tt [$($acc:tt)*]; $a:tt $b:tt $c:tt $d:tt) => {
        crate::v1::input::driver::__v1_branch_tree! {
            @merge4 [$ctx] [$($acc)*] []; $a $b $c $d
        }
    };
    (@group $ctx:tt [$($acc:tt)*]; $a:tt $b:tt $c:tt) => {
        crate::v1::input::driver::__v1_branch_tree! {
            @merge3 [$ctx] [$($acc)*]; $a $b $c
        }
    };
    (@group $ctx:tt [$($acc:tt)*]; $a:tt $b:tt) => {
        crate::v1::input::driver::__v1_branch_tree! {
            @merge2 [$ctx] [$($acc)*]; $a $b
        }
    };
    (@group $ctx:tt [$($acc:tt)*]; $a:tt) => {
        crate::v1::input::driver::__v1_branch_tree! {
            @layer $ctx; $($acc)* $a
        }
    };
    (@merge4 [$ctx:tt] [$($acc:tt)*] [$($rest:tt)*];
        { [$($t0:tt)+] [$( ([$($p0:tt)*] $m0:ident [$($n0:tt)+]) )+] }
        { [$($t1:tt)+] [$( ([$($p1:tt)*] $m1:ident [$($n1:tt)+]) )+] }
        { [$($t2:tt)+] [$( ([$($p2:tt)*] $m2:ident [$($n2:tt)+]) )+] }
        { [$($t3:tt)+] [$( ([$($p3:tt)*] $m3:ident [$($n3:tt)+]) )+] }
    ) => {
        crate::v1::input::driver::__v1_branch_tree! {
            @after_merge $ctx [$($rest)*]
            $($acc)* {
                [::nitori_driver::need::Branch4<$($t0)+, $($t1)+, $($t2)+, $($t3)+>]
                [
                    $( ([Branch0 branch0 $($p0)*] $m0 [$($n0)+]) )+
                    $( ([Branch1 branch1 $($p1)*] $m1 [$($n1)+]) )+
                    $( ([Branch2 branch2 $($p2)*] $m2 [$($n2)+]) )+
                    $( ([Branch3 branch3 $($p3)*] $m3 [$($n3)+]) )+
                ]
            }
        }
    };
    (@merge3 [$ctx:tt] [$($acc:tt)*];
        { [$($t0:tt)+] [$( ([$($p0:tt)*] $m0:ident [$($n0:tt)+]) )+] }
        { [$($t1:tt)+] [$( ([$($p1:tt)*] $m1:ident [$($n1:tt)+]) )+] }
        { [$($t2:tt)+] [$( ([$($p2:tt)*] $m2:ident [$($n2:tt)+]) )+] }
    ) => {
        crate::v1::input::driver::__v1_branch_tree! {
            @after_merge $ctx []
            $($acc)* {
                [::nitori_driver::need::Branch3<$($t0)+, $($t1)+, $($t2)+>]
                [
                    $( ([Branch0 branch0 $($p0)*] $m0 [$($n0)+]) )+
                    $( ([Branch1 branch1 $($p1)*] $m1 [$($n1)+]) )+
                    $( ([Branch2 branch2 $($p2)*] $m2 [$($n2)+]) )+
                ]
            }
        }
    };
    (@merge2 [$ctx:tt] [$($acc:tt)*];
        { [$($t0:tt)+] [$( ([$($p0:tt)*] $m0:ident [$($n0:tt)+]) )+] }
        { [$($t1:tt)+] [$( ([$($p1:tt)*] $m1:ident [$($n1:tt)+]) )+] }
    ) => {
        crate::v1::input::driver::__v1_branch_tree! {
            @after_merge $ctx []
            $($acc)* {
                [::nitori_driver::need::Branch2<$($t0)+, $($t1)+>]
                [
                    $( ([Branch0 branch0 $($p0)*] $m0 [$($n0)+]) )+
                    $( ([Branch1 branch1 $($p1)*] $m1 [$($n1)+]) )+
                ]
            }
        }
    };
    (@after_merge $ctx:tt [] $($nodes:tt)+) => {
        crate::v1::input::driver::__v1_branch_tree! {
            @layer $ctx; $($nodes)+
        }
    };
    (@after_merge $ctx:tt [$($rest:tt)+] $($nodes:tt)+) => {
        crate::v1::input::driver::__v1_branch_tree! {
            @group $ctx [$($nodes)+]; $($rest)+
        }
    };
    (@layer [$cap_ty:ty; [$($params:tt)*]; [$($fn_vis:tt)*]; $loan:ident; [$($args:tt)*]; [$($init:tt)*]; [$($bounds:tt)*]];
        $node:tt
    ) => {
        crate::v1::input::driver::__v1_branch_tree! {
            @unwrap_vis [$cap_ty; [$($params)*]; $loan; [$($args)*]; [$($init)*]; [$($bounds)*]]; $node; $($fn_vis)*,
        }
    };
    (@unwrap_vis [$cap_ty:ty; [$($params:tt)*]; $loan:ident; [$($args:tt)*]; [$($init:tt)*]; [$($bounds:tt)*]];
        { [$($root_ty:tt)+] [$( ([$($path:tt)*] $method:ident [$($needs:tt)+]) )+] };
        $fn_vis:vis,
    ) => {
        #[::nitori_driver::export_needs(export)]
        #[allow(
            clippy::type_complexity,
            reason = "balanced branch tree for sequential capability"
        )]
        impl<$($params)*> ::nitori_driver::capability::Capability for $cap_ty
        where
            $($bounds)*
        {
            type Needs = ::nitori_driver::need::SequentialNeeds<$($root_ty)+>;
            type Object<'loan, I: ::nitori_driver::need::Pos> = $loan<'loan, I, $($args)*>;

            fn assemble<'loan, I: ::nitori_driver::need::Pos>(
                steps: ::nitori_driver::need::View<'loan, Self::Needs, I>,
            ) -> Self::Object<'loan, I> {
                $loan { steps, $($init)* }
            }
        }

        #[allow(
            clippy::type_complexity,
            reason = "balanced branch tree for sequential capability"
        )]
        impl<I: ::nitori_driver::need::Pos, $($params)*> $loan<'_, I, $($args)*>
        where
            $($bounds)*
        {
            $(
                $fn_vis fn $method<R>(
                    &mut self,
                    use_fields: impl for<'s> FnOnce(
                        ::nitori_driver::need::View<
                            's,
                            $($needs)+,
                            crate::v1::input::driver::__v1_branch_tree!(
                                @pos <I as ::nitori_driver::need::Pos>::Inner; $($path)*
                            ),
                        >,
                    ) -> R,
                ) -> R {
                    crate::v1::input::driver::__v1_branch_tree!(
                        @borrow self.steps.reborrow(), use_fields; $($path)*
                    )
                }
            )+
        }
    };
    (@layer $ctx:tt; $a:tt $b:tt $($rest:tt)*) => {
        crate::v1::input::driver::__v1_branch_tree! {
            @group $ctx []; $a $b $($rest)*
        }
    };
    (@pos $pos:ty;) => { $pos };
    (@pos $pos:ty; $branch:ident $method:ident $($rest:tt)*) => {
        crate::v1::input::driver::__v1_branch_tree!(
            @pos <$pos as ::nitori_driver::need::Pos>::$branch; $($rest)*
        )
    };
    (@borrow $expr:expr, $use_fields:ident;) => {
        $expr.borrow($use_fields)
    };
    (@borrow $expr:expr, $use_fields:ident; $branch:ident $method:ident $($rest:tt)*) => {
        crate::v1::input::driver::__v1_branch_tree!(
            @borrow $expr.$method(), $use_fields; $($rest)*
        )
    };
}

pub(in crate::v1) use __v1_branch_tree;
