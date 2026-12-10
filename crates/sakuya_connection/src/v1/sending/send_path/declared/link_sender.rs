//! Bind a composition's link sender capability and loans to the v1 send path.

/// Binds the composition's `SendPathCapability`, content planner loan, and frame writer loan to v1.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_link_sender {
    (
        @gen $gen:tt;
        [$q:ty], [$($t:tt)+], [$($p:tt)+], [$($owner:tt)+],
        [$($own:tt)+], [$($tokens:tt)+], [$($early:tt)+] $(,)?
        ; empty_content_before [$([$($empty_before:tt)+]),* $(,)?];
        empty_content_after [$([$($empty_after:tt)+]),* $(,)?];
        empty_writers [$($empty_writers:ty),* $(,)?];
        writer_before [$([$($before:tt)+] [$before_part:ty] $before_writer:tt),*];
        writer_after [$([$($after:tt)+] [$after_part:ty] $after_writer:tt),*];
        retained [$($retained:tt)+];
    ) => {
        $crate::__v1_link_sender! {
            @collect_writers $gen [];
            $([$($before)+] $before_writer)* $([$($after)+] $after_writer)*;
            [$q], [$($t)+], [$($p)+], [$($owner)+],
            [$($own)+], [$($tokens)+], [$($early)+];
            empty_content_before [$([$($empty_before)+]),*];
            empty_content_after [$([$($empty_after)+]),*];
            empty_writers [$($empty_writers),*];
            writer_before [$([$($before)+] [$before_part] $before_writer),*];
            writer_after [$([$($after)+] [$after_part] $after_writer),*];
            retained [$($retained)+];
        }
    };
    (@collect_writers $gen:tt $writers:tt; [$($owner:tt)+] [empty] $($rest:tt)*) => {
        $crate::__v1_link_sender! { @collect_writers $gen $writers; $($rest)* }
    };
    (@collect_writers $gen:tt [$($writers:tt)*]; [$($owner:tt)+] [write $need:ty] $($rest:tt)*) => {
        $crate::__v1_link_sender! {
            @collect_writers $gen [$($writers)* [[$($owner)+] [$need]]]; $($rest)*
        }
    };
    (
        @collect_writers $gen:tt $writers:tt; ;
        [$q:ty], [$($t:tt)+], [$($p:tt)+], [$($owner:tt)+],
        [$($own:tt)+], [$($tokens:tt)+], [$($early:tt)+];
        empty_content_before $empty_before:tt;
        empty_content_after $empty_after:tt;
        empty_writers $empty_writers:tt;
        writer_before $writer_before:tt;
        writer_after $writer_after:tt;
        retained [$($retained:tt)+];
    ) => {
        $crate::__v1_link_sender! {
            @with_extra_need $writers {
                @emit $gen [$q], [$($t)+], [$($p)+], [$($owner)+], [$($own)+], [$($tokens)+], [$($early)+];
                empty_content_before $empty_before;
                empty_content_after $empty_after;
                empty_writers $empty_writers;
                writer_before $writer_before; writer_after $writer_after;
                writers $writers;
                retained [$($retained)+];
            }
        }
    };
    // `#[export_needs]` reads the need tokens literally, so the extra writer
    // needs are resolved to concrete tokens before `@emit` instead of being
    // left as a nested macro call.
    (@with_extra_need [] { $($rest:tt)* }) => {
        $crate::__v1_link_sender! { $($rest)* extra_need [List0]; indices []; }
    };
    (@with_extra_need [
        $w0:tt $w1:tt $w2:tt $w3:tt $w4:tt $w5:tt $w6:tt
        $w7:tt $w8:tt $w9:tt $w10:tt $w11:tt $w12:tt $w13:tt
        $w14:tt $($extra:tt)*
    ] { $($rest:tt)* }) => {
        ::core::compile_error!("__v1_link_sender!: at most 14 extension writers are supported");
    };
    (@with_extra_need [$([$owner:tt [$need:ty]])+] { $($rest:tt)* }) => {
        $crate::__v1_link_sender! {
            @head [$($rest)* extra_need [List![$($need),*]];] [$(($need))+] $(($need))+
        }
    };
    // Strip groups of seven to match `List!` segment widths and assign `In`/`Next` indices.
    (@head $ctx:tt $all:tt $a:tt $b:tt $c:tt $d:tt $e:tt $f:tt $g:tt $($tail:tt)*) => {
        $crate::__v1_link_sender! { @head $ctx $all $($tail)* }
    };
    (@head $ctx:tt [$($all:tt)*]) => {
        $crate::__v1_link_sender! { @next_seven $ctx [] [] $($all)* }
    };
    (@head $ctx:tt [$a:tt $($rest:tt)*] $_a:tt) => {
        $crate::__v1_link_sender! { @segment $ctx [] [] [0] [$a] [$($rest)*] }
    };
    (@head $ctx:tt [$a:tt $b:tt $($rest:tt)*] $_a:tt $_b:tt) => {
        $crate::__v1_link_sender! { @segment $ctx [] [] [0 1] [$a $b] [$($rest)*] }
    };
    (@head $ctx:tt [$a:tt $b:tt $c:tt $($rest:tt)*] $_a:tt $_b:tt $_c:tt) => {
        $crate::__v1_link_sender! { @segment $ctx [] [] [0 1 2] [$a $b $c] [$($rest)*] }
    };
    (@head $ctx:tt [$a:tt $b:tt $c:tt $d:tt $($rest:tt)*] $_a:tt $_b:tt $_c:tt $_d:tt) => {
        $crate::__v1_link_sender! { @segment $ctx [] [] [0 1 2 3] [$a $b $c $d] [$($rest)*] }
    };
    (@head $ctx:tt [$a:tt $b:tt $c:tt $d:tt $e:tt $($rest:tt)*] $_a:tt $_b:tt $_c:tt $_d:tt $_e:tt) => {
        $crate::__v1_link_sender! { @segment $ctx [] [] [0 1 2 3 4] [$a $b $c $d $e] [$($rest)*] }
    };
    (@head $ctx:tt [$a:tt $b:tt $c:tt $d:tt $e:tt $f:tt $($rest:tt)*] $_a:tt $_b:tt $_c:tt $_d:tt $_e:tt $_f:tt) => {
        $crate::__v1_link_sender! { @segment $ctx [] [] [0 1 2 3 4 5] [$a $b $c $d $e $f] [$($rest)*] }
    };
    (@next_seven $ctx:tt [$($layer:tt)*] $acc:tt $a:tt $b:tt $c:tt $d:tt $e:tt $f:tt $g:tt $($rest:tt)*) => {
        $crate::__v1_link_sender! {
            @segment $ctx [$($layer)*] $acc [0 1 2 3 4 5 6] [$a $b $c $d $e $f $g] [$($rest)*]
        }
    };
    (@segment [$($ctx:tt)*] $layer:tt [$($acc:tt)*] [] [] []) => {
        $crate::__v1_link_sender! { $($ctx)* indices [$($acc)*]; }
    };
    (@segment $ctx:tt [$($layer:tt)*] $acc:tt [] [] [$($rest:tt)+]) => {
        $crate::__v1_link_sender! { @next_seven $ctx [_ $($layer)*] $acc $($rest)+ }
    };
    (@segment $ctx:tt [$($layer:tt)*] $acc:tt [$idx:literal $($idxs:literal)*] [$w:tt $($seg:tt)*] $rest:tt) => {
        $crate::__v1_link_sender! {
            @build_index $ctx [$($layer)*]
            $crate::composition::__private::nitori_driver::nitori_hetero::position::In<$idx>;
            $acc, [$($layer)*], [$($idxs)*], [$($seg)*], $rest
        }
    };
    (@build_index $ctx:tt [] $idx_ty:ty; [$($acc:tt)*], $layer:tt, $idxs:tt, $seg:tt, $rest:tt) => {
        $crate::__v1_link_sender! {
            @segment $ctx $layer [$($acc)* [$idx_ty]] $idxs $seg $rest
        }
    };
    (@build_index $ctx:tt [_ $($rem:tt)*] $idx_ty:ty; $($rest:tt)*) => {
        $crate::__v1_link_sender! {
            @build_index $ctx [$($rem)*]
            $crate::composition::__private::nitori_driver::nitori_hetero::position::Next<$idx_ty>;
            $($rest)*
        }
    };
    (
        @emit $gen:tt
        [$q:ty], [$($t:tt)+], [$($p:tt)+], [$($owner:tt)+],
        [$($own:tt)+], [$($tokens:tt)+], [$($early:tt)+];
        empty_content_before $empty_before:tt;
        empty_content_after $empty_after:tt;
        empty_writers $empty_writers:tt;
        writer_before $writer_before:tt;
        writer_after $writer_after:tt;
        writers $writers:tt;
        retained [$($retained:tt)+];
        extra_need [$($extra_need:tt)+];
        indices [$($indices:tt)*];
    ) => {
        $crate::__v1_link_sender! {
            @pair_before [] [$($indices)*] $writer_before
            {
                @emit_with_before $gen [$q], [$($t)+], [$($p)+], [$($owner)+],
                [$($own)+], [$($tokens)+], [$($early)+];
                empty_content_before $empty_before;
                empty_content_after $empty_after;
                empty_writers $empty_writers;
                writer_after $writer_after;
                writers $writers;
                retained [$($retained)+];
                extra_need [$($extra_need)+];
            }
        }
    };
    (@pair_before [$($out:tt)*] $indices:tt [[$($owner:tt)+] [$part:ty] [empty] $(, $($rest:tt)*)?] $cont:tt) => {
        $crate::__v1_link_sender! {
            @pair_before [$($out)* [empty [$part]]] $indices [$($($rest)*)?] $cont
        }
    };
    (@pair_before [$($out:tt)*] [$idx:tt $($indices:tt)*] [[$($owner:tt)+] [$part:ty] [write $need:ty] $(, $($rest:tt)*)?] $cont:tt) => {
        $crate::__v1_link_sender! {
            @pair_before [$($out)* [write [$($owner)+] $idx]] [$($indices)*] [$($($rest)*)?] $cont
        }
    };
    (@pair_before $before_out:tt $indices:tt [] {
        @emit_with_before $gen:tt [$q:ty], [$($t:tt)+], [$($p:tt)+], [$($owner:tt)+],
        [$($own:tt)+], [$($tokens:tt)+], [$($early:tt)+];
        empty_content_before $empty_before:tt;
        empty_content_after $empty_after:tt;
        empty_writers $empty_writers:tt;
        writer_after $writer_after:tt;
        writers $writers:tt;
        retained $retained:tt;
        extra_need $extra_need:tt;
    }) => {
        $crate::__v1_link_sender! {
            @pair_after [] $indices $writer_after
            {
                @emit_final $gen [$q], [$($t)+], [$($p)+], [$($owner)+],
                [$($own)+], [$($tokens)+], [$($early)+];
                empty_content_before $empty_before;
                empty_content_after $empty_after;
                empty_writers $empty_writers;
                before_branches $before_out;
                writers $writers;
                retained $retained;
                extra_need $extra_need;
            }
        }
    };
    (@pair_after [$($out:tt)*] $indices:tt [[$($owner:tt)+] [$part:ty] [empty] $(, $($rest:tt)*)?] $cont:tt) => {
        $crate::__v1_link_sender! {
            @pair_after [$($out)* [empty [$part]]] $indices [$($($rest)*)?] $cont
        }
    };
    (@pair_after [$($out:tt)*] [$idx:tt $($indices:tt)*] [[$($owner:tt)+] [$part:ty] [write $need:ty] $(, $($rest:tt)*)?] $cont:tt) => {
        $crate::__v1_link_sender! {
            @pair_after [$($out)* [write [$($owner)+] $idx]] [$($indices)*] [$($($rest)*)?] $cont
        }
    };
    (@pair_after $after_out:tt [] [] {
        @emit_final $($rest:tt)*
    }) => {
        $crate::__v1_link_sender! {
            @emit_final $($rest)* after_branches $after_out;
        }
    };
    (
        @emit_final [[$($g_decl_trail:tt)*] [$($g_decl_lead:tt)*] [$($g_args:tt)*] [$($g_args_lead:tt)*]]
        [$q:ty], [$($t:tt)+], [$($p:tt)+], [$($owner:tt)+],
        [$($own:tt)+], [$($tokens:tt)+], [$($early:tt)+];
        empty_content_before [$([$($empty_before:tt)+]),*];
        empty_content_after [$([$($empty_after:tt)+]),*];
        empty_writers [$($empty_writers:ty),*];
        before_branches [$($before_branch:tt)*];
        writers $writers:tt;
        retained [$($retained:tt)+];
        extra_need [$($extra_need:tt)+];
        after_branches [$($after_branch:tt)*];
    ) => {
        $crate::__v1_link_sender! { @marker [[$($g_decl_trail)*]] [$q] }

        #[$crate::composition::__private::nitori_driver::export_needs]
        impl<$($g_decl_trail)*> $crate::composition::__private::nitori_driver::capability::Capability
            for SendPathCapability $($g_args)*
        {
            type Needs = $crate::composition::__private::nitori_driver::need::Cap<
                $crate::v1::driver_declarations::V1SendPathCapability<
                    $($t)+, $($p)+, $q, $($own)+, $($tokens)+, $($early)+, $($retained)+,
                    $($extra_need)+,
                    SentStateOf<$($t)+, $($p)+>, LossStateOf<$($t)+, $($p)+>,
                >,
            >;
            type Object<'a, I: $crate::composition::__private::nitori_driver::need::Pos> =
                $crate::v1::driver_declarations::DeclaredSendPathLoan<
                    'a,
                    <I as $crate::composition::__private::nitori_driver::need::Pos>::Inner,
                    $($t)+, $($p)+, $q, $($own)+, $($tokens)+, $($early)+, $($retained)+,
                    $($extra_need)+,
                    SentStateOf<$($t)+, $($p)+>, LossStateOf<$($t)+, $($p)+>,
                >;

            fn assemble<'a, I: $crate::composition::__private::nitori_driver::need::Pos>(
                view: $crate::composition::__private::nitori_driver::need::View<'a, Self::Needs, I>,
            ) -> Self::Object<'a, I> {
                view
            }
        }

        const _: () = {
            use $crate::composition::__private::nitori_driver::{
                capability::{BranchOwner, ContributionOf, DispatchBranch, EachRun, EmptyBranch},
                need::EmptyPos,
            };
            use $crate::{
                frame_source::driver::FrameWritePlans,
                send_strategy::{DriverContent, SendStrategyTypes},
                v1::{
                    driver_declarations::{
                        ExtensionFrameWriterBranch, SendExtraWriter, V1DriverContentLoan,
                        V1FrameWriteLoan,
                    },
                    send::{
                        SendTypes, V1FrameWriterLoan,
                        pending_driver::{DriverContentPlans, DriverContents, GatherV1Content},
                    },
                },
            };

            $crate::__v1_link_sender! { @gather_marker [[$($g_decl_trail)*]] [$q] }

            impl<$($g_decl_trail)*> BranchOwner for Gather $($g_args)* {
                type Part = $($owner)+;
            }

            impl<$($g_decl_trail)*> DispatchBranch<
                GatherV1Content<'_, $($t)+>,
                (),
                &mut DriverContent<<SendTypes<$($t)+, $($p)+> as SendStrategyTypes>::SendIntents>,
                (),
            > for Gather $($g_args)* {
                fn run(
                    fields: &mut GatherV1Content<'_, $($t)+>,
                    (): (),
                    content: &mut DriverContent<
                        <SendTypes<$($t)+, $($p)+> as SendStrategyTypes>::SendIntents,
                    >,
                ) {
                    <ContributionOf<$($owner)+, DriverContents, $q> as EachRun<
                        DriverContents,
                        DriverContent<<SendTypes<$($t)+, $($p)+> as SendStrategyTypes>::SendIntents>,
                    >>::each_run::<EmptyPos>(*fields, content);
                }
            }

            impl<$($g_decl_trail)*> DriverContentPlans<
                <SendTypes<$($t)+, $($p)+> as SendStrategyTypes>::SendIntents,
            > for $q {
                type Loan<'t> = GatherV1Content<'t, $($t)+>;
                type Branches = List![
                    $(EmptyBranch<$($empty_before)+>,)* Gather $($g_args)*,
                    $(EmptyBranch<$($empty_after)+>,)* EmptyBranch<$crate::composition::__private::nitori_driver_timer::Part<$q>>,
                ];
            }

            impl<$($g_decl_trail)*> V1DriverContentLoan<$($t)+, $($p)+> for $q {
                fn into_content_loan<'a>(contents: GatherV1Content<'a, $($t)+>) -> Self::Loan<'a> {
                    contents
                }
            }

            $crate::__v1_link_sender! {
                @check_extra_writers [[$($g_decl_trail)*]] [$q] $writers
            }

            impl<$($g_decl_trail)*> FrameWritePlans<$($p)+> for $q {
                type Loan<'t> = V1FrameWriterLoan<
                    't, $($t)+, $($p)+,
                    <$($extra_need)+ as SendExtraWriter>::Loan<'t>,
                >;
                type Branches = List![
                    $($crate::__v1_link_sender!(@branch [$q] $before_branch),)*
                    ContributionOf<$($owner)+, FrameWriters, $q>,
                    $($crate::__v1_link_sender!(@branch [$q] $after_branch),)*
                    $(EmptyBranch<$empty_writers>),*
                ];
            }

            impl<$($g_decl_trail)*> V1FrameWriteLoan<
                $($t)+,
                $($p)+,
                $($extra_need)+,
            > for $q {
                fn into_write_loan<'a>(
                    writer: V1FrameWriterLoan<
                        'a,
                        $($t)+,
                        $($p)+,
                        <$($extra_need)+ as SendExtraWriter>::Loan<'a>,
                    >,
                ) -> Self::Loan<'a> {
                    writer
                }

                fn clear_writer_repeats(loan: &mut Self::Loan<'_>) {
                    $crate::v1::sending::fill_datagram_driver::clear_repeats::<$($t)+>(loan.crypto);
                }
            }
        };
    };
    (@marker [[]] [$q:ty]) => {
        #[doc(hidden)]
        pub struct SendPathCapability<Scope = $q>(::core::marker::PhantomData<fn() -> Scope>);
    };
    (@marker [[$($g_decl_trail:tt)+]] [$q:ty]) => {
        #[doc(hidden)]
        pub struct SendPathCapability<$($g_decl_trail)+>(::core::marker::PhantomData<fn() -> Choices>);
    };
    (@gather_marker [[]] [$q:ty]) => {
        #[doc(hidden)]
        pub struct Gather<Scope = $q>(::core::marker::PhantomData<fn() -> Scope>);
    };
    (@gather_marker [[$($g_decl_trail:tt)+]] [$q:ty]) => {
        #[doc(hidden)]
        pub struct Gather<$($g_decl_trail)+>(::core::marker::PhantomData<fn() -> Choices>);
    };
    (@check_extra_writers [[$($g_decl_trail:tt)*]] [$q:ty] [$([[$($owner:tt)+] [$need:ty]])+]) => {
        const _: () = {
            #[allow(dead_code)]
            fn check_writer_needs<W, N>()
            where
                W: $crate::composition::__private::nitori_driver::capability::Contribute<
                    FrameWriters,
                    Needs = N,
                >,
            {}

            #[allow(dead_code)]
            fn __check_writers<$($g_decl_trail)*>() {
                $(
                    check_writer_needs::<ContributionOf<$($owner)+, FrameWriters, $q>, $need>();
                )+
            }
        };
    };
    (@check_extra_writers $gen:tt [$q:ty] []) => {};
    (@branch [$q:ty] [empty [$part:ty]]) => { EmptyBranch<$part> };
    (@branch [$q:ty] [write [$($owner:tt)+] [$idx:ty]]) => {
        ExtensionFrameWriterBranch<ContributionOf<$($owner)+, FrameWriters, $q>, $idx>
    };
}
