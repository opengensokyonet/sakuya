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
        $(plan [$plan:ty];)?
    ) => {
        $crate::__v1_link_sender! {
            @find_writer $gen [];
            $(([$($before)+] $before_writer))* $(([$($after)+] $after_writer))*;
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
    (@find_writer $gen:tt $writer:tt; ($owner:tt [empty]) $($rest:tt)*) => {
        $crate::__v1_link_sender! { @find_writer $gen $writer; $($rest)* }
    };
    (@find_writer $gen:tt []; ($owner:tt [write $queues:ty]) $($rest:tt)*) => {
        $crate::__v1_link_sender! { @find_writer $gen [$owner [$queues]]; $($rest)* }
    };
    (
        @find_writer $gen:tt $extension_writer:tt; ;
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
            @with_extra_need $extension_writer {
                @emit $gen [$q], [$($t)+], [$($p)+], [$($owner)+], [$($own)+], [$($tokens)+], [$($early)+];
                empty_content_before $empty_before;
                empty_content_after $empty_after;
                empty_writers $empty_writers;
                writer_before $writer_before; writer_after $writer_after;
                writer_extension $extension_writer;
                retained [$($retained)+];
            }
        }
    };
    // `#[export_needs]` reads the need tokens literally, so the extra writer
    // need is resolved to concrete tokens before `@emit` instead of being
    // left as a nested macro call.
    (@with_extra_need [] { $($rest:tt)* }) => {
        $crate::__v1_link_sender! { $($rest)* extra_need [List0]; }
    };
    (@with_extra_need [$extra_owner:tt [$queues:ty]] { $($rest:tt)* }) => {
        $crate::__v1_link_sender! {
            $($rest)* extra_need [List![Under<HandshakeConfirmation, Mut<$queues>>]];
        }
    };
    (
        @emit [[$($g_decl_trail:tt)*] [$($g_decl_lead:tt)*] [$($g_args:tt)*] [$($g_args_lead:tt)*]]
        [$q:ty], [$($t:tt)+], [$($p:tt)+], [$($owner:tt)+],
        [$($own:tt)+], [$($tokens:tt)+], [$($early:tt)+];
        empty_content_before [$([$($empty_before:tt)+]),*];
        empty_content_after [$([$($empty_after:tt)+]),*];
        empty_writers [$($empty_writers:ty),*];
        writer_before [$([$($before:tt)+] [$before_part:ty] $before_writer:tt),*];
        writer_after [$([$($after:tt)+] [$after_part:ty] $after_writer:tt),*];
        writer_extension [$([$($extra_owner:tt)+] [$queues:ty])?];
        retained [$($retained:tt)+];
        extra_need [$($extra_need:tt)+];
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
                    driver_declarations::{V1DriverContentLoan, V1FrameWriteLoan},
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
                @check_extra_writer [[$($g_decl_trail)*]] [$q] $([$($extra_owner)+] [$queues])?
            }

            impl<$($g_decl_trail)*> FrameWritePlans<$($p)+> for $q {
                type Loan<'t> = V1FrameWriterLoan<
                    't, $($t)+, $($p)+,
                    $crate::__v1_link_sender!(@extra_type ['t] $([$queues])?),
                >;
                type Branches = List![
                    $($crate::__v1_link_sender!(@branch [$q] [$($before)+] [$before_part] $before_writer),)*
                    ContributionOf<$($owner)+, FrameWriters, $q>,
                    $($crate::__v1_link_sender!(@branch [$q] [$($after)+] [$after_part] $after_writer),)*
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
                        $crate::__v1_link_sender!(@extra_type ['a] $([$queues])?),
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
    (@extra_type [$loan:lifetime] [$queues:ty]) => { Option<&$loan mut $queues> };
    (@extra_type [$loan:lifetime]) => { () };
    (@check_extra_writer [[$($g_decl_trail:tt)*]] [$q:ty] [$($owner:tt)+] [$queues:ty]) => {
        fn check_writer_needs<W>()
        where
            W: $crate::composition::__private::nitori_driver::capability::Contribute<
                FrameWriters,
                Needs = $crate::composition::__private::nitori_driver::need::Under<
                    $crate::v1::confirmation::HandshakeConfirmation,
                    $crate::composition::__private::nitori_driver::need::Mut<$queues>,
                >,
            >,
        {}
        const _: () = {
            #[allow(dead_code)]
            fn __check_writer<$($g_decl_trail)*>() {
                check_writer_needs::<ContributionOf<$($owner)+, FrameWriters, $q>>();
            }
        };
    };
    (@check_extra_writer $gen:tt [$q:ty]) => {};
    (@branch [$q:ty] $owner:tt [$part:ty] [empty]) => { EmptyBranch<$part> };
    (@branch [$q:ty] [$($owner:tt)+] [$part:ty] [write $queues:ty]) => {
        ContributionOf<$($owner)+, FrameWriters, $q>
    };
}
