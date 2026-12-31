//! The host's line that composes its connections:
//! `composition!(impl Send for Mine: server Choices, [v1::Part, …])`, and
//! the trait it implements ([`ConnectionComposition`](super::ConnectionComposition)).
//!
//! The line lists the protocol parts in protocol order, each by the path
//! of its type. Beside each part's type its module exports a hidden macro
//! of the same name, which hands the composition what it writes for the
//! part: version 1 says it is version 1; an extension gives the items it
//! declares, its driver part and how it writes frames. The line names the
//! role, `server` or `client`, since version 1 composes different
//! components in each.

/// What `composition!` writes for version 1: the hidden macro of
/// [`v1::Part`](crate::v1::Part).
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! { $($state)* [v1] }
    };
}

/// The steps of `composition!` for the nitori driver: take each part's
/// entry in turn, then write the composition.
#[doc(hidden)]
#[macro_export]
#[allow_internal_unstable(impl_trait_in_assoc_type, type_alias_impl_trait)]
macro_rules! __native_composition {
    // A part specifies the bounds for its loan once. Dispatch additionally
    // requires that the connection can process the frame with that loan.
    // Pass the needs as tokens. Capturing a type would wrap the list
    // macro in a group the driver's declaration reader cannot inspect.
    (
        @frame_receiver
        impl<$t:ident, $p:ident $(, $index:ident)?> for $receiver:ty
        where [$($loan:tt)*]
        needs { $($needs:tt)* }
        receive $(<$life:lifetime>)? ($frame:ty)
        where [$($run:tt)*]
        |$view:pat_param, $item:ident, $facts:pat_param, $closing:ident| $body:block
    ) => {
        #[nitori_driver::export_needs(export)]
        impl<$t, $p $(, $index)?> Contribute<FrameReceivers> for $receiver
        where $($loan)*
        {
            type Needs = $($needs)*;
        }

        const _: () = {
            use $crate::{
                clock::InstantOf, dispatch::DispatchFacts, error::ConnectionErrorOf,
                share::LinkPathIdentifierOf,
            };
            use nitori_driver::{capability::DispatchRun, need::{Pos, View}};

            trait ReceiveFrame<R: Contribute<FrameReceivers>, F, Packet, Error> {
                fn receive<Position: Pos>(
                    needs: View<'_, R::Needs, Position>,
                    frame: F,
                    packet: &Packet,
                    closing: bool,
                ) -> Result<(), Error>;
            }

            impl<$($life,)? $t, $p $(, $index)?> ReceiveFrame<
                $receiver, $frame, DispatchFacts<InstantOf<$t>, LinkPathIdentifierOf<$t, $p>>,
                ConnectionErrorOf<$p>,
            > for $crate::kind::Connection<$t, $p>
            where $($loan)* $($run)*
            {
                fn receive<Position: Pos>(
                    $view: View<'_, $($needs)*, Position>,
                    $item: $frame,
                    $facts: &DispatchFacts<InstantOf<$t>, LinkPathIdentifierOf<$t, $p>>,
                    $closing: bool,
                ) -> Result<(), ConnectionErrorOf<$p>> $body
            }

            impl<$($life,)? $t, $p $(, $index)?> DispatchRun<
                FrameReceivers, $frame,
                (&DispatchFacts<InstantOf<$t>, LinkPathIdentifierOf<$t, $p>>, bool),
                Result<(), ConnectionErrorOf<$p>>,
            > for $receiver
            where
                $t: $crate::clock::ConnectionChoices,
                $p: $crate::share::LogicalPathKeys + $crate::error::ConnectionErrorsOf,
                Self: Contribute<FrameReceivers>,
                $crate::kind::Connection<$t, $p>: ReceiveFrame<
                    Self, $frame, DispatchFacts<InstantOf<$t>, LinkPathIdentifierOf<$t, $p>>,
                    ConnectionErrorOf<$p>,
                >,
            {
                fn dispatch_run<Position: Pos>(
                    needs: View<'_, Self::Needs, Position>,
                    frame: $frame,
                    (packet, closing): (&DispatchFacts<InstantOf<$t>, LinkPathIdentifierOf<$t, $p>>, bool),
                ) -> Result<(), ConnectionErrorOf<$p>> {
                    <$crate::kind::Connection<$t, $p> as ReceiveFrame<Self, _, _, _>>::receive::<Position>(
                        needs, frame, packet, closing,
                    )
                }
            }
        };
    };

    // Ask the next part for its entry.
    (@next $h:tt $acc:tt [:: $($seg:ident)::+ < $($gen:ty),+ $(,)? > $(, $($rest:tt)*)?]) => {
        :: $($seg)::+! {
            [$($gen),+] [$crate::__native_composition] [@got $h $acc [:: $($seg)::+<$($gen),+>] [$($($rest)*)?]]
        }
    };
    (@next $h:tt $acc:tt [$($seg:ident)::+ < $($gen:ty),+ $(,)? > $(, $($rest:tt)*)?]) => {
        $($seg)::+! {
            [$($gen),+] [$crate::__native_composition] [@got $h $acc [$($seg)::+<$($gen),+>] [$($($rest)*)?]]
        }
    };
    (@next $h:tt $acc:tt [:: $($seg:ident)::+ $(, $($rest:tt)*)?]) => {
        :: $($seg)::+! {
            [$crate::__native_composition] [@got $h $acc [:: $($seg)::+] [$($($rest)*)?]]
        }
    };
    (@next $h:tt $acc:tt [$($seg:ident)::+ $(, $($rest:tt)*)?]) => {
        $($seg)::+! {
            [$crate::__native_composition] [@got $h $acc [$($seg)::+] [$($($rest)*)?]]
        }
    };
    (@next $h:tt [[] $after:tt] []) => {
        ::core::compile_error!("composition!: the parts do not list a base protocol part (such as `v1::Part`)");
    };
    (@next $h:tt $acc:tt []) => {
        $crate::__native_composition! { @retained $h $acc }
    };
    (@next $h:tt $acc:tt [$($other:tt)*]) => {
        ::core::compile_error!("composition!: write each part as the path of its type");
    };

    // Base protocol part (v1 or parallel root) and extensions after it.
    (@got $h:tt [[] $after:tt] $path:tt $rest:tt [v1]) => {
        $crate::__native_composition! { @next $h [[$path [v1]] $after] $rest }
    };
    (
        @got $h:tt [[] $after:tt] $path:tt $rest:tt
        [base { $($bdecl:tt)* } [$($extra_parts:tt)*] [$($split_fn:tt)+]]
    ) => {
        $crate::__native_composition! {
            @next $h [[$path [base { $($bdecl)* } [$($extra_parts)*] [$($split_fn)+]]] $after] $rest
        }
    };
    (@got $h:tt [[$($base:tt)+] $after:tt] $path:tt $rest:tt [v1]) => {
        ::core::compile_error!("composition!: a base protocol part is listed twice");
    };
    (@got $h:tt [[$($base:tt)+] $after:tt] $path:tt $rest:tt [base $($entry:tt)*]) => {
        ::core::compile_error!("composition!: a base protocol part is listed twice");
    };
    (@got $h:tt [[] $after:tt] $path:tt $rest:tt [ext $($entry:tt)*]) => {
        ::core::compile_error!("composition!: extensions must follow the base protocol part");
    };
    (@got $h:tt [$base:tt [$($after:tt)*]] $path:tt $rest:tt [ext $($entry:tt)*]) => {
        $crate::__native_composition! {
            @next $h [$base [$($after)* [$path $($entry)*]]] $rest
        }
    };

    // The summaries the extensions keep of sent packets: right-folded into
    // `CombinedRetainedFeedback` when multiple extensions keep any. Extensions
    // with `[]` are recorded so their empty summary sum is checked symmetrically.
    (@retained $h:tt [
        $base:tt
        [$([$apath:tt $adecl:tt $adriver:tt $awriter:tt $akept:tt])*]
    ]) => {
        $crate::__native_composition! {
            @partition_retained $h [
                $base [$([$apath $adecl $adriver $awriter])*]
            ] [] [] [$([$apath $akept])*]
        }
    };
    (@partition_retained $h:tt $acc:tt $empty_paths:tt $kept:tt []) => {
        $crate::__native_composition! { @emit $h $acc $empty_paths $kept }
    };
    (@partition_retained $h:tt $acc:tt [$($empty_paths:tt)*] $kept:tt [[$path:tt []] $($rest:tt)*]) => {
        $crate::__native_composition! {
            @partition_retained $h $acc [$($empty_paths)* $path] $kept [$($rest)*]
        }
    };
    (@partition_retained $h:tt $acc:tt $empty_paths:tt [$($kept:tt)*] [[$path:tt [$($cap:tt)+]] $($rest:tt)*]) => {
        $crate::__native_composition! {
            @partition_retained $h $acc $empty_paths [$($kept)* $($cap)+] [$($rest)*]
        }
    };

    (@emit $h:tt $acc:tt $empty_paths:tt []) => {
        $crate::__native_composition! { @write $h $acc $empty_paths [NoAdditionalFeedback] }
    };
    (@emit $h:tt $acc:tt $empty_paths:tt [[$($kept:tt)+]]) => {
        $crate::__native_composition! { @write $h $acc $empty_paths [$($kept)+] }
    };
    (@emit $h:tt $acc:tt $empty_paths:tt [$($kept:tt)+]) => {
        $crate::__native_composition! { @reverse_retained $h $acc $empty_paths [$($kept)+] [] }
    };
    (@reverse_retained $h:tt $acc:tt $empty_paths:tt [$first:tt $($rest:tt)*] [$($rev:tt)*]) => {
        $crate::__native_composition! { @reverse_retained $h $acc $empty_paths [$($rest)*] [$first $($rev)*] }
    };
    (@reverse_retained $h:tt $acc:tt $empty_paths:tt [] [[$($last:tt)+] $($rest:tt)*]) => {
        $crate::__native_composition! { @fold_retained $h $acc $empty_paths [$($last)+] [$($rest)*] }
    };
    (@fold_retained $h:tt $acc:tt $empty_paths:tt [$($folded:tt)+] [[$($next:tt)+] $($rest:tt)*]) => {
        $crate::__native_composition! {
            @fold_retained $h $acc $empty_paths [CombinedRetainedFeedback<$($next)+, $($folded)+>] [$($rest)*]
        }
    };
    (@fold_retained $h:tt $acc:tt $empty_paths:tt [$($folded:tt)+] []) => {
        $crate::__native_composition! { @write $h $acc $empty_paths [$($folded)+] }
    };

    (
        @write [[$($send:tt)?] [$c:ty] [$role:ident] [$t:ty]] [
            [[$($base_path:tt)+] $base_kind:tt]
            [$([[$($apath:tt)+] {$($adecl:tt)*} [$($adriver:tt)+] $awriter:tt])*]
        ] [$([$($empty_path:tt)+])*] [$($kept:tt)+]
    ) => {
        const _: () = {
            #[allow(
                non_snake_case,
                unused_imports,
                unreachable_pub,
                missing_docs,
                reason = "bind caller choice and target types before entering the composition module"
            )]
            mod __sakuya_host {
                use super::*;

                pub type __SakuyaHostChoices = $t;
                pub type __SakuyaHostTarget = $c;

                #[allow(
                    clippy::type_complexity,
                    clippy::too_many_arguments,
                    unused_imports,
                    unreachable_pub,
                    missing_docs,
                    reason = "the composition generates its loans, calls and imports"
                )]
                pub mod composition {
                    use super::super::*;
                    use $crate::composition::__private::nitori_driver::{
                        capability::Capability,
                        need::{EmptyPos, Members as _},
                        nitori_hetero::list_pat,
                        structure::KeyAddress,
                    };
                    use $crate::composition::__private::nitori_driver;
                    // The caller may import the public handshake authority
                    // with the same name as the key level used by reactions.
                    use $crate::v1::component_events::level::Handshake;
                    use $crate::v1::driver_declarations::*;
                    $crate::__native_composition! { @base_decls $base_kind }
                    $($($adecl)*)*

                    /// The connection's choices.
                    pub type Choices = super::__SakuyaHostChoices;
                    /// The connection's protocol parts.
                    pub type Protocol =
                        $crate::composition::__private::nitori_driver::nitori_hetero::List![$($base_path)+ $(, $($apath)+)*];
                    $crate::composition::__private::assert_frame_types_disjoint!(Protocol);
                    /// The host's named composition type.
                    type Target = super::__SakuyaHostTarget;
                    type CompositionClock = <Choices as $crate::clock::ConnectionChoices>::Clock;
                    type CompositionLinkKey = $crate::clock::LinkIdOf<Choices>;

                    $crate::__native_composition! {
                        @role $role;
                        base $base_kind;
                        extensions before [];
                        after [$([$($adriver)+] [$($apath)+] $awriter),*];
                        retained [$($kept)+];
                    }

                    const _: () = {
                        #[allow(dead_code)]
                        fn __check_empty_retained() {
                            $(
                                assert_empty_retained_feedback_part::<Choices, $($empty_path)+>();
                            )*
                        }
                    };

                    /// The driver of a new connection; see
                    /// `ConnectionComposition::connection`.
                    pub fn try_connection(
                        clock: CompositionClock,
                        connection: $crate::start::ConnectionArgsOf<Choices, Protocol>,
                        path: $crate::share::PathKey<Protocol>,
                        link: <Choices as $crate::clock::ConnectionChoices>::Link,
                    ) -> ::core::result::Result<$crate::v1::handshake::Started<Target>, $crate::protocol::IncompatibleQuicBitError> {
                        $crate::__native_composition! {
                            @build_connection $base_kind, clock, connection, path, link
                        }
                    }
                }
            }

            use __sakuya_host::composition;

            impl $crate::connection_driver::ConnectionComposition for __sakuya_host::__SakuyaHostTarget {
                type Choices = composition::Choices;
                type Protocol = composition::Protocol;
                type Driver = Self;

                fn connection(
                    clock: <composition::Choices as $crate::clock::ConnectionChoices>::Clock,
                    connection: $crate::start::ConnectionArgsOf<
                        composition::Choices,
                        composition::Protocol,
                    >,
                    path: $crate::share::PathKey<composition::Protocol>,
                    link: <composition::Choices as $crate::clock::ConnectionChoices>::Link,
                ) -> $crate::v1::handshake::Started<Self> {
                    <Self as $crate::connection_driver::ConnectionComposition>::try_connection(clock, connection, path, link)
                        .expect("initial link cannot receive the advertised QUIC Bit values")
                }

                fn try_connection(
                    clock: <composition::Choices as $crate::clock::ConnectionChoices>::Clock,
                    connection: $crate::start::ConnectionArgsOf<
                        composition::Choices,
                        composition::Protocol,
                    >,
                    path: $crate::share::PathKey<composition::Protocol>,
                    link: <composition::Choices as $crate::clock::ConnectionChoices>::Link,
                ) -> ::core::result::Result<$crate::v1::handshake::Started<Self>, $crate::protocol::IncompatibleQuicBitError> {
                    composition::try_connection(clock, connection, path, link)
                }

                fn drop_driver(
                    driver: ::core::mem::ManuallyDrop<
                        $crate::composition::__private::nitori_driver::driver::Driver<
                            Self::Driver,
                        >,
                    >,
                ) {
                    drop(::core::mem::ManuallyDrop::into_inner(driver));
                }
            }

            $crate::stream_access!(impl for __sakuya_host::__SakuyaHostTarget);
            $crate::__native_composition! { @send [$($send)?] [$c] }
        };
    };

    (@base_decls [v1]) => {};
    (@base_decls [base { $($bdecl:tt)* } $extra:tt $split:tt]) => {
        $($bdecl)*
    };

    (@build_connection [v1], $clock:ident, $connection:ident, $path:ident, $link:ident) => {{
        use $crate::composition::__private::nitori_driver::nitori_hetero::list::Append as _;
        // The parts' inputs, in protocol order, split into the
        // root's start and the driver parts' arguments; the
        // timer part takes none.
        let (starts, args) =
            <Protocol as $crate::start::PartStarts<Choices, Protocol>>::split_inputs(
                $connection,
            );
        let args = args.append(());
        $crate::connection_driver::ConnectionDriver::<Target>::try_start(
            $clock, starts, args, $path, $link,
        )
    }};
    (
        @build_connection
        [base $bdecl:tt $extra:tt [$($split_fn:tt)+]],
        $clock:ident, $connection:ident, $path:ident, $link:ident
    ) => {{
        use $crate::composition::__private::nitori_driver::nitori_hetero::list::{
            Append as _, Concat as _, HeadTail, NonEmpty as _,
        };
        let (starts, args) =
            <Protocol as $crate::start::PartStarts<Choices, Protocol>>::split_inputs(
                $connection,
            );
        let HeadTail {
            head: root_args,
            tail: ext_args,
        } = args.pop_head();
        let (v1_args, extra_args) = ($($split_fn)+)(root_args);
        let args = ext_args.concat(extra_args).prepend(v1_args).append(());
        $crate::connection_driver::ConnectionDriver::<Target>::try_start(
            $clock, starts, args, $path, $link,
        )
    }};

    // Version 1's calls for the role: the server's and the client's own
    // components are written with the side's parameters.
    (@role server; base [v1]; $($rest:tt)*) => {
        $crate::__v1_native_calls! {
            for [Target, Choices, Protocol, CompositionClock, CompositionLinkKey];
            side server [NewTokenSource<
                <<Choices as $crate::v1::common_choices::V1Choices>::Side
                    as $crate::v1::ServerSide>::NewTokenIssuer
            >];
            $($rest)*
            contributions [];
            extra_parts [];
            scoped {}
            @host [host]
        }
    };
    (
        @role server;
        base [base $bdecl:tt [$($extra_parts:tt)*] $split:tt];
        $($rest:tt)*
    ) => {
        $crate::__v1_native_calls! {
            for [Target, Choices, Protocol, CompositionClock, CompositionLinkKey];
            side server [NewTokenSource<
                <<Choices as $crate::v1::common_choices::V1Choices>::Side
                    as $crate::v1::ServerSide>::NewTokenIssuer
            >];
            $($rest)*
            contributions [];
            extra_parts [$($extra_parts)*];
            scoped {}
            @host [host]
        }
    };
    (@role client; base [v1]; $($rest:tt)*) => {
        $crate::__v1_native_calls! {
            for [Target, Choices, Protocol, CompositionClock, CompositionLinkKey];
            side client [ClientOnlyState<
                <<Choices as $crate::v1::common_choices::V1Choices>::Side
                    as $crate::v1::ClientSide>::TokenSink,
                <<Choices as $crate::v1::common_choices::V1Choices>::Side
                    as $crate::v1::ClientSide>::RetryPolicy,
            >];
            $($rest)*
            contributions [];
            extra_parts [];
            scoped {}
            @host [host]
        }
    };
    (
        @role client;
        base [base $bdecl:tt [$($extra_parts:tt)*] $split:tt];
        $($rest:tt)*
    ) => {
        $crate::__v1_native_calls! {
            for [Target, Choices, Protocol, CompositionClock, CompositionLinkKey];
            side client [ClientOnlyState<
                <<Choices as $crate::v1::common_choices::V1Choices>::Side
                    as $crate::v1::ClientSide>::TokenSink,
                <<Choices as $crate::v1::common_choices::V1Choices>::Side
                    as $crate::v1::ClientSide>::RetryPolicy,
            >];
            $($rest)*
            contributions [];
            extra_parts [$($extra_parts)*];
            scoped {}
            @host [host]
        }
    };
    (@role $other:ident; base $base:tt; $($rest:tt)*) => {
        ::core::compile_error!("composition!: the role is `server` or `client`");
    };

    // Bind a concrete host and choices to an already-checked generic family.
    (@bind [[$($send:tt)?] [$c:ty] [$t:ty] [$($family:tt)+]]) => {
        $crate::composition::__private::assert_frame_types_disjoint!($($family)+::Protocol);
        impl $crate::connection_driver::ConnectionComposition for $c {
            type Choices = $t;
            type Protocol = $($family)+::Protocol;
            type Driver = $($family)+::Composition<$t>;

            fn connection(
                clock: <$t as $crate::clock::ConnectionChoices>::Clock,
                connection: $crate::start::ConnectionArgsOf<$t, $($family)+::Protocol>,
                path: $crate::share::PathKey<$($family)+::Protocol>,
                link: <$t as $crate::clock::ConnectionChoices>::Link,
            ) -> $crate::v1::handshake::Started<Self> {
                $($family)+::connection_for::<$c>(clock, connection, path, link)
            }

            fn drop_driver(
                driver: ::core::mem::ManuallyDrop<
                    $crate::composition::__private::nitori_driver::driver::Driver<Self::Driver>,
                >,
            ) {
                $($family)+::drop_driver::<$t>(driver);
            }
        }
        $crate::stream_access!(impl for $c);
        $crate::__native_composition! { @send [$($send)?] [$c] }
    };

    // `impl Send for`: the connection's driver is `Send`.
    (@send [] [$c:ty]) => {};
    (@send [Send] [$c:ty]) => {
        const _: () = {
            fn send<X: ::core::marker::Send>() {}
            let _ = send::<$crate::connection_driver::ConnectionDriver<$c>>;
        };
    };
}
