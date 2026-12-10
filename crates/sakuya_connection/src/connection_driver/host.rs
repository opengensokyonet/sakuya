//! The host's line that composes its connections:
//! `composition!(impl Send for Mine: server Choices, [v1::Part, …])`, and
//! the trait it implements ([`NativeComposition`]).
//!
//! The line lists the protocol parts in protocol order, each by the path
//! of its type. Beside each part's type its module exports a hidden macro
//! of the same name, which hands the composition what it writes for the
//! part: version 1 says it is version 1; an extension gives the items it
//! declares, its driver part and how it writes frames. The line names the
//! role, `server` or `client`, since version 1 composes different
//! components in each.

use crate::{
    clock::ConnectionChoices,
    share::{LogicalPathKeys, PathKey},
    start::{ConnectionArgsOf, PartStarts},
    v1,
};

use super::{ConnectionDriver, ConnectionOperations};

/// The host's composition of the connections of the choices `T` with the
/// protocol parts `L` on the nitori driver (`NativeComposition`):
/// `composition!(impl for Mine: server Choices, [parts])` implements it
/// for `Mine`.
pub trait NativeComposition<T: v1::Choices, L: LogicalPathKeys + PartStarts<T, L>> {
    /// The composition the line generates.
    #[doc(hidden)]
    type Composition: ConnectionOperations<Choices = T, Protocol = L>;

    /// The driver of a new connection: its parts made from `connection`,
    /// read on `clock`, with the logical path `path` and its active link
    /// path over `link` asked for before the first poll.
    fn connection(
        clock: <T as ConnectionChoices>::Clock,
        connection: ConnectionArgsOf<T, L>,
        path: PathKey<L>,
        link: <T as ConnectionChoices>::Link,
    ) -> ConnectionDriver<Self::Composition>;
}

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
    // Ask the next part for its entry.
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
    (@next $h:tt [$before:tt [] $after:tt] []) => {
        ::core::compile_error!("composition!: the parts do not list version 1 (`v1::Part`)");
    };
    (@next $h:tt $acc:tt []) => {
        $crate::__native_composition! { @retained $h $acc }
    };
    (@next $h:tt $acc:tt [$($other:tt)*]) => {
        ::core::compile_error!("composition!: write each part as the path of its type");
    };

    // Version 1, and the extensions before and after it.
    (@got $h:tt [$before:tt [] $after:tt] $path:tt $rest:tt [v1]) => {
        $crate::__native_composition! { @next $h [$before [$path] $after] $rest }
    };
    (@got $h:tt [$before:tt [$($v1:tt)+] $after:tt] $path:tt $rest:tt [v1]) => {
        ::core::compile_error!("composition!: version 1 is listed twice");
    };
    (@got $h:tt [[$($before:tt)*] [] $after:tt] $path:tt $rest:tt [ext $($entry:tt)*]) => {
        $crate::__native_composition! { @next $h [[$($before)* [$path $($entry)*]] [] $after] $rest }
    };
    (@got $h:tt [$before:tt [$($v1:tt)+] [$($after:tt)*]] $path:tt $rest:tt [ext $($entry:tt)*]) => {
        $crate::__native_composition! {
            @next $h [$before [$($v1)+] [$($after)* [$path $($entry)*]]] $rest
        }
    };

    // The summaries the extensions keep of sent packets: right-folded into
    // `CombinedRetainedFeedback` when multiple extensions keep any. Extensions
    // with `[]` are recorded so their empty summary sum is checked symmetrically.
    (@retained $h:tt [
        [$([$bpath:tt $bdecl:tt $bdriver:tt $bwriter:tt $bkept:tt])*]
        $v1:tt
        [$([$apath:tt $adecl:tt $adriver:tt $awriter:tt $akept:tt])*]
    ]) => {
        $crate::__native_composition! {
            @partition_retained $h [
                [$([$bpath $bdecl $bdriver $bwriter])*] $v1 [$([$apath $adecl $adriver $awriter])*]
            ] [] [] [$([$bpath $bkept])* $([$apath $akept])*]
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
            [$([[$($bpath:tt)+] {$($bdecl:tt)*} [$($bdriver:tt)+] $bwriter:tt])*]
            [[$($v1:tt)+]]
            [$([[$($apath:tt)+] {$($adecl:tt)*} [$($adriver:tt)+] $awriter:tt])*]
        ] [$([$($empty_path:tt)+])*] [$($kept:tt)+]
    ) => {
        const _: () = {
            #[allow(
                clippy::type_complexity,
                clippy::too_many_arguments,
                unused_imports,
                unreachable_pub,
                missing_docs,
                reason = "the composition generates its loans, calls and imports"
            )]
            mod composition {
                use super::*;
                use $crate::composition::__private::nitori_driver::{
                    capability::Capability,
                    need::{EmptyPos, Members as _},
                    nitori_hetero::list_pat,
                    structure::KeyAddress,
                };
                use $crate::composition::__private::nitori_driver;
                use $crate::v1::driver_declarations::*;
                $($($bdecl)*)*
                $($($adecl)*)*

                /// The connection's choices.
                pub type Choices = $t;
                /// The connection's protocol parts.
                pub type Protocol =
                    $crate::composition::__private::nitori_driver::nitori_hetero::List![$($($bpath)+,)* $($v1)+ $(, $($apath)+)*];
                /// Gives the generated impls the visibility of their inputs.
                #[doc(hidden)]
                pub struct CompositionMarker<T, L>(::core::marker::PhantomData<fn() -> (T, L)>);
                #[doc(hidden)]
                pub type Q = CompositionMarker<Choices, Protocol>;
                type CompositionClock = <Choices as $crate::clock::ConnectionChoices>::Clock;
                type CompositionLinkKey = $crate::clock::LinkIdOf<Choices>;

                $crate::__native_composition! {
                    @role $role;
                    extensions before [$([$($bdriver)+] [$($bpath)+] $bwriter),*];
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
                /// `NativeComposition::connection`.
                pub(super) fn connection(
                    clock: CompositionClock,
                    connection: $crate::start::ConnectionArgsOf<Choices, Protocol>,
                    path: $crate::share::PathKey<Protocol>,
                    link: <Choices as $crate::clock::ConnectionChoices>::Link,
                ) -> $crate::connection_driver::ConnectionDriver<Q> {
                    use $crate::composition::__private::nitori_driver::nitori_hetero::list::Append as _;
                    // The parts' inputs, in protocol order, split into the
                    // root's start and the driver parts' arguments; the
                    // timer part takes none.
                    let (starts, args) =
                        <Protocol as $crate::start::PartStarts<Choices, Protocol>>::split_inputs(
                            connection,
                        );
                    let args = args.append(());
                    $crate::connection_driver::ConnectionDriver::<Q>::new(
                        clock, starts, args, path, link,
                    )
                }
            }

            impl $crate::connection_driver::NativeComposition<
                composition::Choices,
                composition::Protocol,
            > for $c {
                type Composition = composition::Q;

                fn connection(
                    clock: <composition::Choices as $crate::clock::ConnectionChoices>::Clock,
                    connection: $crate::start::ConnectionArgsOf<
                        composition::Choices,
                        composition::Protocol,
                    >,
                    path: $crate::share::PathKey<composition::Protocol>,
                    link: <composition::Choices as $crate::clock::ConnectionChoices>::Link,
                ) -> $crate::connection_driver::ConnectionDriver<composition::Q> {
                    composition::connection(clock, connection, path, link)
                }
            }

            $crate::__native_composition! { @send [$($send)?] }
        };
    };

    // Version 1's calls for the role: the server's and the client's own
    // components are written with the side's parameters.
    (@role server; $($rest:tt)*) => {
        $crate::__v1_native_calls! {
            for [Q, Choices, Protocol, CompositionClock, CompositionLinkKey];
            side server [NewTokenSource<
                <<Choices as $crate::v1::common_choices::V1Choices>::Side
                    as $crate::v1::common_choices::ServerSideTypes>::Issuer
            >];
            $($rest)*
            contributions [];
            extra_parts [];
            scoped {}
            @host [host]
        }
    };
    (@role client; $($rest:tt)*) => {
        $crate::__v1_native_calls! {
            for [Q, Choices, Protocol, CompositionClock, CompositionLinkKey];
            side client [ClientOnlyState<
                <<Choices as $crate::v1::common_choices::V1Choices>::Side
                    as $crate::v1::common_choices::ClientSideTypes>::TokenSink,
                <<Choices as $crate::v1::common_choices::V1Choices>::Side
                    as $crate::v1::common_choices::ClientSideTypes>::RetryPolicy,
                <<Choices as $crate::v1::common_choices::V1Choices>::Side
                    as $crate::v1::common_choices::ClientSideTypes>::LinkConnector,
            >];
            $($rest)*
            contributions [];
            extra_parts [];
            scoped {}
            @host [host]
        }
    };
    (@role $other:ident; $($rest:tt)*) => {
        ::core::compile_error!("composition!: the role is `server` or `client`");
    };

    // Bind a concrete host and choices to an already-checked generic family.
    (@bind [[$($send:tt)?] [$c:ty] [$t:ty] [$($family:tt)+]]) => {
        impl $crate::connection_driver::NativeComposition<
            $t,
            $($family)+::Protocol,
        > for $c {
            type Composition = $($family)+::Composition<$t>;

            fn connection(
                clock: <$t as $crate::clock::ConnectionChoices>::Clock,
                connection: $crate::start::ConnectionArgsOf<$t, $($family)+::Protocol>,
                path: $crate::share::PathKey<$($family)+::Protocol>,
                link: <$t as $crate::clock::ConnectionChoices>::Link,
            ) -> $crate::connection_driver::ConnectionDriver<Self::Composition> {
                $($family)+::connection::<$t>(clock, connection, path, link)
            }
        }
        $crate::__native_composition! { @send_for [$($send)?] [$($family)+::Composition<$t>] }
    };
    (@send_for [] [$q:ty]) => {};
    (@send_for [Send] [$q:ty]) => {
        const _: () = {
            fn send<X: ::core::marker::Send>() {}
            let _ = send::<$crate::connection_driver::ConnectionDriver<$q>>;
        };
    };

    // `impl Send for`: the connection's driver is `Send`.
    (@send []) => {};
    (@send [Send]) => {
        const _: () = {
            fn send<X: ::core::marker::Send>() {}
            let _ = send::<$crate::connection_driver::ConnectionDriver<composition::Q>>;
        };
    };
}
