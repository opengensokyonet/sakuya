/// Declares the six-node tree and cross-node locators shared by the native fixtures.
///
/// Needs use components as node anchors. Each selected component belongs to
/// the indicated node throughout its lifetime: `HandshakeConfirmation` at
/// the root, `PacketNumbers` on a logical path, `LinkPathRole` on a link path,
/// `RecoveryRtt` on a Recovery and `LinkClone` on its same-key LinkEntry.
/// These names in `At`, `Under` or `EachChild` select the node even when
/// the need does not read that component. Keep the anchors on these nodes
/// when changing the layout.
///
/// Bring `kind`, `KeyAddress`, and `v1::driver_declarations::*` into scope.
/// The clock and link-key identifiers name the types supplied by the caller.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_native_layout {
    (
        impl for $q:ty, $choices:ident, $protocol:ident, $clock:ty, $link_key:ty;
        parts [$($parts:tt)*];
        $(contributions [$($contributions:tt)*];)?
        scoped { $($scoped:tt)* }
        $(@host $host:tt)?
    ) => {
        $crate::__v1_native_layout! {
            @gen [[] [] [] []];
            impl for $q, $choices, $protocol, $clock, $link_key;
            parts [$($parts)*];
            $(contributions [$($contributions)*];)?
            scoped { $($scoped)* }
            $(@host $host)?
        }
    };
    (
        @gen [[$($g_decl_trail:tt)*] [$($g_decl_lead:tt)*] [$($g_args:tt)*] [$($g_args_lead:tt)*]];
        impl for $q:ty, $choices:ident, $protocol:ident, $clock:ty, $link_key:ty;
        parts [$($parts:tt)*];
        $(contributions [$($contributions:tt)*];)?
        scoped { $($scoped:tt)* }
        $(@host $host:tt)?
    ) => {
        use $crate::composition::__private::nitori_driver_timer;
        use $crate::share::PathKey;

        fn below_link_path<$($g_decl_trail)* K>(
            from: &$crate::composition::__private::nitori_driver::structure::KeyRoute<kind::Connection<$choices, $protocol>>,
            below: KeyAddress<kind::LinkPath<$choices, $protocol>, K>,
        ) -> KeyAddress<kind::Connection<$choices, $protocol>, K> {
            let path = $crate::composition::__private::nitori_driver::driver::child_key_step::<
                kind::Connection<$choices, $protocol>, kind::LogicalPath<$choices, $protocol>, _
            >(from)
                .expect("the borrow origin must be below a logical path");
            let link = $crate::composition::__private::nitori_driver::driver::child_key_step::<
                kind::LogicalPath<$choices, $protocol>, kind::LinkPath<$choices, $protocol>, _
            >(path.below)
                .expect("the borrow origin must be at or below a link path");
            KeyAddress::below::<kind::LogicalPath<$choices, $protocol>, _, _>(
                *path.key,
                KeyAddress::below::<kind::LinkPath<$choices, $protocol>, _, _>(link.key.clone(), below),
            )
        }

        $crate::__v1_native_layout! {
            @compose [$($host)?];
            impl<$($g_decl_trail)*> for $q: kind::Connection<$choices, $protocol>, $clock, kind::ConnectionPriority $(, List![$($contributions)*])?;
            parts [$($parts)*];
            views {
                pub RootView for kind::Connection<$choices, $protocol>;
                pub EstablishedView for kind::Established<$choices, $protocol>
                    under kind::Connection<$choices, $protocol>;
                pub LinkEntryView for kind::LinkEntry<$choices, $protocol>
                    under kind::Connection<$choices, $protocol> key $link_key;
                pub LogicalPathView for kind::LogicalPath<$choices, $protocol>
                    under kind::Connection<$choices, $protocol> key PathKey<$protocol>;
                pub LinkPathView for kind::LinkPath<$choices, $protocol>
                    under kind::LogicalPath<$choices, $protocol> key $link_key;
                pub RecoveryView for kind::Recovery<$choices, $protocol>
                    under kind::LinkPath<$choices, $protocol>;
            }
            handlers [
                kind::Connection<$choices, $protocol>: kind::Connection<$choices, $protocol>,
                kind::LogicalPath<$choices, $protocol>: kind::LogicalPath<$choices, $protocol>,
                kind::LinkPath<$choices, $protocol>: kind::LinkPath<$choices, $protocol>,
            ];
            locators {
                [LinkClone<<$choices as ConnectionChoices>::Link>]
                    on [kind::LinkEntry<$choices, $protocol>] =>
                    |_, from| kind::link_entry_at::<$choices, $protocol>(from);
                [HandshakeConfirmation] on [kind::Connection<$choices, $protocol>] =>
                    |_, _| KeyAddress::<kind::Connection<$choices, $protocol>, kind::Connection<$choices, $protocol>>::here();
                [PacketNumbers] on [kind::LogicalPath<$choices, $protocol>] => |_, from| {
                    let path = $crate::composition::__private::nitori_driver::driver::child_key_step::<
                        kind::Connection<$choices, $protocol>, kind::LogicalPath<$choices, $protocol>, _
                    >(from)
                        .expect(
                            "the borrow origin must be at or below a logical path for PacketNumbers",
                        );
                    KeyAddress::<kind::Connection<$choices, $protocol>, kind::Connection<$choices, $protocol>>::child::<
                        kind::LogicalPath<$choices, $protocol>, _
                    >(*path.key)
                };
                [LinkPathRole<InstantOf<$choices>>] on [kind::LinkPath<$choices, $protocol>] =>
                    |_, from| below_link_path(from, KeyAddress::here());
                [RecoveryRtt<RttOf<$choices, $protocol>>] on [kind::Recovery<$choices, $protocol>] =>
                    |_, from| below_link_path(from, KeyAddress::child::<kind::Recovery<$choices, $protocol>, _>(()));
            }
            scoped { $($scoped)* }
        }
    };
    (@compose []; $($layout:tt)*) => {
        $crate::composition::__private::nitori_driver::composition! { $($layout)* }
    };
    (@compose [[host]]; $($layout:tt)*) => {
        use $crate::composition::__private::nitori_driver as __sakuya_nitori_driver;

        $crate::composition::__private::nitori_driver::__composition_with_driver! {
            [__sakuya_nitori_driver] $($layout)*
        }
    };
}
