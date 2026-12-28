//! Official extension group expansion macros (`datagram`,
//! `reset_stream_at`, `multipath`).

// ---- datagram group ----

#[cfg(feature = "datagram")]
pub(crate) macro emit_datagram {
    ($host:ty, [none]) => {
        emit_datagram!($host, [some {}]);
    },
    ($host:ty, [some { $($body:tt)* }]) => {
        $crate::parse::parse_items!(datagram, $host, [[none], [none]], $($body)*);
    },
}

#[cfg(feature = "datagram")]
pub(crate) macro apply_datagram_item {
    (plain, $host:ty, [[none], $rpp:tt], DatagramQueues, [], $ty:ty, $($tail:tt)*) => {
        $crate::parse::parse_items!(datagram, $host, [[some(type DatagramQueues = $ty;)], $rpp], $($tail)*);
    },
    (plain, $host:ty, [[some $prev:tt], $rpp:tt], DatagramQueues, [], $ty:ty, $($tail:tt)*) => {
        compile_error!("duplicate `DatagramQueues` in `datagram` group");
    },
    (plain, $host:ty, [$dq:tt, [none]], ResumedParametersPolicy, [], $ty:ty, $($tail:tt)*) => {
        $crate::parse::parse_items!(datagram, $host, [$dq, [some(type ResumedParametersPolicy = $ty;)]], $($tail)*);
    },
    (plain, $host:ty, [$dq:tt, [some $prev:tt]], ResumedParametersPolicy, [], $ty:ty, $($tail:tt)*) => {
        compile_error!("duplicate `ResumedParametersPolicy` in `datagram` group");
    },
    ($kind:ident, $host:ty, $slots:tt, $item:ident, $params:tt, $ty:ty, $($tail:tt)*) => {
        compile_error!(concat!("unknown or invalid associated type `", stringify!($item), "` in `datagram` group"));
    },
}

#[cfg(feature = "datagram")]
pub(crate) macro finish_datagram($host:ty, [$dq:tt, $rpp:tt]) {
    impl $crate::__private::sakuya_connection_datagram::DatagramChoices for $host {
        $crate::parse::emit_slot_or!(
            $dq,
            type DatagramQueues = <$crate::WithDefaults<Self> as $crate::__private::sakuya_connection_datagram::DatagramChoices>::DatagramQueues;
        );
        $crate::parse::emit_slot_or!(
            $rpp,
            type ResumedParametersPolicy = <$crate::WithDefaults<Self> as $crate::__private::sakuya_connection_datagram::DatagramChoices>::ResumedParametersPolicy;
        );
    }
}

#[cfg(not(feature = "datagram"))]
pub(crate) macro emit_datagram {
    ($host:ty, [none]) => {},
    ($host:ty, [some $group:tt]) => {
        compile_error!("enable the `datagram` feature to choose DATAGRAM implementations");
    },
}

#[cfg(not(feature = "datagram"))]
pub(crate) macro apply_datagram_item($($tt:tt)*) {}

#[cfg(not(feature = "datagram"))]
pub(crate) macro finish_datagram($($tt:tt)*) {}

// ---- reset_stream_at group ----

#[cfg(feature = "reset_stream_at")]
pub(crate) macro emit_reset_stream_at {
    ($host:ty, [none]) => {
        emit_reset_stream_at!($host, [some {}]);
    },
    ($host:ty, [some { $($body:tt)* }]) => {
        $crate::parse::parse_items!(reset_stream_at, $host, [[none]], $($body)*);
    },
}

#[cfg(feature = "reset_stream_at")]
pub(crate) macro apply_reset_stream_at_item {
    (plain, $host:ty, [[none]], ResumedParametersPolicy, [], $ty:ty, $($tail:tt)*) => {
        $crate::parse::parse_items!(reset_stream_at, $host, [[some(type ResumedParametersPolicy = $ty;)]], $($tail)*);
    },
    (plain, $host:ty, [[some $prev:tt]], ResumedParametersPolicy, [], $ty:ty, $($tail:tt)*) => {
        compile_error!("duplicate `ResumedParametersPolicy` in `reset_stream_at` group");
    },
    ($kind:ident, $host:ty, $slots:tt, $item:ident, $params:tt, $ty:ty, $($tail:tt)*) => {
        compile_error!(concat!("unknown or invalid associated type `", stringify!($item), "` in `reset_stream_at` group"));
    },
}

#[cfg(feature = "reset_stream_at")]
pub(crate) macro finish_reset_stream_at($host:ty, [$rpp:tt]) {
    impl $crate::__private::sakuya_connection_reset_stream_at::ResetStreamAtChoices for $host {
        $crate::parse::emit_slot_or!(
            $rpp,
            type ResumedParametersPolicy = <$crate::WithDefaults<Self> as $crate::__private::sakuya_connection_reset_stream_at::ResetStreamAtChoices>::ResumedParametersPolicy;
        );
    }
}

#[cfg(not(feature = "reset_stream_at"))]
pub(crate) macro emit_reset_stream_at {
    ($host:ty, [none]) => {},
    ($host:ty, [some $group:tt]) => {
        compile_error!("enable the `reset_stream_at` feature to choose reliable reset implementations");
    },
}

#[cfg(not(feature = "reset_stream_at"))]
pub(crate) macro apply_reset_stream_at_item($($tt:tt)*) {}

#[cfg(not(feature = "reset_stream_at"))]
pub(crate) macro finish_reset_stream_at($($tt:tt)*) {}

// ---- multipath group ----

#[cfg(feature = "multipath")]
pub(crate) macro emit_multipath {
    ($host:ty, [none]) => {
        emit_multipath!($host, [some {}]);
    },
    ($host:ty, [some { $($body:tt)* }]) => {
        $crate::parse::parse_items!(multipath, $host, [[none], [none]], $($body)*);
    },
}

#[cfg(feature = "multipath")]
pub(crate) macro apply_multipath_item {
    (plain, $host:ty, [[none], $uap:tt], PathLimitPolicy, [], $ty:ty, $($tail:tt)*) => {
        $crate::parse::parse_items!(multipath, $host, [[some(type PathLimitPolicy = $ty;)], $uap], $($tail)*);
    },
    (plain, $host:ty, [[some $prev:tt], $uap:tt], PathLimitPolicy, [], $ty:ty, $($tail:tt)*) => {
        compile_error!("duplicate `PathLimitPolicy` in `multipath` group");
    },
    (gat1, $host:ty, [$plp:tt, [none]], UnansweredPathAbandonPolicy, [$i:ident], $ty:ty, $($tail:tt)*) => {
        $crate::parse::parse_items!(
            multipath,
            $host,
            [$plp, [some(type UnansweredPathAbandonPolicy<
                $i: ::core::cmp::Ord
                    + ::core::marker::Copy
                    + ::core::ops::Add<::core::time::Duration, Output = $i>
                    + ::core::ops::Sub<Output = ::core::time::Duration>
                    + ::core::fmt::Debug
                    + 'static,
            > = $ty;)]],
            $($tail)*
        );
    },
    (gat_bounded, $host:ty, [$plp:tt, [none]], UnansweredPathAbandonPolicy, [$($params:tt)+], $ty:ty, $($tail:tt)*) => {
        $crate::parse::parse_items!(
            multipath,
            $host,
            [$plp, [some(type UnansweredPathAbandonPolicy<$($params)+> = $ty;)]],
            $($tail)*
        );
    },
    ($kind:ident, $host:ty, [$plp:tt, [some $prev:tt]], UnansweredPathAbandonPolicy, $params:tt, $ty:ty, $($tail:tt)*) => {
        compile_error!("duplicate `UnansweredPathAbandonPolicy` in `multipath` group");
    },
    ($kind:ident, $host:ty, $slots:tt, $item:ident, $params:tt, $ty:ty, $($tail:tt)*) => {
        compile_error!(concat!("unknown or invalid associated type `", stringify!($item), "` in `multipath` group"));
    },
}

#[cfg(feature = "multipath")]
pub(crate) macro finish_multipath($host:ty, [$plp:tt, $uap:tt]) {
    impl $crate::__private::sakuya_connection_multipath::MultipathChoices for $host {
        $crate::parse::emit_slot_or!(
            $plp,
            type PathLimitPolicy = <$crate::WithDefaults<Self> as $crate::__private::sakuya_connection_multipath::MultipathChoices>::PathLimitPolicy;
        );
        $crate::parse::emit_slot_or!(
            $uap,
            type UnansweredPathAbandonPolicy<
                I: ::core::cmp::Ord
                    + ::core::marker::Copy
                    + ::core::ops::Add<::core::time::Duration, Output = I>
                    + ::core::ops::Sub<Output = ::core::time::Duration>
                    + ::core::fmt::Debug
                    + 'static,
            > = <$crate::WithDefaults<Self> as $crate::__private::sakuya_connection_multipath::MultipathChoices>::UnansweredPathAbandonPolicy<I>;
        );
    }
}

#[cfg(not(feature = "multipath"))]
pub(crate) macro emit_multipath {
    ($host:ty, [none]) => {},
    ($host:ty, [some $group:tt]) => {
        compile_error!("enable the `multipath` feature to choose multipath implementations");
    },
}

#[cfg(not(feature = "multipath"))]
pub(crate) macro apply_multipath_item($($tt:tt)*) {}

#[cfg(not(feature = "multipath"))]
pub(crate) macro finish_multipath($($tt:tt)*) {}
// ---- grease_quic_bit group ----

#[cfg(feature = "grease_quic_bit")]
pub(crate) macro emit_grease_quic_bit {
    ($host:ty, [none]) => {
        emit_grease_quic_bit!($host, [some {}]);
    },
    ($host:ty, [some { $($body:tt)* }]) => {
        $crate::parse::parse_items!(grease_quic_bit, $host, [[none]], $($body)*);
    },
}

#[cfg(feature = "grease_quic_bit")]
pub(crate) macro apply_grease_quic_bit_item {
    (plain, $host:ty, [[none]], QuicBitPolicy, [], $ty:ty, $($tail:tt)*) => {
        $crate::parse::parse_items!(grease_quic_bit, $host, [[some(type QuicBitPolicy = $ty;)]], $($tail)*);
    },
    (plain, $host:ty, [[some $prev:tt]], QuicBitPolicy, [], $ty:ty, $($tail:tt)*) => {
        compile_error!("duplicate `QuicBitPolicy` in `grease_quic_bit` group");
    },
    ($kind:ident, $host:ty, $slots:tt, $item:ident, $params:tt, $ty:ty, $($tail:tt)*) => {
        compile_error!(concat!("unknown or invalid associated type `", stringify!($item), "` in `grease_quic_bit` group"));
    },
}

#[cfg(feature = "grease_quic_bit")]
pub(crate) macro finish_grease_quic_bit($host:ty, [$rpp:tt]) {
    impl $crate::__private::sakuya_connection_grease_quic_bit::GreaseQuicBitChoices for $host {
        $crate::parse::emit_slot_or!(
            $rpp,
            type QuicBitPolicy = <$crate::WithDefaults<Self> as $crate::__private::sakuya_connection_grease_quic_bit::GreaseQuicBitChoices>::QuicBitPolicy;
        );
    }
}

#[cfg(not(feature = "grease_quic_bit"))]
pub(crate) macro emit_grease_quic_bit {
    ($host:ty, [none]) => {},
    ($host:ty, [some $group:tt]) => {
        compile_error!("enable the `grease_quic_bit` feature to choose QUIC Bit implementations");
    },
}

#[cfg(not(feature = "grease_quic_bit"))]
pub(crate) macro apply_grease_quic_bit_item($($tt:tt)*) {}

#[cfg(not(feature = "grease_quic_bit"))]
pub(crate) macro finish_grease_quic_bit($($tt:tt)*) {}
