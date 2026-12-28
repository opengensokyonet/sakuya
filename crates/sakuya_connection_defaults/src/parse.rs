//! Shared TT-muncher parsers for host and extension choice groups.

pub(crate) macro parse_host_groups {
    ($host:ty, [$common:tt, $state:tt, $dg:tt, $gb:tt, $rsa:tt, $mp:tt],) => {
        $crate::core_groups::emit_common!($host, $common);
        $crate::core_groups::emit_state!($host, $state);
        $crate::extension_groups::emit_datagram!($host, $dg);
        $crate::extension_groups::emit_grease_quic_bit!($host, $gb);
        $crate::extension_groups::emit_reset_stream_at!($host, $rsa);
        $crate::extension_groups::emit_multipath!($host, $mp);
    },
    ($host:ty, [[none], $state:tt, $dg:tt, $gb:tt, $rsa:tt, $mp:tt], common { $($body:tt)* } $($rest:tt)*) => {
        parse_host_groups!($host, [[some { $($body)* }], $state, $dg, $gb, $rsa, $mp], $($rest)*);
    },
    ($host:ty, [[some $prev:tt], $state:tt, $dg:tt, $gb:tt, $rsa:tt, $mp:tt], common { $($body:tt)* } $($rest:tt)*) => {
        compile_error!("duplicate `common` group in host_choices!");
    },
    ($host:ty, [$common:tt, [none], $dg:tt, $gb:tt, $rsa:tt, $mp:tt], state { $($body:tt)* } $($rest:tt)*) => {
        parse_host_groups!($host, [$common, [some { $($body)* }], $dg, $gb, $rsa, $mp], $($rest)*);
    },
    ($host:ty, [$common:tt, [some $prev:tt], $dg:tt, $gb:tt, $rsa:tt, $mp:tt], state { $($body:tt)* } $($rest:tt)*) => {
        compile_error!("duplicate `state` group in host_choices!");
    },
    ($host:ty, [$common:tt, $state:tt, [none], $gb:tt, $rsa:tt, $mp:tt], datagram { $($body:tt)* } $($rest:tt)*) => {
        parse_host_groups!($host, [$common, $state, [some { $($body)* }], $gb, $rsa, $mp], $($rest)*);
    },
    ($host:ty, [$common:tt, $state:tt, [some $prev:tt], $gb:tt, $rsa:tt, $mp:tt], datagram { $($body:tt)* } $($rest:tt)*) => {
        compile_error!("duplicate `datagram` group in host_choices!");
    },
    ($host:ty, [$common:tt, $state:tt, $dg:tt, $gb:tt, [none], $mp:tt], reset_stream_at { $($body:tt)* } $($rest:tt)*) => {
        parse_host_groups!($host, [$common, $state, $dg, $gb, [some { $($body)* }], $mp], $($rest)*);
    },
    ($host:ty, [$common:tt, $state:tt, $dg:tt, [none], $rsa:tt, $mp:tt], grease_quic_bit { $($body:tt)* } $($rest:tt)*) => {
        parse_host_groups!($host, [$common, $state, $dg, [some { $($body)* }], $rsa, $mp], $($rest)*);
    },
    ($host:ty, [$common:tt, $state:tt, $dg:tt, $gb:tt, [some $prev:tt], $mp:tt], reset_stream_at { $($body:tt)* } $($rest:tt)*) => {
        compile_error!("duplicate `reset_stream_at` group in host_choices!");
    },
    ($host:ty, [$common:tt, $state:tt, $dg:tt, [some $prev:tt], $rsa:tt, $mp:tt], grease_quic_bit { $($body:tt)* } $($rest:tt)*) => {
        compile_error!("duplicate `grease_quic_bit` group in host_choices!");
    },
    ($host:ty, [$common:tt, $state:tt, $dg:tt, $gb:tt, $rsa:tt, [none]], multipath { $($body:tt)* } $($rest:tt)*) => {
        parse_host_groups!($host, [$common, $state, $dg, $gb, $rsa, [some { $($body)* }]], $($rest)*);
    },
    ($host:ty, [$common:tt, $state:tt, $dg:tt, $gb:tt, $rsa:tt, [some $prev:tt]], multipath { $($body:tt)* } $($rest:tt)*) => {
        compile_error!("duplicate `multipath` group in host_choices!");
    },
    ($host:ty, $slots:tt, $unknown:ident { $($body:tt)* } $($rest:tt)*) => {
        compile_error!(concat!("unknown group `", stringify!($unknown), "` in host_choices!"));
    },
    ($host:ty, $slots:tt, $($unexpected:tt)+) => {
        compile_error!("expected `<group> { ... }` in host_choices!");
    },
}

pub(crate) macro parse_extension_groups {
    ($host:ty, [$dg:tt, $gb:tt, $rsa:tt, $mp:tt],) => {
        $crate::extension_groups::emit_datagram!($host, $dg);
        $crate::extension_groups::emit_grease_quic_bit!($host, $gb);
        $crate::extension_groups::emit_reset_stream_at!($host, $rsa);
        $crate::extension_groups::emit_multipath!($host, $mp);
    },
    ($host:ty, [[none], $gb:tt, $rsa:tt, $mp:tt], datagram { $($body:tt)* } $($rest:tt)*) => {
        parse_extension_groups!($host, [[some { $($body)* }], $gb, $rsa, $mp], $($rest)*);
    },
    ($host:ty, [[some $prev:tt], $gb:tt, $rsa:tt, $mp:tt], datagram { $($body:tt)* } $($rest:tt)*) => {
        compile_error!("duplicate `datagram` group in extension_choices!");
    },
    ($host:ty, [$dg:tt, $gb:tt, [none], $mp:tt], reset_stream_at { $($body:tt)* } $($rest:tt)*) => {
        parse_extension_groups!($host, [$dg, $gb, [some { $($body)* }], $mp], $($rest)*);
    },
    ($host:ty, [$dg:tt, [none], $rsa:tt, $mp:tt], grease_quic_bit { $($body:tt)* } $($rest:tt)*) => {
        parse_extension_groups!($host, [$dg, [some { $($body)* }], $rsa, $mp], $($rest)*);
    },
    ($host:ty, [$dg:tt, $gb:tt, [some $prev:tt], $mp:tt], reset_stream_at { $($body:tt)* } $($rest:tt)*) => {
        compile_error!("duplicate `reset_stream_at` group in extension_choices!");
    },
    ($host:ty, [$dg:tt, [some $prev:tt], $rsa:tt, $mp:tt], grease_quic_bit { $($body:tt)* } $($rest:tt)*) => {
        compile_error!("duplicate `grease_quic_bit` group in extension_choices!");
    },
    ($host:ty, [$dg:tt, $gb:tt, $rsa:tt, [none]], multipath { $($body:tt)* } $($rest:tt)*) => {
        parse_extension_groups!($host, [$dg, $gb, $rsa, [some { $($body)* }]], $($rest)*);
    },
    ($host:ty, [$dg:tt, $gb:tt, $rsa:tt, [some $prev:tt]], multipath { $($body:tt)* } $($rest:tt)*) => {
        compile_error!("duplicate `multipath` group in extension_choices!");
    },
    ($host:ty, $slots:tt, $unknown:ident { $($body:tt)* } $($rest:tt)*) => {
        compile_error!(concat!("unknown group `", stringify!($unknown), "` in extension_choices!"));
    },
    ($host:ty, $slots:tt, $($unexpected:tt)+) => {
        compile_error!("expected `<group> { ... }` in extension_choices!");
    },
}

pub(crate) macro parse_items {
    ($group:ident, $host:ty, $slots:tt,) => {
        finish_group!($group, $host, $slots);
    },
    ($group:ident, $host:ty, $slots:tt, type $item:ident < $p1:ident $(,)? > = $ty:ty; $($tail:tt)*) => {
        dispatch_item!($group, gat1, $host, $slots, $item, [$p1], $ty, $($tail)*);
    },
    ($group:ident, $host:ty, $slots:tt, type $item:ident < $p1:ident, $p2:ident $(,)? > = $ty:ty; $($tail:tt)*) => {
        dispatch_item!($group, gat2, $host, $slots, $item, [$p1, $p2], $ty, $($tail)*);
    },
    ($group:ident, $host:ty, $slots:tt, type $item:ident < $($rest:tt)*) => {
        eat_gat!($group, $host, $slots, $item, [], [], $($rest)*);
    },
    ($group:ident, $host:ty, $slots:tt, type $item:ident = $ty:ty; $($tail:tt)*) => {
        dispatch_item!($group, plain, $host, $slots, $item, [], $ty, $($tail)*);
    },
    ($group:ident, $host:ty, $slots:tt, $($bad:tt)+) => {
        compile_error!("expected `type Name = Type;` or `type Name<...> = Type;`");
    },
}

macro eat_gat {
    ($group:ident, $host:ty, $slots:tt, $item:ident, [], [$($params:tt)+], > = $ty:ty; $($tail:tt)*) => {
        dispatch_item!($group, gat_bounded, $host, $slots, $item, [$($params)+], $ty, $($tail)*);
    },
    ($group:ident, $host:ty, $slots:tt, $item:ident, [x], [$($params:tt)+], >> = $ty:ty; $($tail:tt)*) => {
        dispatch_item!($group, gat_bounded, $host, $slots, $item, [$($params)+ >], $ty, $($tail)*);
    },
    ($group:ident, $host:ty, $slots:tt, $item:ident, [x x $($d:tt)*], [$($params:tt)*], >> $($tail:tt)*) => {
        eat_gat!($group, $host, $slots, $item, [$($d)*], [$($params)* >>], $($tail)*);
    },
    ($group:ident, $host:ty, $slots:tt, $item:ident, [x $($d:tt)*], [$($params:tt)*], > $($tail:tt)*) => {
        eat_gat!($group, $host, $slots, $item, [$($d)*], [$($params)* >], $($tail)*);
    },
    ($group:ident, $host:ty, $slots:tt, $item:ident, [$($d:tt)*], [$($params:tt)*], << $($tail:tt)*) => {
        eat_gat!($group, $host, $slots, $item, [x x $($d)*], [$($params)* <<], $($tail)*);
    },
    ($group:ident, $host:ty, $slots:tt, $item:ident, [$($d:tt)*], [$($params:tt)*], < $($tail:tt)*) => {
        eat_gat!($group, $host, $slots, $item, [x $($d)*], [$($params)* <], $($tail)*);
    },
    ($group:ident, $host:ty, $slots:tt, $item:ident, [$($d:tt)*], [$($params:tt)*], $t:tt $($tail:tt)*) => {
        eat_gat!($group, $host, $slots, $item, [$($d)*], [$($params)* $t], $($tail)*);
    },
    ($group:ident, $host:ty, $slots:tt, $item:ident, $d:tt, $params:tt, $($bad:tt)*) => {
        compile_error!(concat!("malformed GAT parameter list for `", stringify!($item), "`"));
    },
}

macro dispatch_item {
    (common, $($args:tt)*) => { $crate::core_groups::apply_common_item!($($args)*); },
    (state, $($args:tt)*) => { $crate::core_groups::apply_state_item!($($args)*); },
    (datagram, $($args:tt)*) => { $crate::extension_groups::apply_datagram_item!($($args)*); },
    (reset_stream_at, $($args:tt)*) => { $crate::extension_groups::apply_reset_stream_at_item!($($args)*); },
    (grease_quic_bit, $($args:tt)*) => { $crate::extension_groups::apply_grease_quic_bit_item!($($args)*); },
    (multipath, $($args:tt)*) => { $crate::extension_groups::apply_multipath_item!($($args)*); },
}

macro finish_group {
    (common, $host:ty, $slots:tt) => { $crate::core_groups::finish_common!($host, $slots); },
    (state, $host:ty, $slots:tt) => { $crate::core_groups::finish_state!($host, $slots); },
    (datagram, $host:ty, $slots:tt) => { $crate::extension_groups::finish_datagram!($host, $slots); },
    (reset_stream_at, $host:ty, $slots:tt) => { $crate::extension_groups::finish_reset_stream_at!($host, $slots); },
    (grease_quic_bit, $host:ty, $slots:tt) => { $crate::extension_groups::finish_grease_quic_bit!($host, $slots); },
    (multipath, $host:ty, $slots:tt) => { $crate::extension_groups::finish_multipath!($host, $slots); },
}

pub(crate) macro emit_slot_or {
    ([some($($explicit:tt)*)], $($default:tt)*) => { $($explicit)* },
    ([none], $($default:tt)*) => { $($default)* },
}
