//! Core `common` (`CommonHostChoices`) and `state` (`StateHostChoices`)
//! group expansion macros.

// ---- common group ----

#[doc(hidden)]
#[macro_export]
macro_rules! __sakuya_emit_common {
    ($host:ty, [none]) => {};
    ($host:ty, [some { $($body:tt)* }]) => {
        $crate::__sakuya_parse_items!(
            common,
            $host,
            [[none], [none], [none], [none], [none], [none]],
            $($body)*
        );
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __sakuya_apply_common_item {
    (plain, $host:ty, [[none], $icp:tt, $rpp:tt, $ss:tt, $st:tt, $ev:tt], ApplicationError, [], $ty:ty, $($tail:tt)*) => {
        $crate::__sakuya_parse_items!(common, $host, [[some($ty)], $icp, $rpp, $ss, $st, $ev], $($tail)*);
    };
    (plain, $host:ty, [[some $prev:tt], $icp:tt, $rpp:tt, $ss:tt, $st:tt, $ev:tt], ApplicationError, [], $ty:ty, $($tail:tt)*) => {
        ::core::compile_error!("duplicate `ApplicationError` in `common` group");
    };
    (plain, $host:ty, [$ae:tt, [none], $rpp:tt, $ss:tt, $st:tt, $ev:tt], ImmediateClosePolicy, [], $ty:ty, $($tail:tt)*) => {
        $crate::__sakuya_parse_items!(common, $host, [$ae, [some(type ImmediateClosePolicy = $ty;)], $rpp, $ss, $st, $ev], $($tail)*);
    };
    (plain, $host:ty, [$ae:tt, [some $prev:tt], $rpp:tt, $ss:tt, $st:tt, $ev:tt], ImmediateClosePolicy, [], $ty:ty, $($tail:tt)*) => {
        ::core::compile_error!("duplicate `ImmediateClosePolicy` in `common` group");
    };
    (plain, $host:ty, [$ae:tt, $icp:tt, [none], $ss:tt, $st:tt, $ev:tt], ResumedParametersPolicy, [], $ty:ty, $($tail:tt)*) => {
        $crate::__sakuya_parse_items!(common, $host, [$ae, $icp, [some(type ResumedParametersPolicy = $ty;)], $ss, $st, $ev], $($tail)*);
    };
    (plain, $host:ty, [$ae:tt, $icp:tt, [some $prev:tt], $ss:tt, $st:tt, $ev:tt], ResumedParametersPolicy, [], $ty:ty, $($tail:tt)*) => {
        ::core::compile_error!("duplicate `ResumedParametersPolicy` in `common` group");
    };
    (gat1, $host:ty, [$ae:tt, $icp:tt, $rpp:tt, [none], $st:tt, $ev:tt], SendStrategy, [$i:ident], $ty:ty, $($tail:tt)*) => {
        $crate::__sakuya_parse_items!(
            common,
            $host,
            [$ae, $icp, $rpp, [some(type SendStrategy<$i: $crate::__private::sakuya_connection::send_strategy::SendStrategyTypes> = $ty;)], $st, $ev],
            $($tail)*
        );
    };
    (gat_bounded, $host:ty, [$ae:tt, $icp:tt, $rpp:tt, [none], $st:tt, $ev:tt], SendStrategy, [$($params:tt)+], $ty:ty, $($tail:tt)*) => {
        $crate::__sakuya_parse_items!(
            common,
            $host,
            [$ae, $icp, $rpp, [some(type SendStrategy<$($params)+> = $ty;)], $st, $ev],
            $($tail)*
        );
    };
    ($kind:ident, $host:ty, [$ae:tt, $icp:tt, $rpp:tt, [some $prev:tt], $st:tt, $ev:tt], SendStrategy, $params:tt, $ty:ty, $($tail:tt)*) => {
        ::core::compile_error!("duplicate `SendStrategy` in `common` group");
    };
    (plain, $host:ty, [$ae:tt, $icp:tt, $rpp:tt, $ss:tt, [none], $ev:tt], Streams, [], $ty:ty, $($tail:tt)*) => {
        $crate::__sakuya_parse_items!(common, $host, [$ae, $icp, $rpp, $ss, [some(type Streams = $ty;)], $ev], $($tail)*);
    };
    (plain, $host:ty, [$ae:tt, $icp:tt, $rpp:tt, $ss:tt, [some $prev:tt], $ev:tt], Streams, [], $ty:ty, $($tail:tt)*) => {
        ::core::compile_error!("duplicate `Streams` in `common` group");
    };
    (gat1, $host:ty, [$ae:tt, $icp:tt, $rpp:tt, $ss:tt, $st:tt, [none]], Events, [$l:ident], $ty:ty, $($tail:tt)*) => {
        $crate::__sakuya_parse_items!(common, $host, [$ae, $icp, $rpp, $ss, $st, [some(type Events<$l> = $ty;)]], $($tail)*);
    };
    (gat_bounded, $host:ty, [$ae:tt, $icp:tt, $rpp:tt, $ss:tt, $st:tt, [none]], Events, [$($params:tt)+], $ty:ty, $($tail:tt)*) => {
        $crate::__sakuya_parse_items!(common, $host, [$ae, $icp, $rpp, $ss, $st, [some(type Events<$($params)+> = $ty;)]], $($tail)*);
    };
    ($kind:ident, $host:ty, [$ae:tt, $icp:tt, $rpp:tt, $ss:tt, $st:tt, [some $prev:tt]], Events, $params:tt, $ty:ty, $($tail:tt)*) => {
        ::core::compile_error!("duplicate `Events` in `common` group");
    };
    ($kind:ident, $host:ty, $slots:tt, $item:ident, $params:tt, $ty:ty, $($tail:tt)*) => {
        ::core::compile_error!(::core::concat!("unknown or invalid associated type `", ::core::stringify!($item), "` in `common` group"));
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __sakuya_finish_common {
    ($host:ty, [[none], $icp:tt, $rpp:tt, $ss:tt, $st:tt, $ev:tt]) => {
        ::core::compile_error!("`common` group requires `type ApplicationError = ...;`");
    };
    ($host:ty, [[some($app_err:ty)], $icp:tt, $rpp:tt, $ss:tt, $st:tt, $ev:tt]) => {
        impl<__SakuyaChoices: $crate::__private::sakuya_connection::clock::ConnectionChoices + ?::core::marker::Sized>
            $crate::__private::sakuya_connection::v1::common_choices::CommonHostChoices<__SakuyaChoices>
            for $host
        {
            type ApplicationError = $app_err;
            $crate::__sakuya_emit_slot_or!(
                $icp,
                type ImmediateClosePolicy = <$crate::DefaultCommon<$app_err> as $crate::__private::sakuya_connection::v1::common_choices::CommonHostChoices<__SakuyaChoices>>::ImmediateClosePolicy;
            );
            $crate::__sakuya_emit_slot_or!(
                $rpp,
                type ResumedParametersPolicy = <$crate::DefaultCommon<$app_err> as $crate::__private::sakuya_connection::v1::common_choices::CommonHostChoices<__SakuyaChoices>>::ResumedParametersPolicy;
            );
            $crate::__sakuya_emit_slot_or!(
                $ss,
                type SendStrategy<__SakuyaSendTypes: $crate::__private::sakuya_connection::send_strategy::SendStrategyTypes> =
                    <$crate::DefaultCommon<$app_err> as $crate::__private::sakuya_connection::v1::common_choices::CommonHostChoices<__SakuyaChoices>>::SendStrategy<__SakuyaSendTypes>;
            );
            $crate::__sakuya_emit_slot_or!(
                $st,
                type Streams = <$crate::DefaultCommon<$app_err> as $crate::__private::sakuya_connection::v1::common_choices::CommonHostChoices<__SakuyaChoices>>::Streams;
            );
            $crate::__sakuya_emit_slot_or!(
                $ev,
                type Events<__SakuyaEvents> = <$crate::DefaultCommon<$app_err> as $crate::__private::sakuya_connection::v1::common_choices::CommonHostChoices<__SakuyaChoices>>::Events<__SakuyaEvents>;
            );
        }
    };
}

// ---- state group ----

#[doc(hidden)]
#[macro_export]
macro_rules! __sakuya_emit_state {
    ($host:ty, [none]) => {
        $crate::__sakuya_emit_state!($host, [some {}]);
    };
    ($host:ty, [some { $($body:tt)* }]) => {
        $crate::__sakuya_parse_items!(
            state,
            $host,
            [[none], [none], [none], [none], [none], [none], [none], [none]],
            $($body)*
        );
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __sakuya_apply_state_item {
    (plain, $host:ty, [[none], $csb:tt, $rec:tt, $ack:tt, $sj:tt, $cid:tt, $nvp:tt, $mig:tt], CryptoReceiveBuffer, [], $ty:ty, $($tail:tt)*) => {
        $crate::__sakuya_parse_items!(state, $host, [[some(type CryptoReceiveBuffer = $ty;)], $csb, $rec, $ack, $sj, $cid, $nvp, $mig], $($tail)*);
    };
    (plain, $host:ty, [[some $prev:tt], $csb:tt, $rec:tt, $ack:tt, $sj:tt, $cid:tt, $nvp:tt, $mig:tt], CryptoReceiveBuffer, [], $ty:ty, $($tail:tt)*) => {
        ::core::compile_error!("duplicate `CryptoReceiveBuffer` in `state` group");
    };
    (plain, $host:ty, [$crb:tt, [none], $rec:tt, $ack:tt, $sj:tt, $cid:tt, $nvp:tt, $mig:tt], CryptoSendBuffer, [], $ty:ty, $($tail:tt)*) => {
        $crate::__sakuya_parse_items!(state, $host, [$crb, [some(type CryptoSendBuffer = $ty;)], $rec, $ack, $sj, $cid, $nvp, $mig], $($tail)*);
    };
    (plain, $host:ty, [$crb:tt, [some $prev:tt], $rec:tt, $ack:tt, $sj:tt, $cid:tt, $nvp:tt, $mig:tt], CryptoSendBuffer, [], $ty:ty, $($tail:tt)*) => {
        ::core::compile_error!("duplicate `CryptoSendBuffer` in `state` group");
    };
    (gat1, $host:ty, [$crb:tt, $csb:tt, [none], $ack:tt, $sj:tt, $cid:tt, $nvp:tt, $mig:tt], Recovery, [$v:ident], $ty:ty, $($tail:tt)*) => {
        $crate::__sakuya_parse_items!(
            state,
            $host,
            [$crb, $csb, [some(type Recovery<$v: ::core::clone::Clone + ::core::cmp::Eq + ::core::fmt::Debug + 'static> = $ty;)], $ack, $sj, $cid, $nvp, $mig],
            $($tail)*
        );
    };
    (gat_bounded, $host:ty, [$crb:tt, $csb:tt, [none], $ack:tt, $sj:tt, $cid:tt, $nvp:tt, $mig:tt], Recovery, [$($params:tt)+], $ty:ty, $($tail:tt)*) => {
        $crate::__sakuya_parse_items!(
            state,
            $host,
            [$crb, $csb, [some(type Recovery<$($params)+> = $ty;)], $ack, $sj, $cid, $nvp, $mig],
            $($tail)*
        );
    };
    ($kind:ident, $host:ty, [$crb:tt, $csb:tt, [some $prev:tt], $ack:tt, $sj:tt, $cid:tt, $nvp:tt, $mig:tt], Recovery, $params:tt, $ty:ty, $($tail:tt)*) => {
        ::core::compile_error!("duplicate `Recovery` in `state` group");
    };
    (plain, $host:ty, [$crb:tt, $csb:tt, $rec:tt, [none], $sj:tt, $cid:tt, $nvp:tt, $mig:tt], AckObligation, [], $ty:ty, $($tail:tt)*) => {
        $crate::__sakuya_parse_items!(state, $host, [$crb, $csb, $rec, [some(type AckObligation = $ty;)], $sj, $cid, $nvp, $mig], $($tail)*);
    };
    (plain, $host:ty, [$crb:tt, $csb:tt, $rec:tt, [some $prev:tt], $sj:tt, $cid:tt, $nvp:tt, $mig:tt], AckObligation, [], $ty:ty, $($tail:tt)*) => {
        ::core::compile_error!("duplicate `AckObligation` in `state` group");
    };
    (gat2, $host:ty, [$crb:tt, $csb:tt, $rec:tt, $ack:tt, [none], $cid:tt, $nvp:tt, $mig:tt], SendJournals, [$s:ident, $p:ident], $ty:ty, $($tail:tt)*) => {
        $crate::__sakuya_parse_items!(
            state,
            $host,
            [$crb, $csb, $rec, $ack, [some(type SendJournals<$s: 'static, $p: ::core::clone::Clone + ::core::cmp::Eq + ::core::fmt::Debug + 'static> = $ty;)], $cid, $nvp, $mig],
            $($tail)*
        );
    };
    (gat_bounded, $host:ty, [$crb:tt, $csb:tt, $rec:tt, $ack:tt, [none], $cid:tt, $nvp:tt, $mig:tt], SendJournals, [$($params:tt)+], $ty:ty, $($tail:tt)*) => {
        $crate::__sakuya_parse_items!(
            state,
            $host,
            [$crb, $csb, $rec, $ack, [some(type SendJournals<$($params)+> = $ty;)], $cid, $nvp, $mig],
            $($tail)*
        );
    };
    ($kind:ident, $host:ty, [$crb:tt, $csb:tt, $rec:tt, $ack:tt, [some $prev:tt], $cid:tt, $nvp:tt, $mig:tt], SendJournals, $params:tt, $ty:ty, $($tail:tt)*) => {
        ::core::compile_error!("duplicate `SendJournals` in `state` group");
    };
    (plain, $host:ty, [$crb:tt, $csb:tt, $rec:tt, $ack:tt, $sj:tt, [none], $nvp:tt, $mig:tt], ConnectionIdFactory, [], $ty:ty, $($tail:tt)*) => {
        $crate::__sakuya_parse_items!(state, $host, [$crb, $csb, $rec, $ack, $sj, [some(type ConnectionIdFactory = $ty;)], $nvp, $mig], $($tail)*);
    };
    (plain, $host:ty, [$crb:tt, $csb:tt, $rec:tt, $ack:tt, $sj:tt, [some $prev:tt], $nvp:tt, $mig:tt], ConnectionIdFactory, [], $ty:ty, $($tail:tt)*) => {
        ::core::compile_error!("duplicate `ConnectionIdFactory` in `state` group");
    };
    (gat1, $host:ty, [$crb:tt, $csb:tt, $rec:tt, $ack:tt, $sj:tt, $cid:tt, [none], $mig:tt], NoViablePathPolicy, [$k:ident], $ty:ty, $($tail:tt)*) => {
        $crate::__sakuya_parse_items!(
            state,
            $host,
            [$crb, $csb, $rec, $ack, $sj, $cid, [some(type NoViablePathPolicy<$k: $crate::__private::sakuya_connection::layer::LogicalPathKey> = $ty;)], $mig],
            $($tail)*
        );
    };
    (gat_bounded, $host:ty, [$crb:tt, $csb:tt, $rec:tt, $ack:tt, $sj:tt, $cid:tt, [none], $mig:tt], NoViablePathPolicy, [$($params:tt)+], $ty:ty, $($tail:tt)*) => {
        $crate::__sakuya_parse_items!(
            state,
            $host,
            [$crb, $csb, $rec, $ack, $sj, $cid, [some(type NoViablePathPolicy<$($params)+> = $ty;)], $mig],
            $($tail)*
        );
    };
    ($kind:ident, $host:ty, [$crb:tt, $csb:tt, $rec:tt, $ack:tt, $sj:tt, $cid:tt, [some $prev:tt], $mig:tt], NoViablePathPolicy, $params:tt, $ty:ty, $($tail:tt)*) => {
        ::core::compile_error!("duplicate `NoViablePathPolicy` in `state` group");
    };
    (plain, $host:ty, [$crb:tt, $csb:tt, $rec:tt, $ack:tt, $sj:tt, $cid:tt, $nvp:tt, [none]], MigrationPolicy, [], $ty:ty, $($tail:tt)*) => {
        $crate::__sakuya_parse_items!(state, $host, [$crb, $csb, $rec, $ack, $sj, $cid, $nvp, [some(type MigrationPolicy = $ty;)]], $($tail)*);
    };
    (plain, $host:ty, [$crb:tt, $csb:tt, $rec:tt, $ack:tt, $sj:tt, $cid:tt, $nvp:tt, [some $prev:tt]], MigrationPolicy, [], $ty:ty, $($tail:tt)*) => {
        ::core::compile_error!("duplicate `MigrationPolicy` in `state` group");
    };
    ($kind:ident, $host:ty, $slots:tt, $item:ident, $params:tt, $ty:ty, $($tail:tt)*) => {
        ::core::compile_error!(::core::concat!("unknown or invalid associated type `", ::core::stringify!($item), "` in `state` group"));
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __sakuya_finish_state {
    ($host:ty, [$crb:tt, $csb:tt, $rec:tt, $ack:tt, $sj:tt, $cid:tt, $nvp:tt, $mig:tt]) => {
        impl<__SakuyaChoices: $crate::__private::sakuya_connection::v1::state_choices::StateMakerChoices + ?::core::marker::Sized>
            $crate::__private::sakuya_connection::v1::state_choices::StateHostChoices<__SakuyaChoices> for $host
        {
            $crate::__sakuya_emit_slot_or!(
                $crb,
                type CryptoReceiveBuffer = <$crate::WithDefaults<Self> as $crate::__private::sakuya_connection::v1::state_choices::StateHostChoices<__SakuyaChoices>>::CryptoReceiveBuffer;
            );
            $crate::__sakuya_emit_slot_or!(
                $csb,
                type CryptoSendBuffer = <$crate::WithDefaults<Self> as $crate::__private::sakuya_connection::v1::state_choices::StateHostChoices<__SakuyaChoices>>::CryptoSendBuffer;
            );
            $crate::__sakuya_emit_slot_or!(
                $rec,
                type Recovery<V: ::core::clone::Clone + ::core::cmp::Eq + ::core::fmt::Debug + 'static> =
                    <$crate::WithDefaults<Self> as $crate::__private::sakuya_connection::v1::state_choices::StateHostChoices<__SakuyaChoices>>::Recovery<V>;
            );
            $crate::__sakuya_emit_slot_or!(
                $ack,
                type AckObligation = <$crate::WithDefaults<Self> as $crate::__private::sakuya_connection::v1::state_choices::StateHostChoices<__SakuyaChoices>>::AckObligation;
            );
            $crate::__sakuya_emit_slot_or!(
                $sj,
                type SendJournals<S: 'static, P: ::core::clone::Clone + ::core::cmp::Eq + ::core::fmt::Debug + 'static> =
                    <$crate::WithDefaults<Self> as $crate::__private::sakuya_connection::v1::state_choices::StateHostChoices<__SakuyaChoices>>::SendJournals<S, P>;
            );
            $crate::__sakuya_emit_slot_or!(
                $cid,
                type ConnectionIdFactory = <$crate::WithDefaults<Self> as $crate::__private::sakuya_connection::v1::state_choices::StateHostChoices<__SakuyaChoices>>::ConnectionIdFactory;
            );
            $crate::__sakuya_emit_slot_or!(
                $nvp,
                type NoViablePathPolicy<K: $crate::__private::sakuya_connection::layer::LogicalPathKey> =
                    <$crate::WithDefaults<Self> as $crate::__private::sakuya_connection::v1::state_choices::StateHostChoices<__SakuyaChoices>>::NoViablePathPolicy<K>;
            );
            $crate::__sakuya_emit_slot_or!(
                $mig,
                type MigrationPolicy = <$crate::WithDefaults<Self> as $crate::__private::sakuya_connection::v1::state_choices::StateHostChoices<__SakuyaChoices>>::MigrationPolicy;
            );
        }
    };
}
