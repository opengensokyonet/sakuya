// Shared declaration of the native v1 client test layouts.

macro_rules! formal_client {
    (connector [$($connector:tt)+]; scoped { $($scoped:tt)* }) => {
        use nitori_driver::{
            capability::Capability,
            need::{EmptyPos, Members as _},
            nitori_hetero::list_pat,
        };
        use sakuya_connection::v1::{
            driver_declarations::*,
        };

        sakuya_connection::__v1_native_calls! {
            for [Q, Choices, Protocol, TestClock, TestLinkId];
            side client [ClientOnlyState<common::TestTokenSink, ContinueOnRetry, $($connector)+>];
            extra_parts [];
            scoped { $($scoped)* }
        }
    };
}
