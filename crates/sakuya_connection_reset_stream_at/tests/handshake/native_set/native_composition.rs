//! Compose the native reliable-reset fixtures in protocol part order.
//!
//! The fixtures can borrow individual handshake and frame capabilities.

macro_rules! native_reset_composition {
    ($choices:ty, $parts:ty, v1_first) => {
        native_reset_composition! {
            $choices, $parts;
            before [];
            after [[ResetStreamAtDriverPart<Choices, Protocol>] [sakuya_connection_reset_stream_at::Part] [empty]];
        }
    };
    ($choices:ty, $parts:ty, extension_first) => {
        native_reset_composition! {
            $choices, $parts;
            before [[ResetStreamAtDriverPart<Choices, Protocol>] [sakuya_connection_reset_stream_at::Part] [empty]];
            after [];
        }
    };
    ($choices:ty, $parts:ty; before $before:tt; after $after:tt;) => {
        use common::TestLinkId;
        use nitori_driver::{
            capability::Capability,
            need::{EmptyPos, Members as _},
            nitori_hetero::list_pat,
        };
        use sakuya_connection::v1::driver_declarations::*;
        use sakuya_connection_reset_stream_at::{
            ResetStreamAtResumedParametersPolicyOf, driver_declarations::*,
        };

        type Q = DriverChoices;
        type Choices = $choices;
        type Protocol = $parts;

        sakuya_connection::__v1_native_calls! {
            for [Q, Choices, Protocol, TestClock, TestLinkId];
            side server [NewTokenSource<common::TestNewTokenIssuer>];
            extensions before $before; after $after;
            retained [NoAdditionalFeedback];
            contributions [];
            extra_parts [];
            scoped {
                [HandshakeParameters] on [kind::Connection<Choices, Protocol>]
                    needs [Cap<DeclaredHandshakeBatch>];
                [DispatchResetFrames] on [kind::LogicalPath<Choices, Protocol>]
                    needs [Cap<FrameDispatchCapability>];
                [ChangePeerParameters] on [kind::Connection<Choices, Protocol>] needs [
                    SequentialNeeds<List![
                        Mut<PeerTransportParameters<TransportParameterSlots<Protocol>>>,
                        Fire<PeerTransportParametersKnown>,
                    ]>
                ];
            }
            @host [host]
        }
    };
}
