//! Compose the native reliable-reset fixtures in protocol part order.
//!
//! These fixtures lend protocol operations directly. They leave the root
//! handshake call unregistered so constructing a driver alone keeps the
//! configured parameters available for assertions.

macro_rules! native_reset_composition {
    ($choices:ty, $parts:ty, v1_first) => {
        native_reset_composition!($choices, $parts; last);
    };
    ($choices:ty, $parts:ty, extension_first) => {
        native_reset_composition!($choices, $parts; first);
    };
    ($choices:ty, $parts:ty; $order:ident) => {
        use common::TestLinkId;
        use nitori_driver::{
            capability::Capability,
            need::{EmptyPos, Members as _},
            nitori_hetero::list_pat,
        };
        use sakuya_connection::v1::{
            driver_declarations::*,
            feedback::{
                ReturnSurvivingFeedback, __nitori_Capability_ReturnSurvivingFeedback,
                __nitori_Contribute_ReturnFrameFeedback,
            },
        };
        use sakuya_connection_reset_stream_at::{
            ResetStreamAtDriverPart, ResetStreamAtResumedParametersPolicyOf,
            __nitori_Contribute_ReceiveResetStreamAt, __nitori_part_ResetStreamAtDriverPart,
        };

        type Q = DriverChoices;
        type Choices = $choices;
        type Protocol = $parts;

        sakuya_connection::__v1_native_calls! {
            for [Q, Choices, Protocol, TestClock, TestLinkId];
            side server [NewTokenSource<common::TestNewTokenIssuer>];
            extension [$order; ResetStreamAtDriverPart<Choices, Protocol>];
            writer_extension [$order; empty sakuya_connection_reset_stream_at::Part;];
            retained [NoAdditionalFeedback];
            contributions [];
            extra_parts [];
            scoped {
                [ReceiveBatch] on [kind::LogicalPath<Choices, Protocol>]
                    needs [Cap<ReceiveCapability>];
                [RunLinkPathSend] on [kind::LinkPath<Choices, Protocol>]
                    needs [Cap<SendPathCapability>];
                [DispatchResetFrames] on [kind::LogicalPath<Choices, Protocol>]
                    needs [Cap<FrameDispatchCapability>];
                [ChangePeerParameters] on [kind::Connection<Choices, Protocol>] needs [
                    SequentialNeeds<List![
                        Mut<PeerTransportParameters<TransportParameterSlots<Protocol>>>,
                        Fire<PeerTransportParametersKnown>,
                    ]>
                ];
                [WriteParameters] on [kind::Connection<Choices, Protocol>]
                    needs [Cap<WriteParametersCapability>];
                [ResumeParameters] on [kind::Connection<Choices, Protocol>]
                    needs [Cap<ResumeParametersCapability>];
            }
        }
    };
}
