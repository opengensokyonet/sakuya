//! Declared loans for the stream set's end and its send-intent notification.

/// Lends the ending stream set, then publishes any change from the established layer.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_stream_set_end {
    ($q:ty, $choices:ty, $parts:ty, $plan:ident $(,)?) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            reactions [V1Owner: [Root: [
                $crate::v1::component_events::SendIntentsChanged =>
                    $crate::v1::operations::WakeLinkPlanners<
                        Choices, Protocol, $crate::v1::component_events::SendIntentsChanged, HandshakeConfirmation,
                    >,
            ]]];
            pub $plan on Established: [SequentialNeeds<List![
                List![
                    Mut<DriverStreamSetOf<Choices, Protocol>>,
                    Ref<CloseReasonRecord<CloseCauseOf<Choices, Protocol>>>,
                    Mut<SendStrategyPublisher<PublisherOf<Choices, Protocol>>>,
                ],
                Fire<$crate::v1::component_events::SendIntentsChanged>,
            ]>];
        }
    };
}
