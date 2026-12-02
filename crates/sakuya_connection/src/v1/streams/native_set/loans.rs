//! Declared loans for the established stream set and its notifications.

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_stream_inputs {
    ($q:ty, $choices:ty, $parts:ty;
        $($plan:ident on $kind:ident: [$($needs:tt)*];)+
    ) => {
        $(struct $plan;)+
        #[allow(dead_code, unused_imports, reason = "each loan selects different kinds and fields")]
        const _: () = {
            use ::nitori_driver::{
                call::ClockOf,
                need::{Mut, Ref, SequentialNeeds, Under},
                nitori_hetero::List,
            };
            use ::sakuya_wire_v1::transport_parameters::TransportParameterSlots;
            use $crate::{
                clock::LinkIdOf,
                share::PathKey,
                v1::{
                    CloseCauseOf, EventsOf, Part as V1, StreamSetConfigOf,
                    application_handles::connection::ConnectionHandleStateOf,
                    close::CloseReasonRecord,
                    confirmation::HandshakeConfirmation,
                    events::ConnectionEventSink,
                    operations::EstablishedLifecycle,
                    parameters::{LocalTransportParameters, PeerTransportParameters},
                    send_planning::{
                        DriverLinkPathPlannerOf, PublisherOf, SendStrategyCore,
                        SendStrategyOf, SendStrategyPublisher,
                    },
                    streams::{StreamSetConfig, native_set::DriverStreamSetOf},
                },
            };
            type Q = $q;
            type Choices = $choices;
            type Protocol = $parts;
            type Root = $crate::kind::Connection<Choices, Protocol>;
            type Layer = $crate::kind::Established<Choices, Protocol>;
            type Path = $crate::kind::LogicalPath<Choices, Protocol>;
            type Link = $crate::kind::LinkPath<Choices, Protocol>;
            type V1Owner = $crate::part::DriverPart<V1, Choices, Protocol>;

            $(::nitori_driver::__migration_lend! {
                tree {
                    [$plan] on [$kind] needs [$($needs)*];
                    layout {
                        impl for Q: Root, ClockOf<Q>, $crate::kind::ConnectionPriority;
                        parts [V1Owner];
                        views {
                            RootView for Root;
                            LayerView for Layer under Root;
                            PathView for Path under Root key PathKey<Protocol>;
                            LinkView for Link under Path key LinkIdOf<Choices>;
                        }
                    }
                    fields [V1Owner: [
                        Root: [
                            handshake_confirmation: HandshakeConfirmation,
                            local_transport_parameters: LocalTransportParameters<V1>,
                            peer_transport_parameters: PeerTransportParameters<TransportParameterSlots<Protocol>>,
                            close_reason: CloseReasonRecord<CloseCauseOf<Choices, Protocol>>,
                            handle_state: ConnectionHandleStateOf<Choices, Protocol>,
                            send_strategy: SendStrategyCore<SendStrategyOf<Choices, Protocol>>,
                            send_strategy_publisher: SendStrategyPublisher<PublisherOf<Choices, Protocol>>,
                            stream_set_config: StreamSetConfig<StreamSetConfigOf<Choices>>,
                            events: ConnectionEventSink<EventsOf<Choices, Protocol>>,
                        ],
                        Layer: [
                            established_lifecycle: EstablishedLifecycle,
                            stream_set: DriverStreamSetOf<Choices, Protocol>,
                        ],
                        Link: [planner: DriverLinkPathPlannerOf<Choices, Protocol>],
                    ]];
                }
            })+
        };
    };
}
