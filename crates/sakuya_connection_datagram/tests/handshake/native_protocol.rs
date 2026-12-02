//! Construction, parameter and protocol-family bindings for native fixtures.

macro_rules! bind_datagram_parameters {
    ($driver:ty, $choices:ty, $parts:ty, First) => {
        bind_datagram_parameters!(@bind $driver, $choices, $parts;
            [v1::Part, V1Policy] local_transport_parameters, resumed_parameters_policy;
            [datagram::Part, DatagramPolicy] datagram_local_transport_parameters, datagram_resumed_parameters_policy;
        );
    };
    ($driver:ty, $choices:ty, $parts:ty, Second) => {
        bind_datagram_parameters!(@bind $driver, $choices, $parts;
            [datagram::Part, DatagramPolicy] datagram_local_transport_parameters, datagram_resumed_parameters_policy;
            [v1::Part, V1Policy] local_transport_parameters, resumed_parameters_policy;
        );
    };
    (@bind $driver:ty, $choices:ty, $parts:ty; $([$part:ty, $policy:ty] $local:ident, $field:ident;)+) => {
        type V1Policy = v1::common_choices::ResumedParametersPolicyOf<$choices>;
        type DatagramPolicy = datagram::DatagramResumedParametersPolicyOf<$choices>;

        sakuya_connection::__v1_parameter_writers!(
            $driver, $parts, $choices; $([$part] $local),+
        );
        sakuya_connection::__v1_parameter_resumers!(
            $driver, $parts, $choices; $([$part, $policy] $local, $field;)+
        );
    };
}

macro_rules! datagram_parameters {
    (operations [$($callback:tt)+] ($($state:tt)*) ($driver:ty, $choices:ty, $parts:ty)) => {
        $($callback)+! {
            $($state)* => [
                scoped update_peer_parameters [UpdatePeerParameters] [UpdatePeerParametersLoan<'a>] on [Root] {
                    phases {
                        parameters => [HandshakePeerParameters],
                        notify => [FirePeerTransportParametersKnown],
                    }
                }
            ]
        }
    };
}

macro_rules! datagram_established {
    (operations [$($callback:tt)+] ($($state:tt)*) ($driver:ty, $choices:ty, $parts:ty, $order:ident)) => {
        $($callback)+! {
            $($state)* => [
                build child [BuildEstablished] on [Layer] {
                    |root, _at, start, args, context| {
                        let mut root = root;
                        datagram_established!(@build $order, {
                            sakuya_connection::__v1_build_established_values!(
                                $driver, $choices, $parts, V1Row<Layer>;
                                root.reborrow(), start, args, context
                            )?
                        }, {
                            datagram_established!(@queues $driver, $choices, $parts; root.reborrow(), start, args, context)?
                        })
                    }
                }
            ]
        }
    };
    (@build First, $v1:block, $datagram:block) => {{
        let (established, streams) = $v1;
        let queues = $datagram;
        Some(LayerStorage::from_fields(established, streams, queues))
    }};
    (@build Second, $v1:block, $datagram:block) => {{
        let queues = $datagram;
        let (established, streams) = $v1;
        Some(LayerStorage::from_fields(queues, established, streams))
    }};
    (@queues $driver:ty, $choices:ty, $parts:ty; $root:expr, $start:expr, $args:expr, $context:expr) => {{
        use nitori_driver::{
            call::{BindLoan, PartsOf},
            component::{Build, part_args},
            need::{EmptyPos, Mut, Ref},
            nitori_hetero::{List, list_pat},
            structure::KeyAddress,
        };
        use sakuya_connection::{
            part::DriverPart,
            v1::{
                EventsOf,
                events::ConnectionEventSink,
                parameters::PeerTransportParameters,
                send_planning::{SendStrategyCore, SendStrategyOf},
            },
        };
        use sakuya_wire_v1::transport_parameters::TransportParameterSlots;

        type Q = $driver;
        type DatagramOwner = DriverPart<datagram::Part, $choices, $parts>;
        type DriverParts = PartsOf<Q>;
        struct BuildDatagramInputs;
        nitori_driver::__migration_lend! {
            tree {
                [BuildDatagramInputs] on [Root] needs [List![
                    Ref<PeerTransportParameters<TransportParameterSlots<$parts>>>,
                    Ref<datagram::DatagramQueuesConfig<datagram::DatagramQueuesConfigOf<$choices>>>,
                    Ref<ConnectionEventSink<EventsOf<$choices, $parts>>>,
                    Mut<SendStrategyCore<SendStrategyOf<$choices, $parts>>>,
                ]];
                layout {
                    impl for Q: Root, nitori_driver::call::ClockOf<Q>, sakuya_connection::kind::ConnectionPriority;
                    parts [DriverPart<v1::Part, $choices, $parts>, DatagramOwner];
                    views { RootView for Root; }
                }
                fields [DriverPart<v1::Part, $choices, $parts>: [Root: [
                    peer_transport_parameters: PeerTransportParameters<TransportParameterSlots<$parts>>,
                    events: ConnectionEventSink<EventsOf<$choices, $parts>>,
                    send_strategy: SendStrategyCore<SendStrategyOf<$choices, $parts>>,
                ]], DatagramOwner: [Root: [
                    datagram_queues_config: datagram::DatagramQueuesConfig<datagram::DatagramQueuesConfigOf<$choices>>,
                ]]];
            }
        }
        let own = part_args::<DatagramOwner, DriverParts>($args).expect("DATAGRAM part is declared");
        BuildDatagramInputs::bind($root, &KeyAddress::here(), $context, |inputs| {
            let list_pat![queues] = <datagram::driver::BuildDatagramQueues<$choices, $parts> as
                Build<DatagramOwner, DriverParts, Layer>>::build::<EmptyPos>(
                $start, own, $args, inputs,
            );
            queues
        })
    }};
}

macro_rules! datagram_protocol_operations {
    (operations [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty, First)) => {
        datagram_protocol_operations!(@operations [$($callback)+] [$($state)*] [$q, $choices, $parts] [
            [sakuya_connection::__v1_peer_parameter_reactions]($q, $choices, $parts, RefreshPeerRecoveryTimers),
            [datagram::__datagram_queue_operations]($q, $choices, $parts)
        ]);
    };
    (operations [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty, Second)) => {
        datagram_protocol_operations!(@operations [$($callback)+] [$($state)*] [$q, $choices, $parts] [
            [datagram::__datagram_queue_operations]($q, $choices, $parts),
            [sakuya_connection::__v1_peer_parameter_reactions]($q, $choices, $parts, RefreshPeerRecoveryTimers)
        ]);
    };
    (@operations [$($callback:tt)+] [$($state:tt)*] [$q:ty, $choices:ty, $parts:ty] [$($peer:tt)*]) => {
        $($callback)+! {
            $($state)* => [
                scoped return_feedback [V1FeedbackDispatch] [V1FeedbackDispatchLoan<'a>] on [Path] {
                    phases { v1 => [V1FrameFeedbackBatch], datagram => [ReturnDatagramFeedback] }
                }
                scoped [V1EarlyFeedbackDispatch] [V1EarlyFeedbackDispatchLoan<'a>] on [Path] {
                    phases { v1 => [V1EarlyFeedbackBatch] }
                }
                reaction [FirePeerTransportParametersKnown] [PeerParametersKnownFiring]
                    point [v1::component_events::PeerTransportParametersKnown]
                    on [Root] from_scoped shares { $($peer)* }

                component [DatagramLocalParameters] [DatagramLocalParametersLoan]
                    owner [DatagramOwner] state [v1::parameters::LocalTransportParameters<datagram::Part>]
                    on [Root] from [RootView<'a>] {
                        lend DatagramLocalParametersFields {
                            mut datagram_local_transport_parameters: v1::parameters::LocalTransportParameters<datagram::Part>,
                        }
                    }
                component [DatagramResumptionPolicy] [DatagramResumptionPolicyLoan]
                    owner [DatagramOwner]
                    state [v1::parameters::PartResumedParametersPolicy<datagram::Part, DatagramPolicy>]
                    on [Root] from [RootView<'a>] {
                        lend DatagramResumptionPolicyFields {
                            mut datagram_resumed_parameters_policy: v1::parameters::PartResumedParametersPolicy<datagram::Part, DatagramPolicy>,
                        }
                    }
                component [DatagramQueuesConfig] [DatagramQueuesConfigLoan]
                    owner [DatagramOwner] state [datagram::DatagramQueuesConfig<datagram::DatagramQueuesConfigOf<$choices>>]
                    on [Root] from [RootView<'a>] {
                        lend DatagramQueuesConfigFields {
                            mut datagram_queues_config: datagram::DatagramQueuesConfig<datagram::DatagramQueuesConfigOf<$choices>>,
                        }
                    }
                component [DatagramQueuesRemains] [DatagramQueuesRemainsLoan]
                    owner [DatagramOwner] state [datagram::DatagramQueuesRemainsOf<$choices>]
                    on [Root] from [RootView<'a>] {
                        lend DatagramQueuesRemainsFields { mut datagram_queues_remains: datagram::DatagramQueuesRemainsOf<$choices> }
                    }
            ]
        }
    };
}

macro_rules! datagram_part_index {
    (First) => { sakuya_wire::parts::In<1> };
    (Second) => { sakuya_wire::parts::In<0> };
}

macro_rules! protocol_branch_order {
    (First; $v1:ty, $datagram:ty $(, $tail:ty)*) => { List![$v1, $datagram $(, $tail)*] };
    (Second; $v1:ty, $datagram:ty $(, $tail:ty)*) => { List![$datagram, $v1 $(, $tail)*] };
    (First) => { sakuya_wire::parts::In<0> };
    (Second) => { sakuya_wire::parts::In<1> };
}

macro_rules! bind_datagram_dispatch {
    ($q:ty, $choices:ty, $parts:ty, $order:ident) => {
        type V1Owner = sakuya_connection::part::DriverPart<v1::Part, $choices, $parts>;
        type DatagramOwner = sakuya_connection::part::DriverPart<datagram::Part, $choices, $parts>;
        type NativeFrameFacts = sakuya_connection::dispatch::DispatchFacts<
            sakuya_connection::clock::InstantOf<$choices>,
            sakuya_connection::share::LinkPathIdentifierOf<$choices, $parts>,
        >;
        type NativeFrameResult = Result<(), sakuya_connection::error::ConnectionErrorOf<$parts>>;
        type NativeFrameRun = <$parts as sakuya_wire_v1::frame::set::FrameSet>::Run<Bytes>;
        sakuya_connection::__v1_bind_frame_dispatch!(
            $q, $choices, $parts; ReceiveFrameDispatch, ReceiveFrameDispatchLoan
        );
        sakuya_connection::__v1_bind_core_receive_branch!(
            $q, $choices, $parts; V1ReceiveBranch, ReceiveFrameDispatchLoan
        );
        datagram::__datagram_bind_receive_branch!(
            $q, $choices, $parts, DatagramPosition; DatagramReceiveBranch, ReceiveFrameDispatchLoan
        );
        const _: fn() = v1::receive::dispatch_driver::check_frame_contributions::<
            $q,
            protocol_branch_order!($order;
                v1::dispatch::frames_driver::ReceiveV1Frames<$choices, $parts, $q>,
                datagram::driver::ReceiveDatagram<$choices, $parts, DatagramPosition>, ()
            ),
        >;

        impl v1::receive::dispatch_driver::ReceiveFramePlans<$choices, $parts> for $q {
            type Needs = nitori_driver::driver::ScopedNeed<$q, Path, ReceiveFrameDispatch>;
            type Branches = protocol_branch_order!($order; V1ReceiveBranch, DatagramReceiveBranch);

            fn dispatch<I: nitori_driver::need::Pos>(
                loan: &mut nitori_driver::need::View<'_, Self::Needs, I>,
                frame: NativeFrameRun, facts: &NativeFrameFacts, closing: bool,
            ) -> NativeFrameResult {
                use nitori_driver::capability::DispatchByPart;
                Self::Branches::dispatch(loan, frame, (facts, closing))
            }
        }

        type V1Feedback<'a> = sakuya_connection::feedback::SummaryFeedback<
            'a, v1::feedback::FeedbackSummary<sakuya_connection::clock::InstantOf<$choices>>,
        >;
        type DatagramFeedback<'a> = sakuya_connection::feedback::SummaryFeedback<
            'a, sakuya_wire::parts::Sum1<datagram::send::DatagramSummary>,
        >;
        type FeedbackArgs = (
            sakuya_connection::clock::InstantOf<$choices>,
            sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind,
        );
        type NativeFeedbackRun<'a> = sakuya_connection::feedback::FeedbackRunOf<
            'a, sakuya_connection::feedback::FeedbackSummaryOf<$choices, $parts>,
        >;
        bind_datagram_dispatch!(@feedback $q, $choices, $parts, $order,
            sakuya_connection::feedback::FrameFeedback,
            V1FeedbackDispatch, V1FeedbackDispatchLoan, V1FeedbackBranch, DatagramFeedbackBranch);
        bind_datagram_dispatch!(@feedback $q, $choices, $parts, $order,
            v1::feedback::EarlyFrameFeedback,
            V1EarlyFeedbackDispatch, V1EarlyFeedbackDispatchLoan, V1EarlyFeedbackBranch, DatagramEarlyFeedbackBranch);

        pub(super) struct DatagramFeedbackBranch;
        impl nitori_driver::capability::BranchOwner for DatagramFeedbackBranch {
            type Part = datagram::Part;
        }

        impl nitori_driver::capability::DispatchBranch<
            V1FeedbackDispatchLoan<'_>, DatagramFeedback<'_>, FeedbackArgs, (),
        > for DatagramFeedbackBranch {
            fn run(loan: &mut V1FeedbackDispatchLoan<'_>, feedback: DatagramFeedback<'_>, arg: FeedbackArgs) {
                type Family = sakuya_connection::feedback::FrameFeedback;
                type Source = nitori_driver::capability::ContributionOf<DatagramOwner, Family, $q>;
                // The loan's optional queue is the result of a plan on this live logical path.
                loan.datagram(|queues| {
                    nitori_driver::driver::ShortContribution::<Family, Source>::HANDLE.dispatch(queues, feedback, arg)
                });
            }
        }
        // The DATAGRAM part registers no early-rejection contribution.
        pub(super) struct DatagramEarlyFeedbackBranch;
        impl nitori_driver::capability::BranchOwner for DatagramEarlyFeedbackBranch {
            type Part = datagram::Part;
        }

        impl nitori_driver::capability::DispatchBranch<
            V1EarlyFeedbackDispatchLoan<'_>, DatagramFeedback<'_>, FeedbackArgs, (),
        > for DatagramEarlyFeedbackBranch {
            fn run(_: &mut V1EarlyFeedbackDispatchLoan<'_>, _: DatagramFeedback<'_>, _: FeedbackArgs) {}
        }
    };
    (@feedback $q:ty, $choices:ty, $parts:ty, $order:ident, $family:ty,
        $plan:ty, $loan:ident, $v1:ident, $datagram:ident
    ) => {
        pub(super) struct $v1;
        impl nitori_driver::capability::BranchOwner for $v1 {
            type Part = v1::Part;
        }

        impl nitori_driver::capability::DispatchBranch<$loan<'_>, V1Feedback<'_>, FeedbackArgs, ()> for $v1 {
            fn run(loan: &mut $loan<'_>, feedback: V1Feedback<'_>, arg: FeedbackArgs) {
                type Source = nitori_driver::capability::ContributionOf<V1Owner, $family, $q>;
                // Feedback borrows fields on the same live logical path as the dispatcher.
                loan.v1(|fields| {
                    nitori_driver::driver::ShortContribution::<$family, Source>::HANDLE.dispatch(fields, feedback, arg)
                });
            }
        }
        impl v1::recovery::FeedbackPlans<$family, $choices, $parts> for $q {
            type Needs = nitori_driver::driver::ScopedNeed<$q, Path, $plan>;
            type Branches = protocol_branch_order!($order; $v1, $datagram);

            fn dispatch<I: nitori_driver::need::Pos>(
                loan: &mut nitori_driver::need::View<'_, Self::Needs, I>,
                feedback: NativeFeedbackRun<'_>, arg: FeedbackArgs,
            ) {
                use nitori_driver::capability::DispatchByPart;
                Self::Branches::dispatch(loan, feedback, arg);
            }
        }
    };
}
