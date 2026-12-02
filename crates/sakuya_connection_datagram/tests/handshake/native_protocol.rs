//! Construction, parameter and protocol-family bindings for native fixtures.

// The protocol's parameter writers and resumers share one root loan. The
// driver still selects their contributions in protocol order.
macro_rules! bind_datagram_parameters {
    ($driver:ty, $choices:ty, $parts:ty) => {
        type V1Policy = v1::common_choices::ResumedParametersPolicyOf<$choices>;
        type DatagramPolicy = datagram::DatagramResumedParametersPolicyOf<$choices>;

        impl v1::parameters::LocalParametersFor<v1::Part> for RootView<'_> {
            fn local_parameters(
                &mut self,
            ) -> &mut v1::parameters::LocalTransportParameters<v1::Part> {
                self.local_transport_parameters
            }
        }
        impl v1::parameters::LocalParametersFor<datagram::Part> for RootView<'_> {
            fn local_parameters(
                &mut self,
            ) -> &mut v1::parameters::LocalTransportParameters<datagram::Part> {
                self.datagram_local_transport_parameters
            }
        }
        impl v1::parameters::ResumptionParametersFor<v1::Part, V1Policy> for RootView<'_> {
            fn resumption_parameters(
                &mut self,
            ) -> v1::parameters::ParameterResumptionLoan<'_, v1::Part, V1Policy> {
                v1::parameters::ParameterResumptionLoan {
                    local: self.local_transport_parameters,
                    policy: &mut *self.resumed_parameters_policy,
                }
            }
        }
        impl v1::parameters::ResumptionParametersFor<datagram::Part, DatagramPolicy>
            for RootView<'_>
        {
            fn resumption_parameters(
                &mut self,
            ) -> v1::parameters::ParameterResumptionLoan<'_, datagram::Part, DatagramPolicy> {
                v1::parameters::ParameterResumptionLoan {
                    local: self.datagram_local_transport_parameters,
                    policy: &mut *self.datagram_resumed_parameters_policy,
                }
            }
        }
        impl v1::parameters::WriteLocalParameters<$parts> for $driver {
            type Loan<'a> = RootView<'a>;

            fn write_parameters(
                writers: Self::Loan<'_>,
            ) -> (
                sakuya_wire_v1::transport_parameters::TransportParameterSlots<$parts>,
                Option<
                    sakuya_connection::component_event::Happened<
                        v1::component_events::LocalTransportParametersSent,
                    >,
                >,
            ) {
                v1::parameters::write_declared_parameters::<$parts, Self, _>(writers)
            }
        }
        impl v1::parameters::ResumeLocalParameters<$parts> for $driver {
            type Loan<'a> = RootView<'a>;

            fn resume_parameters(
                resumers: Self::Loan<'_>,
                resuming: &mut v1::parameters::ResumingParameters<'_>,
            ) {
                v1::parameters::resume_declared_parameters::<Self, _>(resumers, resuming);
            }
        }
    };
}

macro_rules! datagram_parameters {
    (operations [$($callback:tt)+] ($($state:tt)*) ($driver:ty, $choices:ty, $parts:ty)) => {
        sakuya_connection::__v1_handshake_fields! {
            @fields [$($callback)+] [$($state)*] [$driver, $choices, $parts] {
                HandshakeParameterWriters: [RootView<'a>] => (view => view)
                HandshakeParameterResumers: [RootView<'a>] => (view => view)
                EditPeerParameters: [&'a mut v1::parameters::PeerTransportParameters<
                    sakuya_wire_v1::transport_parameters::TransportParameterSlots<$parts>
                >] => (view => view.peer_transport_parameters)
            } [
                scoped update_peer_parameters [UpdatePeerParameters] [UpdatePeerParametersLoan<'a>] on [Root] {
                    phases {
                        parameters => [EditPeerParameters],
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
                        use nitori_driver::{
                            call::PartsOf, component::{Build, part_args}, driver::OperationView,
                            need::EmptyPos, structure::KeyAddress,
                        };
                        use sakuya_connection::part::DriverPart;
                        use sakuya_wire::parts::list_pat;

                        type ComposedParts = PartsOf<$driver>;
                        type V1Owner = DriverPart<v1::Part, $choices, $parts>;
                        type DatagramOwner = DriverPart<datagram::Part, $choices, $parts>;
                        let parent = <$driver as OperationView<Root>>::view(root, &KeyAddress::here(), context)?;
                        datagram_established!(@build $order, {
                            let established = <<
                                V1Row<Layer> as v1::EstablishedSlots
                            >::established_lifecycle as Build<V1Owner, ComposedParts, Layer>>::build::<EmptyPos>(
                                start,
                                part_args::<V1Owner, ComposedParts>(args).expect("v1 part is declared"),
                                args,
                                list![parent.handle_state],
                            );
                            let stream_set: <V1Row<Layer> as v1::EstablishedSlots>::stream_set =
                                v1::streams::native_set::build_stream_set::<$choices, $parts, _, _>(
                                    parent.local_transport_parameters,
                                    parent.peer_transport_parameters,
                                    parent.stream_set_config,
                                    parent.events,
                                    parent.send_strategy,
                                    |slots| v1::streams::native_set::peer_reset_support::read_peer_reset_support::<$driver, _, _>(slots),
                                );
                            (established, stream_set)
                        }, parent, start, args, ComposedParts, DatagramOwner, $choices, $parts)
                    }
                }
            ]
        }
    };
    (@build First, $v1:block, $parent:ident, $start:ident, $args:ident, $all:ty, $owner:ty, $choices:ty, $parts:ty) => {{
        let (established, streams) = $v1;
        let queues = datagram_established!(@queues $parent, $start, $args, $all, $owner, $choices, $parts);
        Some(LayerStorage::from_fields(established, streams, queues))
    }};
    (@build Second, $v1:block, $parent:ident, $start:ident, $args:ident, $all:ty, $owner:ty, $choices:ty, $parts:ty) => {{
        let queues = datagram_established!(@queues $parent, $start, $args, $all, $owner, $choices, $parts);
        let (established, streams) = $v1;
        Some(LayerStorage::from_fields(queues, established, streams))
    }};
    (@queues $parent:ident, $start:ident, $args:ident, $all:ty, $owner:ty, $choices:ty, $parts:ty) => {{
        let list_pat![queues] =
            <datagram::driver::BuildDatagramQueues<$choices, $parts> as Build<$owner, $all, Layer>>::build::<EmptyPos>(
                $start,
                part_args::<$owner, $all>($args).expect("DATAGRAM part is declared"),
                $args,
                list![
                    &*$parent.peer_transport_parameters, &*$parent.datagram_queues_config, &*$parent.events,
                    &mut *$parent.send_strategy
                ],
            );
        queues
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
                scoped dispatch_frames [ReceiveFrameDispatch] [ReceiveFrameDispatchLoan<'a>] on [Path] {
                    phases { v1 => [ReceiveV1FrameDispatch], datagram => [ReceiveDatagramFrame] }
                }
                scoped return_feedback [V1FeedbackDispatch] [V1FeedbackDispatchLoan<'a>] on [Path] {
                    phases { v1 => [V1FrameFeedbackBatch], datagram => [ReturnDatagramFeedback] }
                }
                scoped [V1EarlyFeedbackDispatch] [V1EarlyFeedbackDispatchLoan<'a>] on [Path] {
                    phases { v1 => [V1EarlyFeedbackBatch] }
                }
                scoped [RefreshPeerStreams] [RefreshPeerStreamsLoan<'a>] on [Root] {
                    phases { notify => [FireSendIntentsChanged] }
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
        type FrameReceiver<O> = nitori_driver::capability::ContributionOf<
            O, sakuya_connection::dispatch::FrameReceivers, $q,
        >;
        type NativeFrameRun = <$parts as sakuya_wire_v1::frame::set::FrameSet>::Run<Bytes>;

        pub(super) struct V1ReceiveBranch;
        impl nitori_driver::capability::BranchOwner for V1ReceiveBranch {
            type Part = v1::Part;
        }

        pub(super) struct DatagramReceiveBranch;
        impl nitori_driver::capability::BranchOwner for DatagramReceiveBranch {
            type Part = datagram::Part;
        }

        impl<'packet> nitori_driver::capability::DispatchBranch<
            ReceiveFrameDispatchLoan<'_>, sakuya_wire_v1::frame::FrameRun<Bytes>,
            (&'packet NativeFrameFacts, bool), NativeFrameResult,
        > for V1ReceiveBranch {
            fn run(
                loan: &mut ReceiveFrameDispatchLoan<'_>, frame: sakuya_wire_v1::frame::FrameRun<Bytes>,
                arg: (&'packet NativeFrameFacts, bool),
            ) -> NativeFrameResult {
                type Plan = <$q as v1::dispatch::frames_driver::V1FramePlans<$choices, $parts>>::Plan;
                // Both borrows address the same live logical path as the dispatch.
                loan.v1(|view| {
                    <Plan as nitori_driver::driver::ScopedOperation<$q, Path>>::lend(
                        view.root, &view.path, view.context, |fields| {
                            nitori_driver::driver::ShortContribution::<
                                sakuya_connection::dispatch::FrameReceivers, FrameReceiver<V1Owner>,
                            >::HANDLE.dispatch(fields, frame, arg)
                        },
                    ).expect("the logical path has its v1 frame fields")
                }).expect("the logical path has its frame dispatch")
            }
        }
        impl<'packet> nitori_driver::capability::DispatchBranch<
            ReceiveFrameDispatchLoan<'_>, sakuya_wire_datagram::DatagramFrame<Bytes>,
            (&'packet NativeFrameFacts, bool), NativeFrameResult,
        > for DatagramReceiveBranch {
            fn run(
                loan: &mut ReceiveFrameDispatchLoan<'_>, frame: sakuya_wire_datagram::DatagramFrame<Bytes>,
                arg: (&'packet NativeFrameFacts, bool),
            ) -> NativeFrameResult {
                // The frame dispatch already holds an operation on this live logical path.
                loan.datagram(|fields| {
                    nitori_driver::driver::ShortContribution::<
                        sakuya_connection::dispatch::FrameReceivers, FrameReceiver<DatagramOwner>,
                    >::HANDLE.dispatch(fields, frame, arg)
                }).expect("the logical path has its DATAGRAM frame fields")
            }
        }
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
                }).expect("the logical path has its DATAGRAM feedback loan");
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
                }).expect("the logical path has its v1 feedback loan");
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
