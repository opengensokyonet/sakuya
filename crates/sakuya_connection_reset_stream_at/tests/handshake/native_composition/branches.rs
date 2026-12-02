//! Protocol positions for the two reliable-reset fixture orders.

macro_rules! reset_part_order {
    (0, $v1:ty, $reset:ty $(, $tail:ty)*) => { List![$v1, $reset $(, $tail)*] };
    (1, $v1:ty, $reset:ty $(, $tail:ty)*) => { List![$reset, $v1 $(, $tail)*] };
}

macro_rules! reset_loss_branches {
    ($q:ty, $choices:ty, $parts:ty, 0) => {
        sakuya_connection::__v1_bind_ack_loss_report!($q, $choices, $parts; feedback [V1LossFeedbackBranch, NoResetFeedback]);
    };
    ($q:ty, $choices:ty, $parts:ty, 1) => {
        sakuya_connection::__v1_bind_ack_loss_report!($q, $choices, $parts; feedback [NoResetFeedback, V1LossFeedbackBranch]);
    };
}

macro_rules! reset_feedback {
    ($choices:ty, $parts:ty, $v1_position:tt; $family:ty, $plan:ty, $loan:ident, $branch:ident) => {
        struct $branch;
        impl nitori_driver::capability::BranchOwner for $branch {
            type Part = v1::Part;
        }

        impl
            nitori_driver::capability::DispatchBranch<
                $loan<'_>,
                sakuya_connection::feedback::SummaryFeedback<
                    '_,
                    v1::feedback::FeedbackSummary<sakuya_connection::clock::InstantOf<$choices>>,
                >,
                (
                    sakuya_connection::clock::InstantOf<$choices>,
                    sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind,
                ),
                (),
            > for $branch
        {
            fn run(
                loan: &mut $loan<'_>,
                item: sakuya_connection::feedback::SummaryFeedback<
                    '_,
                    v1::feedback::FeedbackSummary<sakuya_connection::clock::InstantOf<$choices>>,
                >,
                arg: (
                    sakuya_connection::clock::InstantOf<$choices>,
                    sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind,
                ),
            ) {
                type Owner = DriverPart<v1::Part, $choices, $parts>;
                type Source =
                    nitori_driver::capability::ContributionOf<Owner, $family, DriverChoices>;
                // Feedback borrows fields of the same live path as the dispatcher.
                loan.v1(|fields| {
                    nitori_driver::driver::ShortContribution::<$family, Source>::HANDLE
                        .dispatch(fields, item, arg)
                });
            }
        }

        impl v1::recovery::FeedbackPlans<$family, $choices, $parts> for DriverChoices {
            type Needs = nitori_driver::driver::ScopedNeed<Self, Path, $plan>;
            type Branches = reset_part_order!($v1_position, $branch, NoResetFeedback);

            fn dispatch<I: nitori_driver::need::Pos>(
                loan: &mut nitori_driver::need::View<'_, Self::Needs, I>,
                feedback: sakuya_connection::feedback::FeedbackRunOf<
                    '_,
                    sakuya_connection::feedback::FeedbackSummaryOf<$choices, $parts>,
                >,
                arg: (
                    sakuya_connection::clock::InstantOf<$choices>,
                    sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind,
                ),
            ) {
                use nitori_driver::capability::DispatchByPart;
                Self::Branches::dispatch(loan, feedback, arg);
            }
        }
    };
}

macro_rules! reset_branches {
    ($choices:ty, $parts:ty, $v1_position:tt) => {
        use sakuya_connection::part::DriverPart;
        use v1::parameters::{LocalTransportParameters, PartResumedParametersPolicy};

        pub struct NoResetFeedback;
        impl nitori_driver::capability::BranchOwner for NoResetFeedback {
            type Part = reset_stream_at::Part;
        }

        impl<Loan, Arg> nitori_driver::capability::DispatchBranch<
            Loan,
            sakuya_connection::feedback::SummaryFeedback<'_, nitori_driver::nitori_hetero::sum::Sum0>,
            Arg,
            (),
        > for NoResetFeedback {
            fn run(
                _: &mut Loan,
                feedback: sakuya_connection::feedback::SummaryFeedback<'_, nitori_driver::nitori_hetero::sum::Sum0>,
                _: Arg,
            ) {
                use sakuya_connection::feedback::SummaryFeedback;
                match feedback {
                    SummaryFeedback::Delivered(summary) => match summary {},
                    SummaryFeedback::Lost(summary) => match *summary {},
                }
            }
        }

        bind_reset_parameters!($choices, $parts, $v1_position);

        impl sakuya_connection::frame_source::driver::FrameWritePlans<$parts> for DriverChoices {
            type Loan<'a> = v1::send::V1FrameWriterLoan<'a, $choices, $parts>;
            type Branches = reset_part_order!($v1_position,
                v1::send::WriteV1Frames<$choices, $parts>,
                nitori_driver::capability::EmptyBranch<reset_stream_at::Part>
            );
        }

        impl v1::send::pending_driver::DriverContentPlans<
            <$parts as sakuya_connection::send_strategy::SendIntentsOf>::SendIntents,
        > for DriverChoices {
            type Loan<'a> = v1::send::pending_driver::GatherV1Content<'a, $choices>;
            type Branches = reset_part_order!($v1_position,
                v1::send::pending_driver::GatherDriverContent<$choices, $parts, sakuya_wire::parts::In<$v1_position>>,
                nitori_driver::capability::EmptyBranch<DriverPart<reset_stream_at::Part, $choices, $parts>>,
                nitori_driver::capability::EmptyBranch<nitori_driver_timer::Part<DriverChoices>>
            );
        }

        reset_feedback!($choices, $parts, $v1_position; sakuya_connection::feedback::FrameFeedback,
            V1FeedbackDispatch, V1FeedbackDispatchLoan, V1FeedbackBranch);
        reset_feedback!($choices, $parts, $v1_position; v1::feedback::EarlyFrameFeedback,
            V1EarlyFeedbackDispatch, V1EarlyFeedbackDispatchLoan, V1EarlyFeedbackBranch);

        reset_stream_at::__reset_stream_at_bind_receive_operations!(
            DriverChoices, $choices, $parts, FireSendIntentsChanged
        );
        reset_stream_at::__reset_stream_at_bind_receive_branch!(
            DriverChoices, $choices, $parts, DispatchResetFramesLoan, reset_stream_at
        );

        type FrameFacts = sakuya_connection::dispatch::DispatchFacts<
            sakuya_connection::clock::InstantOf<$choices>,
            sakuya_connection::share::LinkPathIdentifierOf<$choices, $parts>,
        >;
        type FrameResult = Result<(), sakuya_connection::error::ConnectionErrorOf<$parts>>;

        struct ReceiveV1Branch;
        impl nitori_driver::capability::BranchOwner for ReceiveV1Branch {
            type Part = v1::Part;
        }

        impl nitori_driver::capability::DispatchBranch<
            DispatchResetFramesLoan<'_>,
            sakuya_wire_v1::frame::FrameRun<bytes::Bytes>,
            (&FrameFacts, bool),
            FrameResult,
        > for ReceiveV1Branch {
            fn run(
                loan: &mut DispatchResetFramesLoan<'_>,
                frame: sakuya_wire_v1::frame::FrameRun<bytes::Bytes>,
                arg: (&FrameFacts, bool),
            ) -> FrameResult {
                type Family = sakuya_connection::dispatch::FrameReceivers;
                type Receiver = nitori_driver::capability::ContributionOf<DriverPart<v1::Part, $choices, $parts>, Family, DriverChoices>;
                // The frame dispatch already runs on the receiving logical path.
                loan.v1(|fields| {
                    nitori_driver::driver::ShortContribution::<Family, Receiver>::HANDLE
                        .dispatch(fields, frame, arg)
                })
            }
        }

        impl v1::receive::dispatch_driver::ReceiveFramePlans<$choices, $parts> for DriverChoices {
            type Needs = nitori_driver::driver::ScopedNeed<Self, Path, DispatchResetFrames>;
            type Branches = reset_part_order!($v1_position, ReceiveV1Branch, ReceiveResetStreamAtBranch);

            fn dispatch<I: nitori_driver::need::Pos>(
                loan: &mut nitori_driver::need::View<'_, Self::Needs, I>,
                frame: <$parts as sakuya_wire_v1::frame::set::FrameSet>::Run<bytes::Bytes>,
                facts: &FrameFacts,
                closing: bool,
            ) -> FrameResult {
                use nitori_driver::capability::DispatchByPart;
                Self::Branches::dispatch(loan, frame, (facts, closing))
            }
        }
    };
}

macro_rules! bind_reset_parameters {
    ($choices:ty, $parts:ty, 0) => {
        bind_reset_parameters!(@bind $choices, $parts;
            [v1::Part, V1Policy] local_transport_parameters, resumed_parameters_policy;
            [reset_stream_at::Part, ResetPolicy] reset_stream_at_local_transport_parameters, reset_stream_at_resumed_parameters_policy;
        );
    };
    ($choices:ty, $parts:ty, 1) => {
        bind_reset_parameters!(@bind $choices, $parts;
            [reset_stream_at::Part, ResetPolicy] reset_stream_at_local_transport_parameters, reset_stream_at_resumed_parameters_policy;
            [v1::Part, V1Policy] local_transport_parameters, resumed_parameters_policy;
        );
    };
    (@bind $choices:ty, $parts:ty; $([$part:ty, $policy:ty] $local:ident, $field:ident;)+) => {
        type V1Policy = v1::common_choices::ResumedParametersPolicyOf<$choices>;
        type ResetPolicy = reset_stream_at::ResetStreamAtResumedParametersPolicyOf<$choices>;

        sakuya_connection::__v1_parameter_writers!(
            DriverChoices, $parts, $choices; $([$part] $local),+
        );
        sakuya_connection::__v1_parameter_resumers!(
            DriverChoices, $parts, $choices; $([$part, $policy] $local, $field;)+
        );
    };
}

macro_rules! reset_parameters_operations {
    (operations [$($callback:tt)+] ($($state:tt)*) ($choices:ty, $parts:ty)) => {
        $($callback)+! { $($state)* => [
            component [ResetLocalParameters] [ResetLocalParametersLoan]
                owner [DriverPart<reset_stream_at::Part, $choices, $parts>]
                state [LocalTransportParameters<reset_stream_at::Part>]
                on [Root] from [RootView<'a>] output [list] {
                    lend ResetLocalParametersFields {
                        mut reset_stream_at_local_transport_parameters: LocalTransportParameters<reset_stream_at::Part>,
                    }
                }
            component [ResetResumedPolicy] [ResetResumedPolicyLoan]
                owner [DriverPart<reset_stream_at::Part, $choices, $parts>]
                state [PartResumedParametersPolicy<reset_stream_at::Part, ResetPolicy>]
                on [Root] from [RootView<'a>] output [list] {
                    lend ResetResumedPolicyFields {
                        mut reset_stream_at_resumed_parameters_policy: PartResumedParametersPolicy<reset_stream_at::Part, ResetPolicy>,
                    }
                }
            scoped change_peer_parameters [ChangePeerParameters] [ChangePeerParametersLoan<'a>] on [Root] {
                phases {
                    parameters => [HandshakePeerParameters],
                    known => [FirePeerTransportParametersKnown],
                }
            }
        ] }
    };
}

macro_rules! reset_frame_operations {
    (operations [$($callback:tt)+] ($($state:tt)*) ($choices:ty, $parts:ty)) => {
        $($callback)+! { $($state)* => [
            scoped dispatch_frame [DispatchResetFrames] [DispatchResetFramesLoan<'a>] on [Path] {
                phases {
                    v1 => [RunV1Frame],
                    reset_stream_at => [ReceiveResetStreamAtBatch],
                }
            }
        ] }
    };
}
