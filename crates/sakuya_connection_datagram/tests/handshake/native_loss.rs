//! Add the DATAGRAM queue to the production loss loan.

macro_rules! bind_datagram_ack_losses {
    ($q:ty, $choices:ty, $parts:ty, $order:ident) => {
        sakuya_connection::__v1_bind_ack_loss_report!(
            $q, $choices, $parts;
            feedback [protocol_branch_order!($order; V1LossFeedbackBranch, DatagramLossFeedbackBranch)];
            extra [queues: datagram::driver::DriverDatagramQueues<datagram::DatagramQueuesOf<$choices, $parts>> => datagram_queues]
        );

        pub struct DatagramLossFeedbackBranch;

        impl nitori_driver::capability::BranchOwner for DatagramLossFeedbackBranch {
            type Part = datagram::Part;
        }

        impl nitori_driver::capability::DispatchBranch<
            V1LossFeedback<'_>, DatagramFeedback<'_>,
            sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind, (),
        > for DatagramLossFeedbackBranch {
            fn run(
                loan: &mut V1LossFeedback<'_>, summary: DatagramFeedback<'_>,
                space: sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind,
            ) {
                type Family = sakuya_connection::feedback::FrameFeedback;
                type Contribution = nitori_driver::capability::ContributionOf<DatagramOwner, Family, $q>;
                nitori_driver::driver::ShortContribution::<Family, Contribution>::HANDLE
                    .dispatch(loan.queues.as_deref_mut(), summary, space);
            }
        }
    };
}
