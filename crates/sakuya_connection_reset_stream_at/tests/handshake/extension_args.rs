use sakuya_connection::v1::parameters::UseConfiguredParameters;
use sakuya_connection_reset_stream_at::ResetStreamAtConnectionArgs;
use sakuya_wire::parts::list;
use sakuya_wire_reset_stream_at::ResetStreamAt;

pub(super) fn extension_args(announces: bool) -> ResetStreamAtConnectionArgs {
    ResetStreamAtConnectionArgs {
        transport_parameters: list![announces.then_some(ResetStreamAt)],
        resumed_parameters_policy: UseConfiguredParameters,
    }
}
