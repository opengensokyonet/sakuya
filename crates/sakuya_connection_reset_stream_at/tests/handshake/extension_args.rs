use sakuya_connection_reset_stream_at::ResetStreamAtConnectionArgs;
use sakuya_wire::parts::list;
use sakuya_wire_reset_stream_at::ResetStreamAt;

pub(super) fn extension_args(announces: bool) -> ResetStreamAtConnectionArgs {
    if announces {
        ResetStreamAtConnectionArgs {
            transport_parameters: list![Some(ResetStreamAt)],
            ..Default::default()
        }
    } else {
        ResetStreamAtConnectionArgs::default()
    }
}
