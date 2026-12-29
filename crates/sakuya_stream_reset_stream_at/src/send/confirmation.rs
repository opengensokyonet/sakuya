use sakuya_var_int::VarInt;
use sakuya_wire_v1::application_error::ApplicationErrorCode;

/// Which reset the transport acknowledged, apart from the final size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmedResetAt {
    /// A RESET_STREAM.
    Plain(ApplicationErrorCode),
    /// A RESET_STREAM_AT and all bytes of its reliable prefix.
    Reliable {
        /// The application error code.
        code: ApplicationErrorCode,
        /// The acknowledged reliable prefix length, possibly zero.
        reliable_size: VarInt,
    },
}
