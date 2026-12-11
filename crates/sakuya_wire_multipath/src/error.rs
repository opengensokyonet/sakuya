//! Path abandon error codes ([RFC 10069 §4.2.1], [§6]).
//!
//! These [`TransportErrorCode`] constants are defined for use in the Error Code
//! field of [`PATH_ABANDON`](crate::frame::path_abandon::PathAbandonFrame)
//! frames, alongside `TransportErrorCode::NO_ERROR`.
//!
//! [RFC 10069 §4.2.1]: https://www.rfc-editor.org/rfc/rfc10069.html#section-4.2.1
//! [§6]: https://www.rfc-editor.org/rfc/rfc10069.html#section-6

use sakuya_var_int::VarInt;
use sakuya_wire_v1::transport_error::TransportErrorCode;

/// `APPLICATION_ABANDON_PATH` (`0x3e`, [RFC 10069 §4.2.1]): the endpoint is
/// abandoning the path at the request of the application.
///
/// [RFC 10069 §4.2.1]: https://www.rfc-editor.org/rfc/rfc10069.html#section-4.2.1
pub const APPLICATION_ABANDON_PATH: TransportErrorCode =
    TransportErrorCode::new(VarInt::from_u32(0x3e));

/// `PATH_RESOURCE_LIMIT_REACHED` (`0x3e75`, [RFC 10069 §4.2.1]): the endpoint
/// is abandoning the path because it cannot allocate sufficient resources to
/// maintain it.
///
/// [RFC 10069 §4.2.1]: https://www.rfc-editor.org/rfc/rfc10069.html#section-4.2.1
pub const PATH_RESOURCE_LIMIT_REACHED: TransportErrorCode =
    TransportErrorCode::new(VarInt::from_u32(0x3e75));

/// `PATH_UNSTABLE_OR_POOR` (`0x3e76`, [RFC 10069 §4.2.1]): the endpoint is
/// abandoning the path because the used interface is observed to be unstable or
/// performance is considered poor.
///
/// [RFC 10069 §4.2.1]: https://www.rfc-editor.org/rfc/rfc10069.html#section-4.2.1
pub const PATH_UNSTABLE_OR_POOR: TransportErrorCode =
    TransportErrorCode::new(VarInt::from_u32(0x3e76));

/// `NO_CID_AVAILABLE_FOR_PATH` (`0x3e77`, [RFC 10069 §4.2.1]): the endpoint is
/// abandoning the path due to the lack of a connection ID for this path.
///
/// [RFC 10069 §4.2.1]: https://www.rfc-editor.org/rfc/rfc10069.html#section-4.2.1
pub const NO_CID_AVAILABLE_FOR_PATH: TransportErrorCode =
    TransportErrorCode::new(VarInt::from_u32(0x3e77));

#[cfg(test)]
mod tests {
    use super::{
        APPLICATION_ABANDON_PATH, NO_CID_AVAILABLE_FOR_PATH, PATH_RESOURCE_LIMIT_REACHED,
        PATH_UNSTABLE_OR_POOR,
    };
    use sakuya_var_int::VarInt;

    #[test]
    fn error_code_values() {
        assert_eq!(APPLICATION_ABANDON_PATH.get(), VarInt::from(0x3eu8));
        assert_eq!(PATH_RESOURCE_LIMIT_REACHED.get(), VarInt::from(0x3e75u16));
        assert_eq!(PATH_UNSTABLE_OR_POOR.get(), VarInt::from(0x3e76u16));
        assert_eq!(NO_CID_AVAILABLE_FOR_PATH.get(), VarInt::from(0x3e77u16));
    }
}
