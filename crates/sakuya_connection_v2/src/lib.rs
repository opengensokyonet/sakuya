//! QUIC version 2 ([RFC 9369]) and Compatible Version Negotiation ([RFC 9368])
//! suites for `sakuya_connection`.
//!
//! Provides two [`VersionSuite`](sakuya_connection_version_negotiation::VersionSuite)
//! implementations for use with [`sakuya_connection_version_negotiation::Part`]:
//! - [`OnlyV2`] (convenience part alias [`OnlyV2Part`]): strict QUIC v2-only
//!   connections.
//! - [`CompatibleV1V2`] (convenience part alias [`CompatibleV1V2Part`]):
//!   compatible negotiation between QUIC v1 and QUIC v2.
//!
//! Both [`OnlyV2Part`] / [`CompatibleV1V2Part`] and the generic form
//! `sakuya_connection_version_negotiation::Part<OnlyV2>` /
//! `sakuya_connection_version_negotiation::Part<CompatibleV1V2>` can be passed
//! directly to `sakuya_connection::composition!`.
//!
//! [RFC 9368]: https://www.rfc-editor.org/rfc/rfc9368.html
//! [RFC 9369]: https://www.rfc-editor.org/rfc/rfc9369.html

pub mod compatible;
pub mod only_v2;

#[doc(hidden)]
pub use sakuya_connection_version_negotiation::Part as __vn_part;

pub use compatible::{
    CompatibleV1V2, CompatibleV1V2ArgsError, CompatibleV1V2ClientArgs, CompatibleV1V2ServerArgs,
    select_server_compatible_version, select_vn_version, validate_compatible_client,
};
pub use only_v2::{OnlyV2, OnlyV2ClientArgs, OnlyV2ServerArgs};

/// Convenience root part alias for [`OnlyV2`].
pub type OnlyV2Part = sakuya_connection_version_negotiation::Part<OnlyV2>;

/// What `sakuya_connection::composition!` expands for [`OnlyV2Part`].
#[doc(hidden)]
#[macro_export]
macro_rules! __only_v2_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $crate::__vn_part! {
            [$crate::OnlyV2] [$($next)+] [$($state)*]
        }
    };
}

/// What `sakuya_connection::composition!` writes for [`OnlyV2Part`].
#[doc(hidden)]
pub use crate::__only_v2_part_entry as OnlyV2Part;

/// Convenience root part alias for [`CompatibleV1V2`].
pub type CompatibleV1V2Part = sakuya_connection_version_negotiation::Part<CompatibleV1V2>;

/// What `sakuya_connection::composition!` expands for [`CompatibleV1V2Part`].
#[doc(hidden)]
#[macro_export]
macro_rules! __compatible_v1_v2_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $crate::__vn_part! {
            [$crate::CompatibleV1V2] [$($next)+] [$($state)*]
        }
    };
}

/// What `sakuya_connection::composition!` writes for [`CompatibleV1V2Part`].
#[doc(hidden)]
pub use crate::__compatible_v1_v2_part_entry as CompatibleV1V2Part;

#[cfg(feature = "qlog")]
/// Convenience qlog part alias for [`OnlyV2`].
pub type OnlyV2QlogPart = sakuya_connection_version_negotiation::qlog::Part<OnlyV2>;

#[cfg(feature = "qlog")]
/// Convenience qlog part alias for [`CompatibleV1V2`].
pub type CompatibleV1V2QlogPart = sakuya_connection_version_negotiation::qlog::Part<CompatibleV1V2>;
