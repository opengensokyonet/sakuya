//! Compatible Version Negotiation for QUIC ([RFC 9368]) as a parallel root
//! protocol part for `sakuya_connection`.
//!
//! [`Part<VS>`] replaces [`sakuya_connection::v1::Part`] at the front of a
//! composition when compatible version negotiation is enabled. The type system
//! rejects placing [`Part<VS>`] after another base or extension part:
//!
//! A valid list starting with [`Part<OnlyV1>`] satisfies [`ProtocolList`](sakuya_connection::protocol::ProtocolList):
//!
//! ```
//! use sakuya_connection::protocol::{Protocol, ProtocolList, ProtocolStep};
//! use sakuya_connection_version_negotiation::{OnlyV1, Part};
//! use sakuya_wire::parts::List;
//!
//! struct CustomExt;
//! impl<Prev: Protocol> ProtocolStep<Prev> for CustomExt {
//!     type Output = Prev;
//! }
//!
//! fn requires_protocol_list<L: ProtocolList>() {}
//! requires_protocol_list::<List![Part<OnlyV1>]>();
//! requires_protocol_list::<List![Part<OnlyV1>, CustomExt]>();
//! ```
//!
//! Listing [`sakuya_connection::v1::Part`] before [`Part<OnlyV1>`] fails at
//! compile time:
//!
//! ```compile_fail,E0277
//! use sakuya_connection::{protocol::ProtocolList, v1};
//! use sakuya_connection_version_negotiation::{OnlyV1, Part};
//! use sakuya_wire::parts::List;
//!
//! fn requires_protocol_list<L: ProtocolList>() {}
//! requires_protocol_list::<List![v1::Part, Part<OnlyV1>]>();
//! ```
//!
//! Listing [`sakuya_connection::v1::Part`] after [`Part<OnlyV1>`] fails at
//! compile time:
//!
//! ```compile_fail,E0277
//! use sakuya_connection::{protocol::ProtocolList, v1};
//! use sakuya_connection_version_negotiation::{OnlyV1, Part};
//! use sakuya_wire::parts::List;
//!
//! fn requires_protocol_list<L: ProtocolList>() {}
//! requires_protocol_list::<List![Part<OnlyV1>, v1::Part]>();
//! ```
//!
//! Placing an extension before [`Part<OnlyV1>`] fails at compile time:
//!
//! ```compile_fail,E0277
//! use sakuya_connection::protocol::{Protocol, ProtocolList, ProtocolStep};
//! use sakuya_connection_version_negotiation::{OnlyV1, Part};
//! use sakuya_wire::parts::List;
//!
//! struct CustomExt;
//! impl<Prev: Protocol> ProtocolStep<Prev> for CustomExt {
//!     type Output = Prev;
//! }
//!
//! fn requires_protocol_list<L: ProtocolList>() {}
//! requires_protocol_list::<List![CustomExt, Part<OnlyV1>]>();
//! ```
//!
//! [RFC 9368]: https://www.rfc-editor.org/rfc/rfc9368.html

#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate self as sakuya_connection_version_negotiation;

mod handshake;
pub mod initial_keys;
pub mod part;
#[cfg(feature = "qlog")]
pub mod qlog;
pub mod suite;

pub use initial_keys::NegotiatedInitialKeys;
pub use part::{
    Part, TwoSlotErrorPrepend, VnConnectionArgs, VnConnectionStart, VnNegotiationArgs, VnProtocol,
    VnVersionSpec,
};
pub use suite::{
    FullyDeployedVersions, FullyDeployedVersionsError, OnlyV1, OnlyV1ClientArgs, OnlyV1ServerArgs,
    ServerNegotiation, SuiteVersionMissingError, VersionNegotiationError, VersionSuite,
    check_available_versions,
};
