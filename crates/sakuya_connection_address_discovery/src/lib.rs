//! Address discovery (OBSERVED_ADDRESS) as a part of a connection, as
//! specified by the Internet-Draft [draft-ietf-quic-address-discovery-01];
//! the draft is not an RFC and may still change.
//!
//! An endpoint learns from its peer which address the peer sees its packets
//! come from, such as the address a NAT gives it.
//!
//! - **Transport parameter.** The part sends `address_discovery` (§3) as it
//!   is configured ([`AddressDiscoveryConnectionArgs`]), or nothing when the
//!   connection takes no part. A server that resumes a connection sends what
//!   is configured now, and accepts 0-RTT only while that keeps the value a
//!   ticket remembers. A client whose 0-RTT was accepted with another value
//!   closes the connection with PROTOCOL_VIOLATION
//!   ([`ConnectionError::ZeroRttParameterChanged`]).
//! - **Reporting.** An endpoint that provides observations to a peer that
//!   wants them reports the peer's address once on each link path: the one
//!   the handshake used, once the peer's parameters are known, and each later
//!   one, a candidate being validated among them. A peer seen at a new
//!   address is on a new link path. A report travels only on the link path it
//!   is about, and one that is lost is sent again there. When a logical path
//!   stays on, or goes back to, a link path whose report is not its newest,
//!   the address is reported again, so that the newest report the peer has of
//!   the logical path is about the link path in use. This holds for the link
//!   in use only: on a link that is just being probed, somebody who sends
//!   datagrams on from another address can leave an endpoint with that
//!   address until the link is used or ends.
//! - **Receiving.** The connection keeps the newest report of each link
//!   ([`WatchObservedAddresses`]) until the link ends. An endpoint that
//!   follows its peer to a new link may have none from then on: the peer sees
//!   the endpoint where it was, and does not report again. An
//!   OBSERVED_ADDRESS frame that arrives when this side did not ask for
//!   observations closes the connection with PROTOCOL_VIOLATION
//!   ([`ConnectionError::NotRequested`]).
//!
//! The peer of a link gives the address to report through
//! [`PeerSocketAddress`]; a peer without one is reported nothing.
//!
//! [draft-ietf-quic-address-discovery-01]: https://www.ietf.org/archive/id/draft-ietf-quic-address-discovery-01.html
#![feature(impl_trait_in_assoc_type)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;
extern crate self as sakuya_connection_address_discovery;

mod application;
mod driver_part;
mod driver_state;
mod error;
mod feedback;
mod link_paths;
mod observations;
mod part;
mod peer_address;
mod reactions;
mod receiving;
mod sending;

pub use application::{
    AddressDiscoveryAccess, ObservedAddress, ObservedAddressesWatch, ReadObservedAddresses,
    WatchObservedAddresses,
};
pub use error::ConnectionError;
pub use part::{AddressDiscoveryAuth, AddressDiscoveryConnectionArgs, Part};
pub use peer_address::PeerSocketAddress;
pub use sending::{ObservedAddressFrames, ObservedAddressIntent, ObservedAddressSummary};

#[doc(hidden)]
pub use crate::__address_discovery_part_entry as Part;

/// Declarations used by compositions that include address discovery.
#[doc(hidden)]
pub mod driver_declarations {
    #[nitori_driver::reexport_declarations(part)]
    pub use crate::driver_part::AddressDiscoveryDriverPart;
    #[nitori_driver::reexport_declarations(Build, Component)]
    pub use crate::driver_state::AddressDiscoveryStateOf;
    #[nitori_driver::reexport_declarations(Capability)]
    pub use crate::feedback::RetainedReports;
    #[nitori_driver::reexport_declarations(Contribute)]
    pub use crate::feedback::ReturnReports;
    pub use crate::reactions::ReportsPending;
    #[nitori_driver::reexport_declarations(Reaction)]
    pub use crate::reactions::{
        AttachReleaseQueues, FollowActiveLinkPath, ForgetLink, ForgetLinkPath,
        LearnPeerParticipation, NoteLinkPath, RepeatWithChallenge, WakeWatchesOnClose,
    };
    #[nitori_driver::reexport_declarations(Contribute)]
    pub use crate::receiving::ReceiveObservedAddress;
    #[nitori_driver::reexport_declarations(Contribute)]
    pub use crate::sending::{GatherReports, WriteReports};
    pub use sakuya_connection::v1::parameters::UseConfiguredParameters;
}
