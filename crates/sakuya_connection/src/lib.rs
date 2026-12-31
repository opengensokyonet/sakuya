//! QUIC connections for sakuya.
//!
//! Starting a connection returns [`v1::handshake::Started`]. Put its
//! [connection](connection_driver::Connection) in the chosen storage,
//! claim the [driver](connection_driver::ConnectionDriver) once, then
//! construct any application handles. Poll the driver alongside the
//! handshake. The host can run a handshake function of kasen on
//! `sakuya_connection_handshake::connection_io` or drive [`v1::handshake`]
//! directly.
//! The client handshake owner must keep reading post-handshake messages
//! while the connection is open.
//!
//! The nitori driver runs the connection, link entry, logical path, link
//! path, established, and recovery nodes. The host declares its choices
//! and protocol parts with [`composition!`](crate::composition!).
//!
//! QUIC version 1 is the part [`v1::Part`]. Its shares hold the keys of each
//! encryption level, the transport parameters, the entries of the logical
//! links and the roles of the link paths, and its modules hold the
//! QUIC side of the handshake, packet reception and transmission for
//! version 1, loss detection and recovery through `sakuya_recovery_v1`
//! ([`v1::loss_detection`], [`v1::recovery`]), the streams ([`v1::streams`]),
//! connection ID management ([`v1::connection_ids`]), key updates
//! ([`v1::key_update`]), address tokens ([`v1::address_token`]), Retry and
//! Version Negotiation handling ([`v1::retry`], [`v1::version_negotiation`]),
//! stateless reset detection ([`v1::stateless_reset`]), the idle timeout
//! ([`v1::idle`]) and the closing of the connection ([`v1::close`]). Its
//! calls receive datagrams on logical paths and send them on link paths.
//! A client may run `sakuya_connection_migration` to select a preferred
//! address or submit its own link through [`v1::preferred_address`].
//!
//! The application can wait for the handshake result, request closure and
//! read the close reason through a [connection handle](v1::application_handles).
//! When the composition specifies the stream implementation, the established
//! layer's handle opens and accepts streams with asynchronous readers and
//! writers over `nitori_io`.
//!
//! To choose a stream set or DATAGRAM queues during the handshake, use
//! [`v1::continuation`]. The owner chooses each implementation before
//! the driver can process frames that need it. The first such frame or
//! application operation builds the component. The connection handle,
//! queued input, outstanding sends and timers survive the handoff.
//!
//! The host may choose a receiver of the connection's events, for qlog or
//! for tests ([`v1::events`]): packets sent, received, dropped and declared
//! lost, recovery metrics, transport parameters, the version and ALPN, the
//! connection's states, its keys and its close, and, from the application's
//! threads, the states of streams' parts, the stream data moved between the
//! application and the connection, and the events of the parts, such as the
//! datagrams of DATAGRAM moved and dropped for full queues. By default
//! nothing receives them, and the places that would give them compile to
//! nothing.
//!
//! Each extension of version 1 that sakuya implements has a package of its
//! own for this layer, which adds a part to the composition:
//! `sakuya_connection_datagram` for the DATAGRAM frame of RFC 9221, and
//! `sakuya_connection_reset_stream_at` for the reliable stream reset.
#![feature(
    allow_internal_unstable,
    associated_type_defaults,
    current_thread_id,
    impl_trait_in_assoc_type,
    min_specialization,
    iter_array_chunks
)]
#![expect(
    internal_features,
    reason = "`composition!` writes opaque associated types for crates that do not enable them"
)]
#![warn(missing_docs)]

extern crate alloc;

/// Authority proof token for mutating core connection state, queuing core
/// requests, waking priorities, and firing core immediate reactions from
/// outside the connection tree via [`Lend`](nitori_driver::driver::Lend).
///
/// Only `sakuya_connection` can construct a `SakuyaAuth` value. External
/// crates cannot forge it (nor does it implement `Default`):
///
/// ```compile_fail,E0423
/// use sakuya_connection::SakuyaAuth;
///
/// let _forged = SakuyaAuth(());
/// ```
///
/// A public capability cannot be asked to hand out its private proof.
///
/// ```compile_fail,E0061
/// use nitori_driver::driver::AuthorizedCapability;
/// use sakuya_connection::v1::application_handles::atomic_caps::NotifySendIntentsCap;
/// let _ = NotifySendIntentsCap::proof();
/// ```
#[derive(Clone, Copy, Debug)]
pub struct SakuyaAuth(());

pub(crate) const SAKUYA_AUTH: SakuyaAuth = SakuyaAuth(());

/// Declares an item that the tests of other packages use: public with the
/// feature `test-util`, and this crate's own otherwise. The item is written
/// with `pub`.
macro_rules! test_util_pub {
    ($(#[$attribute:meta])* pub $($item:tt)*) => {
        $(#[$attribute])*
        #[cfg(feature = "test-util")]
        pub $($item)*
        $(#[$attribute])*
        #[cfg(not(feature = "test-util"))]
        pub(crate) $($item)*
    };
}

pub mod clock;

pub mod component_event;
pub mod composition;
pub mod connection_driver;
pub mod connection_id;
pub mod dispatch;

pub mod error;
pub mod feedback;
pub mod frame_source;
pub mod kind;
pub mod layer;

pub mod part;
pub mod prelude;
pub mod protocol;

pub mod role;
pub mod send_strategy;
pub mod share;
pub mod shared;
pub mod start;

pub mod v1;
mod waker_identity;
pub mod write;
