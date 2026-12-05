//! The call that migrates a client to its server's preferred address (RFC
//! 9000 §9.6).
//!
//! The client's logical path runs this call once its handshake is
//! confirmed (§9.6.1). If the
//! server's transport parameters of this connection have a
//! `preferred_address` and this side's connection ID is not zero-length,
//! it asks the migration policy which address to go to
//! ([`choose_preferred_address`](super::migration::MigrationPolicy::choose_preferred_address)),
//! and takes a link to it with the client's
//! [`LinkConnector`](super::link_connector::LinkConnector), beside the link
//! of the active link path, awaiting it in the call:
//!
//! - With the link, it asks for a `Candidate` link path over it, unless the
//!   connection is closing or the logical path has one there already. The
//!   candidate challenges the address as soon as it is built and only
//!   probes (§9.6.2, §21.5.3), with a connection ID of the server's never
//!   used before, which the preferred address's own, numbered 1, is
//!   (§9.6.1, §9.5). The switch to it waits for its validation, with a new
//!   recovery layer, as the server's address changes: once it is validated
//!   the client sends there and the former active link path settles; when
//!   validation fails the candidate ends and the client stays on the
//!   original address (MUST). The server's `disable_active_migration` does
//!   not stop it (§9).
//! - Without, the reason goes to the connection's events
//!   ([`preferred_address_connect_failed`](super::events::ConnectionEvents::preferred_address_connect_failed))
//!   and the policy is asked again, the address among those that failed;
//!   no address is tried twice.
//!
//! The call does nothing else, and ends once it asked for the candidate or
//! the policy chose no address.

pub(super) mod driver;

/// The kind of the call that migrates a client to its server's preferred
/// address. It subscribes to the handshake confirmed, which it waits for;
/// a server's is not needed.
#[derive(Debug)]
pub struct PreferredAddressMigratingKind;
