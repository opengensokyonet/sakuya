//! Client migration to a server's preferred address.
//!
//! The client chooses among the addresses advertised on this connection
//! and asks for a link. The connection validates the chosen address before
//! switching to it.
//!
//! Poll [`migrate_to_preferred_address`] alongside the client driver for
//! the default search, which skips loopback addresses, or
//! [`migrate_to_preferred_address_with`] to choose the next address
//! yourself. [`MigrationStatus::Submitted`] gives the
//! caller a probe to observe while the connection validates the path.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use core::{fmt, future::poll_fn, net::SocketAddr, pin::pin, task::Poll};

use sakuya_connection::v1::preferred_address::{
    ClientMigration, offered_addresses, wait_for_handshake_confirmation,
};
use sakuya_link::Link;

use nitori_hetero::sum::Sum;
use sakuya_wire_v1::transport_parameters::preferred_address::PreferredAddressFamilies;

/// The advertised addresses and earlier attempts during this search.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PreferredAddressContext<'a> {
    /// The addresses of the server's preferred address: of one family or of
    /// both.
    pub offered: &'a PreferredAddressFamilies,
    /// The addresses chosen before, to which no link could be taken.
    pub failed: &'a [SocketAddr],
}

impl<'a> PreferredAddressContext<'a> {
    /// The addresses offered on this connection and the earlier choices
    /// for which the caller could not obtain a link.
    pub fn new(offered: &'a PreferredAddressFamilies, failed: &'a [SocketAddr]) -> Self {
        Self { offered, failed }
    }

    /// Remaining choices in transport parameter order, IPv4 before IPv6.
    pub fn untried(&self) -> impl Iterator<Item = SocketAddr> {
        offered_addresses(*self.offered).filter(|address| !self.failed.contains(address))
    }
}

// The active peer determines which transport can reach the address. Two
// bindings can have the very same peer type in different alternatives.
fn connect_beside<P: Sum + 'static, F>(
    active_peer: &P,
    address: SocketAddr,
    connect: impl FnOnce(P) -> Option<F>,
) -> Option<F> {
    let peer = active_peer.try_inject_same_alternative(address).ok()?;
    connect(peer)
}

/// A choice that yielded no link. An immediate refusal has no error.
#[derive(Debug, PartialEq, Eq)]
pub struct Unavailable<E> {
    /// The address the policy selected.
    pub address: SocketAddr,
    /// The transport's failure, if it attempted the connection.
    pub error: Option<E>,
}

/// How the external search finished.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationStatus<P> {
    /// No preferred address was advertised on this connection.
    NotOffered,
    /// No untried address was selected.
    NoSelection,
    /// The connection closed, the active link changed, or the connection
    /// could no longer accept this submission.
    Stopped,
    /// The connection accepted a candidate. Validation and switching are
    /// still up to the connection.
    Submitted {
        /// The chosen address.
        address: SocketAddr,
        /// The record for this submission, also available to other observers.
        probe: P,
    },
}

/// Result of the search, including refusals and errors even when a later
/// address succeeded.
#[derive(Debug, PartialEq, Eq)]
pub struct MigrationOutcome<E, P> {
    /// How the search ended.
    pub status: MigrationStatus<P>,
    /// Addresses for which no link was obtained, in attempted order.
    pub unavailable: Vec<Unavailable<E>>,
}

impl<E, P> MigrationOutcome<E, P> {
    fn new(status: MigrationStatus<P>) -> Self {
        Self {
            status,
            unavailable: Vec::new(),
        }
    }
}

/// Wait for confirmation, then try IPv4 before IPv6. Poll alongside the
/// connection driver. Dropping the future cancels any outstanding connect.
/// Already submitted validation belongs to the connection.
///
/// Loopback addresses are skipped: a server could otherwise direct the
/// client's packets to a service on the client's host (RFC 9000 §21.5.6).
/// So are unspecified addresses, which name no destination and which some
/// systems take for the host itself. To migrate to one, choose it with
/// [`migrate_to_preferred_address_with`].
pub async fn migrate_to_preferred_address<H: ClientMigration>(
    connection: H,
) -> Result<MigrationOutcome<<H::Link as Link>::ConnectBesideError, H::Probe>, H::Error>
where
    H::Link: Link<Peer: Sum + 'static, ConnectBesideError: fmt::Display>,
{
    migrate_to_preferred_address_with(connection, first_beyond_this_host).await
}

/// The first untried address that is neither a loopback nor an unspecified
/// address, also not as an IPv4-mapped IPv6 address.
fn first_beyond_this_host(cx: &PreferredAddressContext<'_>) -> Option<SocketAddr> {
    cx.untried().find(|address| {
        let ip = address.ip().to_canonical();
        !ip.is_loopback() && !ip.is_unspecified()
    })
}

/// Select from the advertised addresses with the host's own callback.
/// An unadvertised or repeated choice stops the
/// search. A refusal or transport error gives the selector another turn.
/// Only transport errors are reported to the connection's event sink.
pub async fn migrate_to_preferred_address_with<H: ClientMigration>(
    mut connection: H,
    choose: impl FnMut(&PreferredAddressContext<'_>) -> Option<SocketAddr>,
) -> Result<MigrationOutcome<<H::Link as Link>::ConnectBesideError, H::Probe>, H::Error>
where
    H::Link: Link<Peer: Sum + 'static, ConnectBesideError: fmt::Display>,
{
    if !wait_for_handshake_confirmation(&mut connection).await? {
        return Ok(MigrationOutcome::new(MigrationStatus::Stopped));
    }
    let Some(offered) = connection.peer_preferred_address()? else {
        return Ok(MigrationOutcome::new(MigrationStatus::NotOffered));
    };
    let Some(active) = connection.with_initial_link(|link| link.id().clone())? else {
        return Ok(MigrationOutcome::new(MigrationStatus::Stopped));
    };
    search(offered, choose, async |address| {
        if !connection.can_probe_preferred_address(&active)? {
            return Ok(Attempt::Stopped);
        }
        let Some(connect) = connection
            .with_initial_link(|link| {
                if link.id() != &active {
                    return None;
                }
                Some(connect_beside(&link.id().peer, address, |peer| {
                    link.connect_beside(peer)
                }))
            })?
            .flatten()
        else {
            return Ok(Attempt::Stopped);
        };
        let Some(connect) = connect else {
            return Ok(Attempt::Unavailable(None));
        };

        // Subscribe before checking. While the transport is pending no
        // branch of the tree remains borrowed.
        let result = while_current(connect, async {
            loop {
                let changed = connection.migration_changed()?;
                if !connection.can_probe_preferred_address(&active)? {
                    return Ok::<(), H::Error>(());
                }
                changed.await;
            }
        })
        .await?;
        match result {
            None => Ok(Attempt::Stopped),
            Some(Ok(link)) => {
                if let Some(probe) =
                    connection.probe_preferred_address_if_current(Some(&active), link)?
                {
                    Ok(Attempt::Submitted(probe))
                } else {
                    Ok(Attempt::Stopped)
                }
            }
            Some(Err(error)) => {
                connection.preferred_address_connect_failed(&active, address, &error)?;
                Ok(Attempt::Unavailable(Some(error)))
            }
        }
    })
    .await
}

// Check for invalidation before polling a link even when both just woke.
async fn while_current<T, E>(
    connect: impl Future<Output = T>,
    stop: impl Future<Output = Result<(), E>>,
) -> Result<Option<T>, E> {
    let mut connect = pin!(connect);
    let mut stop = pin!(stop);
    poll_fn(|cx| {
        if let Poll::Ready(result) = stop.as_mut().poll(cx) {
            return Poll::Ready(result.map(|()| None));
        }
        connect.as_mut().poll(cx).map(|value| Ok(Some(value)))
    })
    .await
}

enum Attempt<E, P> {
    Submitted(P),
    Stopped,
    Unavailable(Option<E>),
}

async fn search<E, A, P>(
    offered: PreferredAddressFamilies,
    mut choose: impl FnMut(&PreferredAddressContext<'_>) -> Option<SocketAddr>,
    mut attempt: impl AsyncFnMut(SocketAddr) -> Result<Attempt<E, P>, A>,
) -> Result<MigrationOutcome<E, P>, A> {
    let mut outcome = MigrationOutcome::new(MigrationStatus::NoSelection);
    let mut failed = Vec::new();
    loop {
        let cx = PreferredAddressContext::new(&offered, &failed);
        let Some(address) = choose(&cx).filter(|chosen| cx.untried().any(|a| a == *chosen)) else {
            break;
        };
        match attempt(address).await? {
            Attempt::Submitted(probe) => {
                outcome.status = MigrationStatus::Submitted { address, probe };
                break;
            }
            Attempt::Stopped => {
                outcome.status = MigrationStatus::Stopped;
                break;
            }
            Attempt::Unavailable(error) => {
                failed.push(address);
                outcome.unavailable.push(Unavailable { address, error });
            }
        }
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests;
