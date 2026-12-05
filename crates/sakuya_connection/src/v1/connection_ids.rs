//! The connection IDs of a logical path, what issues this side's and what
//! registers the reset tokens of the peer's.
//!
//! Each logical path keeps its [`ConnectionIds`]: this side's connection
//! ID, which the long headers it sends carry as their Source Connection ID,
//! as the connection node keeps it ([`FirstLocalConnectionId`]); the
//! destination connection ID strategy, made from the configuration the
//! connection node keeps ([`DestinationConnectionIdConfig`]) with the
//! `active_connection_id_limit` this side sends; and the local connection
//! ID strategy, made with the first local connection ID and its
//! registration, which it takes from the connection node's
//! [`LocalConnectionIdIssuer`]. The issuer there is lent to the local
//! strategy's events: once the peer's transport parameters are known, with
//! the peer's `active_connection_id_limit`, and before that, for a client
//! that sends 0-RTT, with the remembered one; when the server rejected
//! that 0-RTT, with this connection's, which may be smaller; once the
//! handshake is
//! confirmed; when a RETIRE_CONNECTION_ID frame arrives; and when its
//! deadline comes. A client's strategy starts
//! with the Destination Connection ID the client chose. The strategy learns
//! the connection ID the peer chose for the handshake once: the Source
//! Connection ID of the first Initial packet that opens from the peer (RFC
//! 9000 §7.2), whether a server's first flight was read before the
//! connection was made or by the receiving call. The connection node keeps
//! it too ([`PeerHandshakeConnectionId`]), with the client's first
//! Destination Connection IDs ([`InitialDestinationConnectionIds`]): the
//! handshake checks the peer's transport parameters against them (§7.3).
//!
//! The connection node keeps the [`ConnectionResetTokenRegistry`]. Each
//! link path makes its [`LinkPathResetTokenRegistrar`] from it when it is
//! built, for its link's peer and its logical path's
//! [`StatelessResetSignal`], and tells the strategy when it is added and
//! when it ends.

pub(super) mod driver;
pub(super) mod local_driver;
#[doc(hidden)]
pub mod receive_driver;
pub(super) mod reset_token_driver;
pub(super) mod timer;

use crate::v1::state_choices::StateMakerChoices;
use core::fmt;
use std::sync::Arc;

use bytes::Bytes;

use sakuya_wire_v1::connection_id::{ConnectionId, NonEmptyCid, StatelessResetToken};
use sakuya_wire_v1::{
    role::Role,
    transport_parameters::{
        TransportParameterSlots, TransportParameters, preferred_address::PreferredAddress,
    },
};

use super::{
    Choices, Side, component_events::DestinationConnectionIdsChanged,
    parameters::LocalTransportParameters, stateless_reset::StatelessResetSignal,
};
use crate::v1::{DestinationConnectionIdsOf, LocalConnectionIdsOf};
use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    component_event::Happened,
    connection_id::{
        DestinationConnectionIdStrategy, NewConnectionId,
        local::{
            ConnectionIdIssuer, IssuedConnectionId, LocalConnectionIdStrategy,
            RetiredByPeerViolationError,
        },
        reset_token::{ResetTokenRegistrar, ResetTokenRegistry},
        violation::NewConnectionIdViolationError,
    },
};
use sakuya_link::Link;

/// The peer of a link of the choices `T`.
pub type PeerOf<T> = <<T as ConnectionChoices>::Link as Link>::Peer;

/// The registrar each link path of the choices `T` makes from the
/// connection's registry.
pub type ResetTokenRegistrarOf<T> =
    <<T as StateMakerChoices>::ResetTokenRegistry as ResetTokenRegistry<
        PeerOf<T>,
        Arc<StatelessResetSignal>,
    >>::Registrar;

/// What keeps a connection ID the issuer of the choices `T` issued
/// registered with routing, until it is dropped.
pub type LocalConnectionIdRegistrationOf<T> =
    <<T as StateMakerChoices>::ConnectionIdIssuer as ConnectionIdIssuer>::Registration;

/// The configuration the destination connection ID strategy of the
/// choices `T` is made from.
pub type DestinationConnectionIdConfigOf<T> =
    <DestinationConnectionIdsOf<T> as DestinationConnectionIdStrategy<
        LinkIdOf<T>,
        InstantOf<T>,
        ResetTokenRegistrarOf<T>,
    >>::Config;

// ---- the connection node ----

/// The configuration each logical path's destination connection ID
/// strategy is made from, kept in the connection node.
#[derive(Debug)]
pub struct DestinationConnectionIdConfig<C>(C);

/// The first of this side's connection IDs, as the connection was made
/// with it, kept in the connection node: the Source Connection ID of the
/// long headers this side sends, and the transport parameters' Initial
/// Source Connection ID (RFC 9000 §7.3).
///
/// A connection that chose a zero-length connection ID for this side has
/// no stateless reset token for it (RFC 9000 §5.1, §10.3); any other has
/// the one it was issued with, which a server sends as its
/// `stateless_reset_token` (§18.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, nitori_driver::id::Numbered)]
pub enum FirstLocalConnectionId {
    /// This side chose a zero-length connection ID.
    ZeroLength,
    /// A connection ID issued with its stateless reset token.
    Issued {
        /// The connection ID.
        id: NonEmptyCid,
        /// Its stateless reset token.
        reset_token: StatelessResetToken,
    },
}

impl FirstLocalConnectionId {
    /// The connection ID, of zero length when this side chose none.
    pub fn id(&self) -> ConnectionId {
        match self {
            Self::ZeroLength => ConnectionId::EMPTY,
            Self::Issued { id, .. } => id.get(),
        }
    }

    /// Its stateless reset token, if it has one.
    pub fn reset_token(&self) -> Option<StatelessResetToken> {
        match self {
            Self::ZeroLength => None,
            Self::Issued { reset_token, .. } => Some(*reset_token),
        }
    }
}

/// What issues this side's connection IDs after the first, `C`, kept in the
/// connection node and lent to the events of the local connection ID
/// strategy, with the registration of the first local connection ID with
/// routing until the first logical path's strategy takes it.
///
/// The connection is made with one ([`StateConnectionArgs::local_connection_id_issuer`](super::state_args::StateConnectionArgs::local_connection_id_issuer)),
/// which the connection node moves out of what it was made with.
///
/// A server whose configured transport parameters have a
/// `preferred_address` issues its connection ID, sequence number 1, as the
/// connection node is built (RFC 9000 §5.1.1): it and its stateless reset
/// token go into the parameter, and the first logical path's strategy takes
/// it with its registration. A connection that issues no other connection
/// ID, with a zero-length one or without the first one's registration,
/// sends no preferred address (§18.2); nor does a client, which never sends
/// one.
pub struct LocalConnectionIdIssuer<C: ConnectionIdIssuer> {
    /// `None` only in what the connection was made with, once the
    /// connection node moved it out.
    issuer: Option<C>,
    first_registration: Option<C::Registration>,
    /// The connection ID of the preferred address, until the first logical
    /// path's strategy takes it.
    preferred: Option<IssuedConnectionId<C::Registration>>,
}

impl<C: ConnectionIdIssuer> LocalConnectionIdIssuer<C> {
    /// `issuer`, with `first_registration`, the registration of the first
    /// local connection ID: `Some` when that connection ID is
    /// [`Issued`](FirstLocalConnectionId::Issued), and then the local
    /// connection ID strategy keeps it; `None` for a zero-length one, whose
    /// registration by its local end whoever made the connection keeps. A
    /// connection whose first local connection ID was issued and is made
    /// without its registration issues no other, as one with a zero-length
    /// connection ID; a registration given with a zero-length one is
    /// dropped.
    pub fn new(issuer: C, first_registration: Option<C::Registration>) -> Self {
        Self {
            issuer: Some(issuer),
            first_registration,
            preferred: None,
        }
    }

    /// Move the issuer and the registration out into a new value, leaving
    /// this one empty.
    fn moved(&mut self) -> Self {
        Self {
            issuer: self.issuer.take(),
            first_registration: self.first_registration.take(),
            preferred: self.preferred.take(),
        }
    }

    /// The issuer, to lend to an event of the local connection ID strategy.
    pub fn issuer_mut(&mut self) -> &mut C {
        // invariant: only what the connection was made with is left
        // without its issuer, once the connection node moved it out; the
        // connection node's keeps it
        self.issuer
            .as_mut()
            .expect("the connection node keeps its connection ID issuer")
    }

    /// The registration of the first local connection ID, the first time
    /// it is asked for; `None` afterwards.
    fn take_first_registration(&mut self) -> Option<C::Registration> {
        self.first_registration.take()
    }

    /// The connection ID of the preferred address, the first time it is
    /// asked for; `None` afterwards, and without one.
    fn take_preferred(&mut self) -> Option<IssuedConnectionId<C::Registration>> {
        self.preferred.take()
    }

    fn configure_preferred_address(
        &mut self,
        role: Role,
        first_local: FirstLocalConnectionId,
        slots: &mut TransportParameterSlots,
    ) {
        let mut parameters = TransportParameters::<Bytes>::new();
        parameters.known = *slots;
        let slot = parameters.slot_mut::<PreferredAddress, _>();
        let Some(preferred) = slot.as_mut() else {
            return;
        };
        if role == Role::Server
            && matches!(first_local, FirstLocalConnectionId::Issued { .. })
            && self.first_registration.is_some()
        {
            let issued = self.issuer_mut().issue();
            preferred.connection_id = issued.id;
            preferred.stateless_reset_token = issued.token;
            self.preferred = Some(issued);
        } else {
            *slot = None;
        }
        *slots = parameters.known;
    }
}

impl<C: ConnectionIdIssuer> fmt::Debug for LocalConnectionIdIssuer<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalConnectionIdIssuer")
            .field("first_registration", &self.first_registration.is_some())
            .field("preferred", &self.preferred.is_some())
            .finish_non_exhaustive()
    }
}

/// The Destination Connection IDs of the client's first Initial packets,
/// kept in the connection node: what the transport parameters state of
/// them is checked against, or made from (RFC 9000 §7.3). A server knows
/// them when the connection is made; a client learns the Retry's when it
/// goes on after one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, nitori_driver::id::Numbered)]
pub struct InitialDestinationConnectionIds {
    made_with: ConnectionId,
    before_retry: Option<ConnectionId>,
}

impl InitialDestinationConnectionIds {
    /// The one the connection was made with, which the Initial keys are
    /// derived from: the one a client chose, or the one a server found in
    /// the first datagrams.
    pub fn made_with(&self) -> ConnectionId {
        self.made_with
    }

    /// The client's first one: the one before a Retry, when the server
    /// sent one before the connection was made or the client went on after
    /// one; the one the connection was made with otherwise. It is the
    /// `original_destination_connection_id` a server sends.
    pub fn original(&self) -> ConnectionId {
        self.before_retry.unwrap_or(self.made_with)
    }

    /// The Source Connection ID of the Retry: the one a server sent before
    /// the connection was made, which is the one the connection was made
    /// with, or the one a client went on after. It is the
    /// `retry_source_connection_id` a server sends. `None` without a Retry.
    pub fn retry_source(&self) -> Option<ConnectionId> {
        self.before_retry.map(|_| self.made_with)
    }

    /// A client went on after a Retry whose Source Connection ID is
    /// `source`: its Initial keys are derived from it now, and its first
    /// one is the original (RFC 9000 §7.3).
    pub(super) fn retried(&mut self, source: ConnectionId) {
        self.before_retry = Some(self.made_with);
        self.made_with = source;
    }
}

/// The Source Connection ID of the first Initial packet opened from the
/// peer, kept in the connection node once it is: the connection ID the
/// peer chose for the handshake, which its `initial_source_connection_id`
/// must state (RFC 9000 §7.2, §7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, nitori_driver::id::Numbered)]
pub struct PeerHandshakeConnectionId(Option<ConnectionId>);

impl PeerHandshakeConnectionId {
    /// The connection ID, once an Initial packet from the peer opened.
    pub fn get(&self) -> Option<ConnectionId> {
        self.0
    }

    /// An Initial packet from the peer with the Source Connection ID `id`
    /// opened; only the first counts.
    pub(super) fn opened(&mut self, id: ConnectionId) {
        self.0.get_or_insert(id);
    }
}

/// What the connection holds to register the reset tokens of the peer's
/// connection IDs, kept in the connection node.
pub struct ConnectionResetTokenRegistry<R>(R);

impl<R> fmt::Debug for ConnectionResetTokenRegistry<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionResetTokenRegistry")
            .finish_non_exhaustive()
    }
}

// ---- the logical path ----

/// The connection IDs of a logical path: this side's, the destination
/// connection ID strategy `D` and the local connection ID strategy `Lo`,
/// with whether the destination strategy was told the peer's handshake
/// connection ID and the local strategy the peer's limit and the
/// confirmation.
pub struct ConnectionIds<D, Lo> {
    local: ConnectionId,
    destination: D,
    local_strategy: Lo,
    handshake_known: bool,
    peer_limit_told: PeerLimitTold,
    confirmation_told: bool,
}

/// Which `active_connection_id_limit` of the peer the local strategy was
/// told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PeerLimitTold {
    /// None: the strategy holds the protocol's minimum of 2.
    NotYet,
    /// The remembered one, which a client's 0-RTT keeps to (RFC 9000
    /// §7.4.1).
    Remembered,
    /// The one of this connection's handshake.
    Known,
}

impl<D, Lo> fmt::Debug for ConnectionIds<D, Lo> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionIds")
            .field("local", &self.local)
            .field("handshake_known", &self.handshake_known)
            .field("peer_limit_told", &self.peer_limit_told)
            .field("confirmation_told", &self.confirmation_told)
            .finish_non_exhaustive()
    }
}

impl<D, Lo> ConnectionIds<D, Lo> {
    /// This side's connection ID: the Source Connection ID of the long
    /// headers it sends.
    pub fn local(&self) -> ConnectionId {
        self.local
    }

    /// The destination connection ID strategy.
    pub fn destination(&self) -> &D {
        &self.destination
    }

    /// The destination connection ID strategy, to tell it of an event or to
    /// choose a datagram's connection ID with.
    pub fn destination_mut(&mut self) -> &mut D {
        &mut self.destination
    }

    /// The local connection ID strategy.
    pub fn local_strategy(&self) -> &Lo {
        &self.local_strategy
    }

    /// The local connection ID strategy, to tell it of an event or to
    /// write its NEW_CONNECTION_ID frames with.
    pub fn local_strategy_mut(&mut self) -> &mut Lo {
        &mut self.local_strategy
    }

    /// The peer chose `id` for the handshake; only the first time counts
    /// (RFC 9000 §7.2). What happened, when the destination strategy
    /// reports that this changed its queries.
    #[must_use = "what happened is to be published in the lend"]
    pub(super) fn handshake_connection_id<Id, I, R>(
        &mut self,
        id: ConnectionId,
    ) -> Option<Happened<DestinationConnectionIdsChanged>>
    where
        D: DestinationConnectionIdStrategy<Id, I, R>,
        R: ResetTokenRegistrar,
    {
        if self.handshake_known {
            return None;
        }
        self.handshake_known = true;
        self.destination
            .on_handshake_connection_id(id)
            .then(Happened::new)
    }
}

/// The connection IDs of a logical path of the choices `T`.
pub type ConnectionIdsOf<T> = ConnectionIds<DestinationConnectionIdsOf<T>, LocalConnectionIdsOf<T>>;

fn path_connection_ids<T: Choices>(
    mut destination: DestinationConnectionIdsOf<T>,
    first_local: FirstLocalConnectionId,
    issuer: &mut LocalConnectionIdIssuer<T::ConnectionIdIssuer>,
    made_with: ConnectionId,
) -> ConnectionIdsOf<T> {
    let first_issued = match (first_local, issuer.take_first_registration()) {
        (FirstLocalConnectionId::Issued { id, reset_token }, Some(registration)) => {
            Some(IssuedConnectionId {
                id,
                token: reset_token,
                registration,
            })
        }
        (FirstLocalConnectionId::Issued { .. }, None) | (FirstLocalConnectionId::ZeroLength, _) => {
            None
        }
    };
    let local_strategy = <LocalConnectionIdsOf<T> as LocalConnectionIdStrategy<
        LinkIdOf<T>,
        InstantOf<T>,
        LocalConnectionIdRegistrationOf<T>,
    >>::new(first_issued, issuer.take_preferred());
    if let Some(id) = <T::Side as Side>::initial_destination_connection_id(made_with) {
        DestinationConnectionIdStrategy::<LinkIdOf<T>, InstantOf<T>, ResetTokenRegistrarOf<T>>::on_handshake_connection_id(
            &mut destination,
            id,
        );
    }
    ConnectionIds {
        local: first_local.id(),
        destination,
        local_strategy,
        handshake_known: false,
        peer_limit_told: PeerLimitTold::NotYet,
        confirmation_told: false,
    }
}

fn path_handshake_connection_id<T: Choices>(
    ids: &mut ConnectionIdsOf<T>,
    peer: &mut PeerHandshakeConnectionId,
    id: ConnectionId,
) {
    peer.opened(id);
    // The logical path is still being built. Other components see its IDs
    // once the node starts.
    drop(ids.handshake_connection_id::<LinkIdOf<T>, InstantOf<T>, ResetTokenRegistrarOf<T>>(id));
}

// ---- the strategies' events that retire and issue connection IDs ----

// ---- the link path ----

/// The registrar of a link path's reset tokens: for its link's peer, and
/// for resets of its logical path.
pub struct LinkPathResetTokenRegistrar<R> {
    registrar: R,
    peer_switched_local_id: bool,
}

impl<R> fmt::Debug for LinkPathResetTokenRegistrar<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkPathResetTokenRegistrar")
            .finish_non_exhaustive()
    }
}

impl<R> LinkPathResetTokenRegistrar<R> {
    /// The registrar, to lend to the destination connection ID strategy.
    pub fn registrar_mut(&mut self) -> &mut R {
        &mut self.registrar
    }
}

/// The connection ID of this side's that the peer last sent to on a link
/// path; `None` before the link path processed a packet, and always on a
/// connection whose connection IDs are zero-length, between which the peer
/// never switches.
///
/// The logical path's receiving call compares each processed packet's
/// Destination Connection ID with it, and with the active link path's for a
/// new link path's first packet: a change goes to the local connection ID
/// strategy ([`LocalConnectionIdStrategy::on_used_by_peer`]) and tells the
/// migration policy whether the peer switched (RFC 9000 §9.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LocalConnectionIdUsedByPeer(Option<ConnectionId>);

impl LocalConnectionIdUsedByPeer {
    /// The connection ID, once the peer sent to one on the link path.
    pub fn get(&self) -> Option<ConnectionId> {
        self.0
    }

    /// The peer sent to `id` on the link path.
    pub(super) fn set(&mut self, id: ConnectionId) {
        self.0 = Some(id);
    }
}
