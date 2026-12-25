//! The connection IDs the peer issued and this side sends with: the
//! destination connection ID strategy ([RFC 9000 §5.1]).
//!
//! A [`DestinationConnectionIdStrategy`] decides, for a link path, which of
//! the peer's connection IDs this side is willing to send with at this
//! moment: the order of its offer is its preference, and what it leaves out
//! it is not willing to use there. An offer is the list of this moment and
//! holds for one datagram only, because one datagram carries one
//! destination connection ID ([RFC 9000 §12.2]); asking does not change the
//! strategy. The sending call picks the first offered connection ID that
//! fits what the datagram leads with ([`DatagramConnectionId::choose_first`](datagram::DatagramConnectionId::choose_first)),
//! which only reads the strategy. It passes over the only connection ID,
//! unless zero-length, that the strategy offers for the active link path
//! when it sends over another link path of the logical path: the active one
//! would be left without any. A strategy that offers one connection ID for
//! both, as [RFC 9000 §9.5] permits after a change of the peer's address
//! alone, has the other link path send only once it offers a second one,
//! unless it says that this one is bound there already
//! ([`DestinationConnectionIdStrategy::is_bound`]).
//! Once the datagram is sealed with content, the sending call gives the
//! choice back with the datagram's size
//! ([`DatagramConnectionId::used`](datagram::DatagramConnectionId::used)),
//! which tells the strategy of the use ([`DestinationConnectionIdStrategy::on_used`]).
//! Every offered connection ID carries its sequence number, which the
//! protocol keeps unique ([RFC 9000 §5.1.1]); retirement, Retire Prior To
//! and reset tokens are all keyed by it.
//!
//! The protocol's requirements on the peer's connection IDs are the
//! contract of every strategy, not something the sending call enforces
//! around it:
//!
//! - After a NEW_CONNECTION_ID frame is processed, more active connection IDs
//!   than this side's `active_connection_id_limit` is a
//!   CONNECTION_ID_LIMIT_ERROR ([RFC 9000 §5.1.1]).
//! - When Retire Prior To increases, the connection IDs below it stop being
//!   used and are retired before the new connection ID is added; none is
//!   forgotten without being retired ([RFC 9000 §5.1.2]).
//! - A connection ID used on another network path is never offered for a
//!   link path, except as [RFC 9000 §9.5] permits after a change of the
//!   peer's address alone; a connection ID that is to stop being used
//!   leaves every offer at once. A packet carrying a RETIRE_CONNECTION_ID
//!   frame therefore never uses the connection ID it retires
//!   ([RFC 9000 §19.16]).
//! - A connection ID's stateless reset token is registered for detection
//!   only once the connection ID was used, and the registration is dropped
//!   when the connection ID is retired or the link path is removed,
//!   whichever comes first ([RFC 9000 §10.3.1]).
//! - A connection ID retired has its frame waiting to be sent, and waiting
//!   again with the same sequence number when that frame is declared lost
//!   before the retirement is acknowledged ([RFC 9000 §13.3]); once
//!   acknowledged, the retirement no longer waits.
//!
//! [`ResetTokenRegistrar`] is the capability that registers a token; the
//! sending call lends it to [`DestinationConnectionIdStrategy::on_used`].
//! [`PeerGroupedResetTokenRegistrar`](reset_token::PeerGroupedResetTokenRegistrar)
//! registers with routing's
//! [`StatelessResetTokens`](sakuya_datagram_routing_v1::route::reset::StatelessResetTokens).
//!
//! [`SequenceMapDestinationConnectionIdStrategy`](sequence_map::SequenceMapDestinationConnectionIdStrategy)
//! is the strategy sakuya provides. The `sakuya_connection_id_strategy_checks`
//! crate checks any strategy against the contract above.
//!
//! [RFC 9000 §5.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-5.1
//! [RFC 9000 §5.1.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-5.1.1
//! [RFC 9000 §5.1.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-5.1.2
//! [RFC 9000 §9.5]: https://www.rfc-editor.org/rfc/rfc9000.html#section-9.5
//! [RFC 9000 §10.3.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-10.3.1
//! [RFC 9000 §12.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-12.2
//! [RFC 9000 §13.3]: https://www.rfc-editor.org/rfc/rfc9000.html#section-13.3
//! [RFC 9000 §19.16]: https://www.rfc-editor.org/rfc/rfc9000.html#section-19.16

use core::fmt;

use sakuya_wire_v1::connection_id::{ConnectionId, NonEmptyCid, StatelessResetToken};
use sakuya_wire_v1::frame::new_connection_id::NewConnectionIdFrame;

use crate::{frame_source::FrameSource, v1::send::RetireConnectionIdIntent};

pub mod datagram;
pub mod factory;
pub mod local;
pub mod reset_token;
pub mod sequence_map;
pub mod violation;

/// How connection ID disclosure and retirement frames of a composition are
/// formatted and tracked, starting from RFC 9000's
/// ([`Rfc9000ConnectionIdFrames`]).
pub trait ConnectionIdFramesSpec: 'static {
    /// What the peer's transport parameters allow beyond RFC 9000's
    /// NEW_CONNECTION_ID and RETIRE_CONNECTION_ID frames. The default is
    /// what a peer with unknown transport parameters allows.
    type PeerSupport: Copy + Default + fmt::Debug + Send + Sync + 'static;
}

/// The baseline RFC 9000 connection ID frame specification.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rfc9000ConnectionIdFrames;

impl ConnectionIdFramesSpec for Rfc9000ConnectionIdFrames {
    type PeerSupport = ();
}

use reset_token::ResetTokenRegistrar;
use violation::NewConnectionIdViolationError;

/// A connection ID the peer issued, offered for sending, with its sequence
/// number ([RFC 9000 §5.1.1]).
///
/// [RFC 9000 §5.1.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-5.1.1
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OfferedConnectionId {
    /// The sequence number the peer assigned: 0 for the connection ID of
    /// the handshake.
    pub sequence: u64,
    /// The connection ID.
    pub id: ConnectionId,
}

/// A connection ID the peer issued: what a NEW_CONNECTION_ID frame
/// ([RFC 9000 §19.15]) and a PATH_NEW_CONNECTION_ID frame have in common,
/// and what a server's `preferred_address` transport parameter gives, with
/// sequence number 1 ([RFC 9000 §5.1.1]).
///
/// Its Retire Prior To is at most its sequence number: the frames check
/// it, and a value is only made from a frame or from that parameter.
///
/// [RFC 9000 §5.1.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-5.1.1
/// [RFC 9000 §19.15]: https://www.rfc-editor.org/rfc/rfc9000.html#section-19.15
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NewConnectionId {
    sequence: u64,
    retire_prior_to: u64,
    id: NonEmptyCid,
    reset_token: StatelessResetToken,
}

impl NewConnectionId {
    /// The sequence number the peer assigned to the connection ID.
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// The sequence number below which the peer's connection IDs are to be
    /// retired; at most [`sequence`](Self::sequence).
    pub const fn retire_prior_to(&self) -> u64 {
        self.retire_prior_to
    }

    /// The connection ID.
    pub const fn id(&self) -> NonEmptyCid {
        self.id
    }

    /// The stateless reset token for the connection ID.
    pub const fn reset_token(&self) -> StatelessResetToken {
        self.reset_token
    }
}

impl NewConnectionId {
    /// The connection ID of a server's preferred address, `id` with its
    /// stateless reset token `reset_token`: sequence number 1, retiring
    /// nothing (RFC 9000 §5.1.1, §18.2).
    pub(crate) const fn preferred_address(
        id: NonEmptyCid,
        reset_token: StatelessResetToken,
    ) -> Self {
        Self {
            sequence: 1,
            retire_prior_to: 0,
            id,
            reset_token,
        }
    }
}

impl From<&NewConnectionIdFrame> for NewConnectionId {
    fn from(frame: &NewConnectionIdFrame) -> Self {
        Self {
            sequence: frame.sequence_number().get().get(),
            retire_prior_to: frame.retire_prior_to().get().get(),
            id: frame.connection_id(),
            reset_token: frame.stateless_reset_token(),
        }
    }
}

/// Decides which of the peer's connection IDs this side sends with on each
/// link path, and keeps what the protocol requires of them.
///
/// `Id` identifies a link path and is only compared for identity; QUIC
/// version 1 uses the link's [`LinkId`](sakuya_link::LinkId). `I` is an
/// instant of the connection's clock. `R` registers the stateless reset
/// tokens of used connection IDs; the composition provides it, filled in
/// with the peer and target of the link path it is lent for.
///
/// The strategy is also the frame source of the frames that retire the
/// peer's connection IDs ([`FrameSource`]): which frames they are, and so
/// its items and summaries, the composition says. An event that retires
/// connection IDs leaves their frames waiting to be sent, which
/// [`waiting_retirements`](Self::waiting_retirements) tells; writing a frame
/// takes its retirement out of waiting, and a frame declared lost makes it
/// wait again with the same sequence number while the retirement waits for
/// acknowledgment ([RFC 9000 §13.3]).
///
/// The methods that change the strategy return whether the answer of
/// [`offer`](Self::offer), [`waiting_retirements`](Self::waiting_retirements)
/// or [`next_deadline`](Self::next_deadline) may have changed. An
/// implementation may return `true` when none did, but never `false` when
/// one did.
///
/// The [module documentation](self) lists the contract every implementation
/// keeps.
///
/// [RFC 9000 §13.3]: https://www.rfc-editor.org/rfc/rfc9000.html#section-13.3
pub trait DestinationConnectionIdStrategy<Id, I, R: ResetTokenRegistrar>:
    FrameSource + Sized
{
    /// The connection IDs offered at one moment, for one datagram.
    type Offer<'a>: Iterator<Item = OfferedConnectionId>
    where
        Self: 'a;

    /// The connection ID to send the handshake with is now `id`, numbered
    /// 0: a server's is the Source Connection ID of the first Initial
    /// packet it processed from the client ([RFC 9000 §7.2]); a zero-length
    /// one means the peer issues no other connection ID
    /// ([RFC 9000 §5.1.1]).
    ///
    /// It comes before any NEW_CONNECTION_ID frame. It replaces the
    /// connection ID numbered 0 and what was bound to it.
    ///
    /// [RFC 9000 §5.1.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-5.1.1
    /// [RFC 9000 §7.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-7.2
    fn on_handshake_connection_id(&mut self, id: ConnectionId) -> bool;

    /// The stateless reset token of the connection ID numbered 0 is
    /// `token`: the `stateless_reset_token` of the server's transport
    /// parameters, which only a client receives ([RFC 9000 §18.2]). It
    /// comes after [`on_handshake_connection_id`](Self::on_handshake_connection_id).
    ///
    /// Like the tokens of the other connection IDs, it is registered for
    /// detection only once the connection ID is used on a link path
    /// ([`on_used`](Self::on_used), [RFC 9000 §10.3.1]). By default the
    /// token is ignored.
    ///
    /// [RFC 9000 §10.3.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-10.3.1
    /// [RFC 9000 §18.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-18.2
    fn on_handshake_reset_token(&mut self, _token: StatelessResetToken) -> bool {
        false
    }

    /// The connection IDs this side is willing to send with on
    /// `link_path` at this moment, most preferred first.
    ///
    /// The offer is the list of this moment and holds for one datagram
    /// only; asking does not change the strategy.
    fn offer(&self, link_path: &Id) -> Self::Offer<'_>;

    /// The length of the shortest connection ID that [`offer`](Self::offer)
    /// gives for `link_path` at this moment; `None` when it gives none.
    ///
    /// It is asked often, also for each datagram before what goes into it is
    /// known, to tell how much room a packet leaves. By default the whole
    /// offer is listed; an implementation that finds the length with less
    /// work gives the same answer.
    fn shortest_offered_len(&self, link_path: &Id) -> Option<usize> {
        self.offer(link_path).map(|offered| offered.id.len()).min()
    }

    /// A datagram of `datagram_len` bytes with content was sealed on
    /// `link_path` with the connection ID numbered `sequence`.
    ///
    /// The strategy records that the connection ID is bound to the link
    /// path's network path ([RFC 9000 §9.5]). The first time the connection
    /// ID is used on the link path, it registers the connection ID's reset
    /// token through `registrar` and keeps the registration
    /// ([RFC 9000 §10.3.1]).
    ///
    /// [RFC 9000 §9.5]: https://www.rfc-editor.org/rfc/rfc9000.html#section-9.5
    /// [RFC 9000 §10.3.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-10.3.1
    fn on_used(
        &mut self,
        registrar: &mut R,
        sequence: u64,
        link_path: &Id,
        datagram_len: usize,
    ) -> bool;

    /// The peer issued `issued`, in a NEW_CONNECTION_ID frame or, with
    /// multipath, a PATH_NEW_CONNECTION_ID frame for this logical path. The
    /// frames of the connection IDs its Retire Prior To retires wait to be
    /// sent.
    ///
    /// # Errors
    ///
    /// [`NewConnectionIdViolationError`] if the frame violates a rule the
    /// strategy checks; the caller closes the connection with its
    /// [`transport_error_code`](NewConnectionIdViolationError::transport_error_code).
    fn on_new_connection_id(
        &mut self,
        issued: NewConnectionId,
    ) -> Result<bool, NewConnectionIdViolationError>;

    /// `link_path` was added. `peer_switched_local_id` tells whether the
    /// peer, on it, uses another of this side's connection IDs than on the
    /// link path it came from; when it does not, [RFC 9000 §9.5] lets this
    /// side keep its current connection ID towards the new remote address.
    ///
    /// [RFC 9000 §9.5]: https://www.rfc-editor.org/rfc/rfc9000.html#section-9.5
    fn on_link_path_added(&mut self, link_path: &Id, peer_switched_local_id: bool) -> bool;

    /// The peer sends over `link_path` to the connection ID of this side's
    /// that it last used on `other`, a link path at the same local address:
    /// only its own address changed, as when a NAT gives it another.
    /// [RFC 9000 §9.5] lets this side send over `link_path` with the
    /// connection ID it sends with over `other`. It is told of every such
    /// link path, the active one first, and again as long as this holds and
    /// the peer's packets may change the active link path.
    ///
    /// It is told so the other way round too, when the validation of `other`
    /// failed and `link_path`, which the connection may revert to, is offered
    /// no connection ID: the peer sent to the same one over both. The
    /// connection reverts to another link path that is offered one, if there
    /// is any, when this one is still offered none.
    ///
    /// A strategy that keeps the connection ID [says so](Self::is_bound), and
    /// retires it once the last link path it is bound to ended. One that does
    /// not, the default, needs one never used for every address the peer
    /// appears at: a peer whose address changes faster than it can issue
    /// others is not sent to any more. A strategy that wraps another passes
    /// this on, and the question too.
    ///
    /// [RFC 9000 §9.5]: https://www.rfc-editor.org/rfc/rfc9000.html#section-9.5
    fn on_peer_address_changed(&mut self, _link_path: &Id, _other: &Id) -> bool {
        false
    }

    /// Whether the connection ID numbered `sequence` is bound to `link_path`
    /// already: sending with it there takes it from no other link path.
    ///
    /// The last connection ID offered for the active link path is otherwise
    /// not used on another one, which would bind it and leave the active one
    /// without any. The default, `false`, has a link path that shares it
    /// with the active one wait for the peer to issue another.
    fn is_bound(&self, _sequence: u64, _link_path: &Id) -> bool {
        false
    }

    /// `link_path` ended: its bindings and the registrations kept for it
    /// go. The frames of the connection IDs it retires wait to be sent.
    fn on_link_path_ended(&mut self, link_path: &Id) -> bool;

    /// The earliest instant the strategy wants [`on_deadline`](Self::on_deadline)
    /// called at; `None` when it has nothing to do in time.
    fn next_deadline(&self) -> Option<I> {
        None
    }

    /// Does everything due at or before `now`. The frames of the connection
    /// IDs it retires wait to be sent.
    fn on_deadline(&mut self, _now: I) -> bool {
        false
    }

    /// The retirements whose RETIRE_CONNECTION_ID frame waits to be sent
    /// now, each once: those retired and not
    /// yet written, and those whose frame was declared lost while the
    /// retirement waits for acknowledgment. Asking does not change the
    /// strategy.
    fn waiting_retirements(&self) -> impl Iterator<Item = RetireConnectionIdIntent> + '_;
}
