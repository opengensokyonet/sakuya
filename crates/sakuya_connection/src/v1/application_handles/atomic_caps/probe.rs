//! Candidate link path probing capabilities for external lending.

use core::marker::PhantomData;

use nitori_driver::{
    capability::Capability,
    driver::{AuthorizedCapability, AuthorizedNeed},
    need::{Cap, Keyed, Members, Pos, Ref, Requests, SequentialNeeds, Under, View},
    nitori_hetero::{List, list, list_pat},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_link::{Link, PeerTransportAddress};
use sakuya_wire::parts::Lookup;
use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace,
        disable_active_migration::DisableActiveMigration,
    },
};

use crate::{
    SAKUYA_AUTH,
    clock::LinkIdOf,
    error::ConnectionErrorsOf,
    kind,
    part::BaseTransportParameterPosition,
    role::LinkPathInitialRole,
    share::{InitialLogicalPathKey, LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, ClientSide, CloseCauseOf, advancing::cancel_driver::HandshakeCancellation,
        amplification::AddressValidation, close::CloseReasonRecord,
        close_request::DatagramAcceptance, confirmation::HandshakeConfirmation,
        connection_ids::PathDestinationConnectionIdsOf, migration::rules::ConnectionMigrationOf,
        parameters::PeerTransportParameters, preferred_address::driver::MigrationObservers,
        send::PendingProbePings, spaces::driver::PacketNumbers,
    },
};

/// Options controlling how a newly queued candidate link path starts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CandidateLinkOptions {
    /// Anti-amplification credit prepaid to the logical link in bytes before
    /// any datagram arrives from the peer on it.
    pub amplification_prepayment: u64,
    /// Initial address validation state when the link entry is created (`None`
    /// selects the connection side's default for a subsequent link).
    pub validation: Option<AddressValidation>,
    /// Whether packets arriving from a new peer address at the same local end
    /// may be accepted and probed on this logical path.
    pub peer_address_may_change: bool,
    /// Whether the peer switched to a different local connection ID on this
    /// link path.
    pub peer_switched_local_id: bool,
    /// Whether completing address validation automatically switches the logical
    /// path's active link path to this candidate.
    pub activate_on_validation: bool,
}

impl CandidateLinkOptions {
    /// Creates options for a probe-only candidate (`0` prepayment, default
    /// validation, and `activate_on_validation: false`).
    pub const fn probe_only() -> Self {
        Self {
            amplification_prepayment: 0,
            validation: None,
            peer_address_may_change: false,
            peer_switched_local_id: false,
            activate_on_validation: false,
        }
    }

    /// Creates options for a candidate that automatically activates upon
    /// completing validation (`activate_on_validation: true`).
    pub const fn auto_activate() -> Self {
        Self {
            activate_on_validation: true,
            ..Self::probe_only()
        }
    }
}

mod probe_error {
    use snafu::Snafu;

    /// Errors returned by [`ProbeLinkPath`](super::ProbeLinkPath) operations
    /// when pre-checks fail.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
    pub enum ProbeLinkPathError {
        /// The connection is already closing or draining (`Open` has ended).
        #[snafu(display("the connection is no longer open"))]
        NotOpen,
        /// The connection has already recorded a close reason.
        #[snafu(display("the connection is closing"))]
        Closing,
        /// The handshake is not confirmed yet (RFC 9000 §9 prohibits active
        /// migration before confirmation).
        #[snafu(display("the handshake is not confirmed"))]
        HandshakeUnconfirmed,
        /// The peer sent the `disable_active_migration` transport parameter,
        /// and the link would reach its handshake address: from another local
        /// end on the initial logical path, from any on another one.
        #[snafu(display("the peer disabled active migration"))]
        ActiveMigrationDisabled,
        /// The target logical path does not exist.
        #[snafu(display("the logical path does not exist"))]
        PathMissing,
        /// The logical path's send side has ended or been marked abandoned.
        #[snafu(display("the logical path's send side has ended"))]
        SendSideEnded,
        /// The logical path has not opened an active link path yet.
        #[snafu(display("the logical path has not opened yet"))]
        PathNotOpened,
        /// A link path for `(path, link)` already exists.
        #[snafu(display("a link path for this path and link already exists"))]
        LinkPathOccupied,
        /// This link cannot meet the connection's QUIC Bit commitment.
        #[snafu(transparent)]
        IncompatibleQuicBit {
            /// The incompatible link.
            source: crate::protocol::IncompatibleQuicBitError,
        },
    }
}

pub use probe_error::ProbeLinkPathError;

/// Position bounds required by [`ProbeLinkPath`].
#[doc(hidden)]
pub trait ProbeLinkPathPosition<T, P>:
    Pos<
    Inner: Pos<
        Tail: Pos<
            Tail: Pos<
                Tail: Pos<
                    Tail: Pos<
                        Tail: Pos<
                            Head: Pos<Shape = Keyed<PathKey<P>>>,
                            Tail: Pos<
                                Head: Pos<Shape = Keyed<PathKey<P>>>,
                                Tail: Pos<Head: Pos<Shape = Keyed<List![PathKey<P>, LinkIdOf<T>]>>>,
                            >,
                        >,
                    >,
                >,
            >,
        >,
    >,
>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
{
}

impl<I, T, P> ProbeLinkPathPosition<T, P> for I
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    I: Pos<
        Inner: Pos<
            Tail: Pos<
                Tail: Pos<
                    Tail: Pos<
                        Tail: Pos<
                            Tail: Pos<
                                Head: Pos<Shape = Keyed<PathKey<P>>>,
                                Tail: Pos<
                                    Head: Pos<Shape = Keyed<PathKey<P>>>,
                                    Tail: Pos<
                                        Head: Pos<Shape = Keyed<List![PathKey<P>, LinkIdOf<T>]>>,
                                    >,
                                >,
                            >,
                        >,
                    >,
                >,
            >,
        >,
    >,
{
}

/// Needs borrowed by [`ProbeLinkPathCap`].
#[doc(hidden)]
pub type ProbeLinkPathCapNeeds<T, P> = SequentialNeeds<
    List![
        Under<DatagramAcceptance, Ref<HandshakeCancellation>>,
        List![Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,Ref<crate::protocol::QuicBitState<P>>],
        Cap<HandshakeConfirmation>,
        Under<DatagramAcceptance, Ref<PeerTransportParameters<TransportParameterSlots<P>>>>,
        Ref<MigrationObservers<T, P>>,
        Under<DatagramAcceptance, Ref<PacketNumbers>>,
        Under<
            DatagramAcceptance,
            List![
                Ref<PathDestinationConnectionIdsOf<T>>,
                Ref<ConnectionMigrationOf<T>>,
            ],
        >,
        Under<DatagramAcceptance, Ref<PendingProbePings>>,
        Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
    ],
>;

/// Capability to validate preconditions and atomically queue a candidate link
/// path for client active migration.
pub struct ProbeLinkPathCap<T, P>(PhantomData<fn() -> (T, P)>);

/// Guard lent by [`ProbeLinkPathCap`] to queue a candidate link path.
pub struct ProbeLinkPath<
    'a,
    T: Choices,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + 'static,
    I: Pos,
> {
    steps: View<'a, ProbeLinkPathCapNeeds<T, P>, I>,
}

impl<T, P, I> ProbeLinkPath<'_, T, P, I>
where
    T: Choices,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + 'static,
    I: ProbeLinkPathPosition<T, P>,
{
    /// Starts a client-initiated active migration probe on `path` over `link`
    /// that automatically switches the active link path once validation completes.
    ///
    /// Takes ownership of the link. Success commits it to the path request.
    /// On rejection the outermost link loan releases it after shared borrows
    /// end. The error does not return the link.
    ///
    /// Only available to client endpoints (`T::Side: ClientSide`), since
    /// RFC 9000 §9 prohibits server-initiated active migration.
    ///
    /// A peer that uses a zero-length connection ID is not refused, though
    /// RFC 9000 §9.5 recommends not to migrate then: every path carries the
    /// same connection ID, so an observer can link the packets of the old
    /// path and the new one. The caller weighs that against losing the
    /// connection with its network.
    ///
    /// A peer that sent `disable_active_migration` forbids sending from
    /// another local address to the address it used during the handshake,
    /// unless this endpoint has acted on its preferred address (RFC 9000 §9).
    /// On the initial logical path this entry therefore refuses a link to
    /// that address whose local end differs from that of the handshake's
    /// link. It does so also after a move to the preferred address, where
    /// the RFC no longer requires it. Local ends are compared as a whole: a
    /// UDP socket bound to another port is another one. On any other logical
    /// path a link to the handshake address is refused from every local end
    /// (RFC 10069 §2.2). Links to other addresses are taken. Addresses are
    /// compared as [`PeerTransportAddress`] does.
    ///
    /// Server endpoints cannot call `probe_and_switch`:
    ///
    /// ```compile_fail,E0277
    /// use sakuya_connection::{
    ///     share::SoleLogicalPath,
    ///     v1::{
    ///         self, Choices, Server,
    ///         application_handles::atomic_caps::{ProbeLinkPath, ProbeLinkPathPosition},
    ///         state_choices::StateChoices,
    ///     },
    /// };
    /// use sakuya_wire::parts::List;
    ///
    /// fn server_cannot_probe<T, E, Ti, I>(
    ///     guard: ProbeLinkPath<'_, T, List![v1::Part], I>,
    ///     link: T::Link,
    /// ) where
    ///     T: Choices<Side = Server<E, Ti>>,
    ///     Server<E, Ti>: sakuya_connection::v1::Side
    ///         + sakuya_connection::v1::common_choices::CommonSide
    ///         + sakuya_connection::v1::state_choices::StateSide,
    ///     I: ProbeLinkPathPosition<T, List![v1::Part]>,
    /// {
    ///     let _ = guard.probe_and_switch(SoleLogicalPath, link);
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`ProbeLinkPathError`] if `Open` has ended, the connection is
    /// closing, the handshake is unconfirmed, `path` is missing, its send side
    /// has ended or been abandoned, the logical path has not opened an active
    /// link path yet, the peer's `disable_active_migration` forbids the link,
    /// the link cannot receive clear QUIC Bits as advertised,
    /// or `(path, link.id())` already has a link path.
    pub fn probe_and_switch(self, path: PathKey<P>, link: T::Link) -> Result<(), ProbeLinkPathError>
    where
        T::Side: ClientSide,
        <T::Link as Link>::Peer: PeerTransportAddress,
        P: BaseTransportParameterPosition<DisableActiveMigration>,
        TransportParameterSlots<P>: Lookup<
                Option<DisableActiveMigration>,
                <P as BaseTransportParameterPosition<DisableActiveMigration>>::Index,
            >,
    {
        let candidate = crate::protocol::QuicBitLink::admitted(link);
        let link = candidate.link();
        let (open, steps) = self.steps.next(|nodes| nodes.iter().next().is_some());
        if !open {
            return Err(ProbeLinkPathError::NotOpen);
        }
        let (closing, steps) = steps.next(|list_pat![record, bit]| {
            bit.check_capability(&candidate)?;
            Ok::<_, ProbeLinkPathError>(record.reason().is_some())
        });
        let closing = closing?;
        if closing {
            return Err(ProbeLinkPathError::Closing);
        }
        let (confirmed, steps) =
            steps.next(|confirmation| confirmation == HandshakeConfirmation::Confirmed);
        if !confirmed {
            return Err(ProbeLinkPathError::HandshakeUnconfirmed);
        }
        let (disabled, steps) = steps.next(|peers| {
            peers.iter().next().is_some_and(|(_, peer)| {
                peer.slots().is_some_and(|slots| {
                    Lookup::<
                        Option<DisableActiveMigration>,
                        <P as BaseTransportParameterPosition<DisableActiveMigration>>::Index,
                    >::get(slots)
                    .is_some()
                })
            })
        });
        let (forbidden, steps) = steps.next(|observers| {
            disabled
                && observers.handshake_link().is_none_or(|handshake| {
                    let link = link.id();
                    link.peer.transport_address() == handshake.peer.transport_address()
                        && (path != P::initial_key() || link.local != handshake.local)
                })
        });
        let (has_path, steps) = steps.next(|paths| paths.get(&path).is_some());
        if !has_path {
            return Err(ProbeLinkPathError::PathMissing);
        }
        let (side_state, steps) = steps.next(|sides| match sides.get(&path) {
            None => Err(ProbeLinkPathError::SendSideEnded),
            Some(list_pat![_, migration]) => {
                if migration.is_abandoned() {
                    Err(ProbeLinkPathError::SendSideEnded)
                } else if migration.is_opening() {
                    Err(ProbeLinkPathError::PathNotOpened)
                } else if forbidden {
                    Err(ProbeLinkPathError::ActiveMigrationDisabled)
                } else {
                    Ok(())
                }
            }
        });
        side_state?;
        let link_id = link.id().clone();
        let link_path_key = list![path.clone(), link_id.clone()];
        let (occupied, steps) = steps.next(|links| links.get(&link_path_key).is_some());
        if occupied {
            return Err(ProbeLinkPathError::LinkPathOccupied);
        }
        steps.next(|requests| {
            requests.push(NodeRequest::new(
                KeyAddress::here(),
                kind::ConnectionRequest::AddLinkPath {
                    path,
                    link: link_id,
                    start: kind::LinkPathStart {
                        link: candidate.commit(),
                        role: LinkPathInitialRole::Candidate {
                            activate_on_validation: true,
                        },
                        // RFC 9000 §9.5: client active migration switches to
                        // a new destination CID.
                        peer_switched_local_id: true,
                        amplification_prepayment: 0,
                        validation: None,
                        peer_address_may_change: false,
                    },
                },
            ));
        });
        Ok(())
    }
}

impl<T, P> Capability for ProbeLinkPathCap<T, P>
where
    T: Choices,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + 'static,
{
    type Needs = ProbeLinkPathCapNeeds<T, P>;
    type Object<'a, I: Pos> = ProbeLinkPath<'a, T, P, I>;

    fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        ProbeLinkPath { steps }
    }
}

impl<T, P> AuthorizedCapability for ProbeLinkPathCap<T, P>
where
    T: Choices,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + 'static,
{
    fn proof(
        _: nitori_driver::driver::AuthorizeToken<Self>,
    ) -> <Self::Needs as AuthorizedNeed>::Proof {
        list![
            (),
            list![(), ()],
            (),
            (),
            (),
            (),
            list![(), ()],
            (),
            SAKUYA_AUTH
        ]
    }
}
