//! Path management and normal-priority wake capabilities for external lending.

use core::marker::PhantomData;

use nitori_driver::{
    capability::Capability,
    driver::{AuthorizedCapability, AuthorizedNeed, ExternalAuthority},
    need::{
        ComponentWaker, Keyed, Members, Pos, Ref, Requests, SequentialNeeds, Under, View, WakeBox,
        Wakes,
    },
    nitori_hetero::{List, list, list_pat},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_link::Link;
use sakuya_wire_v1::transport_error::TransportErrorCode;

use super::probe::CandidateLinkOptions;
use crate::{
    SAKUYA_AUTH,
    clock::LinkIdOf,
    connection_driver::{FindPartRetained, PartKeeps},
    error::ConnectionErrorsOf,
    kind,
    role::{ActiveLinkPath, LinkPathInitialRole},
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, advancing::cancel_driver::HandshakeCancellation,
        close::CloseReasonRecord, close_request::DatagramAcceptance,
        connection_ids::PathDestinationConnectionIdsOf, migration::rules::ConnectionMigrationOf,
        send::PendingProbePings, spaces::driver::PacketNumbers,
    },
};

mod abandon_error {
    use snafu::Snafu;

    /// Errors returned by [`AbandonPath::abandon`](super::AbandonPath::abandon) when pre-checks fail.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
    pub enum AbandonPathError {
        /// The connection is already closing or draining (`Open` has ended).
        #[snafu(display("the connection is no longer open"))]
        NotOpen,
        /// The connection has already recorded a close reason.
        #[snafu(display("the connection is closing"))]
        Closing,
        /// The target logical path does not exist.
        #[snafu(display("the logical path does not exist"))]
        PathMissing,
    }
}

pub use abandon_error::AbandonPathError;

/// Position bounds required by [`AbandonPath::abandon`].
#[doc(hidden)]
pub trait AbandonPathPosition<P: LogicalPathKeys + 'static>:
    Pos<Inner: Pos<Tail: Pos<Tail: Pos<Head: Pos<Shape = Keyed<PathKey<P>>>>>>>
{
}

impl<I, P> AbandonPathPosition<P> for I
where
    P: LogicalPathKeys + 'static,
    I: Pos<Inner: Pos<Tail: Pos<Tail: Pos<Head: Pos<Shape = Keyed<PathKey<P>>>>>>>,
{
}

/// Needs borrowed by [`AbandonPathCap`].
#[doc(hidden)]
pub type AbandonPathCapNeeds<T, P> = SequentialNeeds<
    List![
        Under<DatagramAcceptance, Ref<HandshakeCancellation>>,
        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
        Under<DatagramAcceptance, Ref<PacketNumbers>>,
        Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
    ],
>;

/// Capability to validate that `Open` and the target logical path exist before
/// queuing [`ConnectionRequest::AbandonPath`](kind::ConnectionRequest::AbandonPath).
pub struct AbandonPathCap<T, P>(PhantomData<fn() -> (T, P)>);

/// Guard lent by [`AbandonPathCap`] to request path abandonment.
pub struct AbandonPath<
    'a,
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    I: Pos,
> {
    steps: View<'a, AbandonPathCapNeeds<T, P>, I>,
}

impl<T, P, I> AbandonPath<'_, T, P, I>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    I: AbandonPathPosition<P>,
{
    /// Checks that `Open` and `path` exist and no close reason has been
    /// recorded, then queues `ConnectionRequest::AbandonPath { path, error }`.
    ///
    /// Requires the protocol's logical path admission [`ExternalAuthority`]
    /// proof so pure v1 connections and unauthenticated callers cannot
    /// abandon paths.
    ///
    /// Pure v1 protocols (`Admission = ()`) cannot call `abandon`:
    ///
    /// ```compile_fail,E0277
    /// use sakuya_connection::{
    ///     share::SoleLogicalPath,
    ///     v1::{self, Choices, application_handles::atomic_caps::{AbandonPath, AbandonPathPosition}},
    /// };
    /// use sakuya_wire::parts::List;
    /// use sakuya_wire_v1::transport_error::TransportErrorCode;
    ///
    /// fn pure_v1<T: Choices, I: AbandonPathPosition<List![v1::Part]>>(
    ///     guard: AbandonPath<'_, T, List![v1::Part], I>,
    /// ) {
    ///     let _ = guard.abandon((), SoleLogicalPath, TransportErrorCode::NO_ERROR);
    /// }
    /// ```
    ///
    /// With an authenticated admission type, callers without its proof are rejected:
    ///
    /// ```compile_fail,E0308
    /// use nitori_driver::driver::ExternalAuthority;
    /// use sakuya_connection::{
    ///     error::ConnectionErrorsOf,
    ///     share::LogicalPathKeys,
    ///     start::PartStarts,
    ///     v1::{Choices, application_handles::atomic_caps::{AbandonPath, AbandonPathPosition}},
    /// };
    /// use sakuya_wire_v1::transport_error::TransportErrorCode;
    ///
    /// #[derive(Clone, Copy)]
    /// struct MpAuth;
    /// struct MpAdmission;
    /// impl ExternalAuthority for MpAdmission {
    ///     type Authority = MpAuth;
    /// }
    ///
    /// fn missing_proof<T, P, I>(guard: AbandonPath<'_, T, P, I>, path: P::Key)
    /// where
    ///     T: Choices,
    ///     P: LogicalPathKeys<Admission = MpAdmission> + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    ///     I: AbandonPathPosition<P>,
    /// {
    ///     let _ = guard.abandon((), path, TransportErrorCode::NO_ERROR);
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`AbandonPathError`] without panicking if `Open` has ended,
    /// the connection is closing, or `path` does not exist.
    pub fn abandon(
        self,
        _admission_proof: <P::Admission as ExternalAuthority>::Authority,
        path: PathKey<P>,
        error: TransportErrorCode,
    ) -> Result<(), AbandonPathError>
    where
        P::Admission: ExternalAuthority,
    {
        let (open, steps) = self.steps.next(|nodes| nodes.iter().next().is_some());
        if !open {
            return Err(AbandonPathError::NotOpen);
        }
        let (closing, steps) = steps.next(|record| record.reason().is_some());
        if closing {
            return Err(AbandonPathError::Closing);
        }
        let (has_path, steps) = steps.next(|paths| paths.get(&path).is_some());
        if !has_path {
            return Err(AbandonPathError::PathMissing);
        }
        steps.next(|requests| {
            requests.push(NodeRequest::new(
                KeyAddress::here(),
                kind::ConnectionRequest::AbandonPath { path, error },
            ));
        });
        Ok(())
    }
}

impl<T, P> Capability for AbandonPathCap<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    type Needs = AbandonPathCapNeeds<T, P>;
    type Object<'a, I: Pos> = AbandonPath<'a, T, P, I>;

    fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        AbandonPath { steps }
    }
}

impl<T, P> AuthorizedCapability for AbandonPathCap<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    fn proof(
        _: nitori_driver::driver::AuthorizeToken<Self>,
    ) -> <Self::Needs as AuthorizedNeed>::Proof {
        list![(), (), (), SAKUYA_AUTH]
    }
}

/// Capability to queue [`ConnectionRequest::PingPath`](kind::ConnectionRequest::PingPath).
pub struct PingPathCap<T, P>(PhantomData<fn() -> (T, P)>);

/// Guard lent by [`PingPathCap`] through `lend_connection`.
pub struct PingPath<'a, T: Choices, P: LogicalPathKeys + PartStarts<T, P> + 'static> {
    requests: nitori_driver::need::RequestBox<
        'a,
        NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>,
    >,
}

impl<T, P> PingPath<'_, T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    /// Queues a PING request on the active link path of `path`.
    pub fn ping(&mut self, path: PathKey<P>) {
        self.requests.push(NodeRequest::new(
            KeyAddress::here(),
            kind::ConnectionRequest::PingPath { path },
        ));
    }
}

impl<T, P> Capability for PingPathCap<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>;
    type Object<'a, I: Pos> = PingPath<'a, T, P>;

    fn assemble<'a, I: Pos>(requests: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        PingPath { requests }
    }
}

impl<T, P> AuthorizedCapability for PingPathCap<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    fn proof(
        _: nitori_driver::driver::AuthorizeToken<Self>,
    ) -> <Self::Needs as AuthorizedNeed>::Proof {
        SAKUYA_AUTH
    }
}

mod add_error {
    use snafu::Snafu;

    /// Errors returned by [`AddLinkPath::add`](super::AddLinkPath::add) when pre-checks fail.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
    pub enum AddLinkPathError {
        /// The connection is already closing or draining (`Open` has ended).
        #[snafu(display("the connection is no longer open"))]
        NotOpen,
        /// The connection has already recorded a close reason.
        #[snafu(display("the connection is closing"))]
        Closing,
        /// The target logical path (or its path entry) does not exist.
        #[snafu(display("the logical path does not exist"))]
        PathMissing,
        /// The logical path's send side has ended or been marked abandoned.
        #[snafu(display("the logical path's send side has ended"))]
        SendSideEnded,
        /// A link path for `(path, link)` already exists.
        #[snafu(display("a link path for this path and link already exists"))]
        LinkPathOccupied,
        /// This link cannot meet the connection's QUIC Bit commitment.
        #[snafu(transparent)]
        IncompatibleQuicBit {
            /// The incompatible link.
            source: crate::protocol::IncompatibleQuicBitError,
        },
        /// An active link path already exists on this logical path.
        #[snafu(display("an active link path already exists on this logical path"))]
        ActiveLinkPathExists,
    }
}

mod add_candidate_error {
    use snafu::Snafu;

    /// Errors returned by [`AddLinkPath::add_candidate`](super::AddLinkPath::add_candidate)
    /// when pre-checks fail.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
    pub enum AddCandidateLinkError {
        /// The connection is no longer open (ended or closing).
        #[snafu(display("the connection is no longer open"))]
        NotOpen,
        /// The target logical path (or its path entry) does not exist.
        #[snafu(display("the logical path does not exist"))]
        PathMissing,
        /// The logical path's send side has ended or been marked abandoned.
        #[snafu(display("the logical path's send side has ended"))]
        SendSideEnded,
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

pub use add_candidate_error::AddCandidateLinkError;
pub use add_error::AddLinkPathError;

/// Position bounds required by [`AddLinkPath::add`].
#[doc(hidden)]
pub trait AddLinkPathPosition<T, P>:
    Pos<
    Inner: Pos<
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
>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
{
}

impl<I, T, P> AddLinkPathPosition<T, P> for I
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    I: Pos<
        Inner: Pos<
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
{
}

/// Needs borrowed by [`AddLinkPathCap`].
#[doc(hidden)]
pub type AddLinkPathCapNeeds<T, P> = SequentialNeeds<
    List![
        Under<DatagramAcceptance, Ref<HandshakeCancellation>>,
        super::LinkAdmissionNeeds<T, P>,
        Under<DatagramAcceptance, Ref<PacketNumbers>>,
        Under<
            DatagramAcceptance,
            List![
                Ref<PathDestinationConnectionIdsOf<T>>,
                Ref<ActiveLinkPath<LinkIdOf<T>>>,
                Ref<ConnectionMigrationOf<T>>,
            ],
        >,
        Under<DatagramAcceptance, Ref<PendingProbePings>>,
        List![
            Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
            Requests<NodeRequest<kind::Connection<T, P>, kind::LinkPath<T, P>>>,
        ],
    ],
>;

/// Capability to validate preconditions and atomically queue an active link
/// path (and optional recovery layer) with safe initial parameters.
pub struct AddLinkPathCap<T, P>(PhantomData<fn() -> (T, P)>);

/// Guard lent by [`AddLinkPathCap`] to add a link path.
pub struct AddLinkPath<
    'a,
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    I: Pos,
> {
    steps: View<'a, AddLinkPathCapNeeds<T, P>, I>,
}

impl<T, P, I> AddLinkPath<'_, T, P, I>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    I: AddLinkPathPosition<T, P>,
{
    /// Validates that `Open`, `path`, and its `SendSide` exist, no close reason
    /// has been recorded, `(path, link.id())` is unoccupied, and `path` has no
    /// active link path, then atomically queues
    /// `ConnectionRequest::AddLinkPath` with safe initial parameters and, when
    /// `recovery` is `Some`, `LinkPathRequest::AddRecovery`.
    ///
    /// Requires the protocol's logical path admission [`ExternalAuthority`]
    /// proof so pure v1 connections and unauthenticated callers cannot add
    /// active link paths.
    ///
    /// Pure v1 protocols (`Admission = ()`) cannot call `add`:
    ///
    /// ```compile_fail,E0277
    /// use sakuya_connection::{
    ///     share::SoleLogicalPath,
    ///     v1::{self, Choices, application_handles::atomic_caps::{AddLinkPath, AddLinkPathPosition}},
    /// };
    /// use sakuya_wire::parts::List;
    ///
    /// fn pure_v1<T: Choices, I: AddLinkPathPosition<T, List![v1::Part]>>(
    ///     guard: AddLinkPath<'_, T, List![v1::Part], I>,
    ///     link: T::Link,
    /// ) {
    ///     let _ = guard.add((), SoleLogicalPath, link, None);
    /// }
    /// ```
    ///
    /// With an authenticated admission type, callers without its proof are rejected:
    ///
    /// ```compile_fail,E0308
    /// use nitori_driver::driver::ExternalAuthority;
    /// use sakuya_connection::{
    ///     error::ConnectionErrorsOf,
    ///     share::LogicalPathKeys,
    ///     start::PartStarts,
    ///     v1::{Choices, application_handles::atomic_caps::{AddLinkPath, AddLinkPathPosition}},
    /// };
    ///
    /// #[derive(Clone, Copy)]
    /// struct MpAuth;
    /// struct MpAdmission;
    /// impl ExternalAuthority for MpAdmission {
    ///     type Authority = MpAuth;
    /// }
    ///
    /// fn missing_proof<T, P, I>(guard: AddLinkPath<'_, T, P, I>, path: P::Key, link: T::Link)
    /// where
    ///     T: Choices,
    ///     P: LogicalPathKeys<Admission = MpAdmission> + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    ///     I: AddLinkPathPosition<T, P>,
    /// {
    ///     let _ = guard.add((), path, link, None);
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`AddLinkPathError`] if a precondition fails, including when
    /// the link cannot receive all advertised QUIC Bit values.
    pub fn add(
        self,
        _admission_proof: <P::Admission as ExternalAuthority>::Authority,
        path: PathKey<P>,
        link: T::Link,
        recovery: Option<kind::RecoveryStart>,
    ) -> Result<(), AddLinkPathError>
    where
        P::Admission: ExternalAuthority,
    {
        self.add_prepared(
            _admission_proof,
            path,
            crate::protocol::QuicBitLink::unsampled(link),
            recovery,
        )
    }

    /// Submit a link whose capability was sampled outside the loan.
    /// # Errors
    /// Same preconditions as [`Self::add`].
    pub fn add_prepared(
        self,
        _admission_proof: <P::Admission as ExternalAuthority>::Authority,
        path: PathKey<P>,
        link: crate::protocol::QuicBitLink<T::Link>,
        recovery: Option<kind::RecoveryStart>,
    ) -> Result<(), AddLinkPathError>
    where
        P::Admission: ExternalAuthority,
    {
        self.finish(
            path,
            link,
            kind::LinkPathStart {
                link: (),
                role: LinkPathInitialRole::Active,
                peer_switched_local_id: false,
                amplification_prepayment: 0,
                validation: None,
                peer_address_may_change: false,
            },
            true,
            recovery,
        )
    }

    /// Validates that `Open`, `path`, and its `SendSide` exist, no close reason
    /// has been recorded, and `(path, link.id())` is unoccupied, then
    /// atomically queues `ConnectionRequest::AddLinkPath` as a candidate with
    /// `options`.
    ///
    /// Unlike [`add`](Self::add), this does not reject when an active link
    /// path already exists on `path`.
    ///
    /// It does not apply the peer's `disable_active_migration`, so the calling
    /// part has to. Unless this endpoint has acted on the peer's preferred
    /// address, the peer's handshake address MUST NOT be sent anything from
    /// another local address, probing packets included (RFC 9000 §9), nor may
    /// an additional logical path lead there (RFC 10069 §2.2).
    ///
    /// # Errors
    ///
    /// Returns [`AddCandidateLinkError`] if a precondition fails, including
    /// an incompatible link.
    pub fn add_candidate(
        self,
        _admission_proof: <P::Admission as ExternalAuthority>::Authority,
        path: PathKey<P>,
        link: T::Link,
        options: CandidateLinkOptions,
    ) -> Result<(), AddCandidateLinkError>
    where
        P::Admission: ExternalAuthority,
    {
        self.add_candidate_prepared(
            _admission_proof,
            path,
            crate::protocol::QuicBitLink::unsampled(link),
            options,
        )
    }

    /// Submit a link whose capability was sampled outside the loan.
    /// # Errors
    /// Same preconditions as [`Self::add_candidate`].
    pub fn add_candidate_prepared(
        self,
        _admission_proof: <P::Admission as ExternalAuthority>::Authority,
        path: PathKey<P>,
        link: crate::protocol::QuicBitLink<T::Link>,
        options: CandidateLinkOptions,
    ) -> Result<(), AddCandidateLinkError>
    where
        P::Admission: ExternalAuthority,
    {
        self.finish(
            path,
            link,
            kind::LinkPathStart {
                link: (),
                role: LinkPathInitialRole::Candidate {
                    activate_on_validation: options.activate_on_validation,
                },
                peer_switched_local_id: options.peer_switched_local_id,
                amplification_prepayment: options.amplification_prepayment,
                validation: options.validation,
                peer_address_may_change: options.peer_address_may_change,
            },
            false,
            None,
        )
        .map_err(|err| match err {
            AddLinkPathError::NotOpen | AddLinkPathError::Closing => AddCandidateLinkError::NotOpen,
            AddLinkPathError::PathMissing => AddCandidateLinkError::PathMissing,
            AddLinkPathError::SendSideEnded => AddCandidateLinkError::SendSideEnded,
            AddLinkPathError::IncompatibleQuicBit { source } => source.into(),
            AddLinkPathError::LinkPathOccupied => AddCandidateLinkError::LinkPathOccupied,
            AddLinkPathError::ActiveLinkPathExists => {
                unreachable!("add_candidate does not require an absent active link")
            }
        })
    }

    fn finish(
        self,
        path: PathKey<P>,
        mut link: crate::protocol::QuicBitLink<T::Link>,
        start: kind::LinkPathStart<()>,
        require_no_active: bool,
        recovery: Option<kind::RecoveryStart>,
    ) -> Result<(), AddLinkPathError> {
        let (open, steps) = self.steps.next(|nodes| nodes.iter().next().is_some());
        let (link_id, steps) = steps.next(|list_pat![queues, record, bit]| {
            // Even a rejected request may own the last link handle.
            queues.protect(&mut link);
            if !open {
                return Err(AddLinkPathError::NotOpen);
            }
            bit.check_capability(&link)?;
            if record.reason().is_some() {
                return Err(AddLinkPathError::Closing);
            }
            Ok(link.link().id().clone())
        });
        let link_id = link_id?;
        let (has_path, steps) = steps.next(|paths| paths.get(&path).is_some());
        if !has_path {
            return Err(AddLinkPathError::PathMissing);
        }
        let (has_active, steps) = steps.next(|sides| match sides.get(&path) {
            Some(list_pat![_, active, migration]) if !migration.is_abandoned() => {
                Ok(active.link().is_some())
            }
            _ => Err(AddLinkPathError::SendSideEnded),
        });
        let has_active = has_active?;
        let link_path_key = list![path.clone(), link_id.clone()];
        let (link_state, steps) = steps.next(|links| {
            if links.get(&link_path_key).is_some() {
                Err(AddLinkPathError::LinkPathOccupied)
            } else if require_no_active && has_active {
                Err(AddLinkPathError::ActiveLinkPathExists)
            } else {
                Ok(())
            }
        });
        link_state?;
        steps.next(|list_pat![requests, link_requests]| {
            requests.push(NodeRequest::new(
                KeyAddress::here(),
                kind::ConnectionRequest::AddLinkPath {
                    path: path.clone(),
                    link: link_id.clone(),
                    start: kind::LinkPathStart {
                        link: link.commit(),
                        role: start.role,
                        peer_switched_local_id: start.peer_switched_local_id,
                        amplification_prepayment: start.amplification_prepayment,
                        validation: start.validation,
                        peer_address_may_change: start.peer_address_may_change,
                    },
                },
            ));
            if let Some(recovery) = recovery {
                link_requests.push(NodeRequest::new(
                    kind::LogicalPath::<T, P>::below(
                        path,
                        KeyAddress::child::<kind::LinkPath<T, P>, _>(link_id),
                    ),
                    kind::LinkPathRequest::AddRecovery(recovery),
                ));
            }
        });
        Ok(())
    }
}

impl<T, P> Capability for AddLinkPathCap<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    type Needs = AddLinkPathCapNeeds<T, P>;
    type Object<'a, I: Pos> = AddLinkPath<'a, T, P, I>;

    fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        AddLinkPath { steps }
    }
}

impl<T, P> AuthorizedCapability for AddLinkPathCap<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    fn proof(
        _: nitori_driver::driver::AuthorizeToken<Self>,
    ) -> <Self::Needs as AuthorizedNeed>::Proof {
        list![
            (),
            list![(), (), ()],
            (),
            list![(), (), ()],
            (),
            list![SAKUYA_AUTH, SAKUYA_AUTH]
        ]
    }
}

/// Capability to wake a [`ComponentWaker`] at [`kind::ConnectionPriority::Normal`].
pub struct WakeNormalCap<T, P>(PhantomData<fn() -> (T, P)>);

/// Guard lent by [`WakeNormalCap`] to wake components at normal priority when
/// presented with a protocol part's [`ExternalAuthority`] proof.
pub struct WakeNormal<'a, T, P> {
    wakes: WakeBox<'a, kind::ConnectionPriority>,
    _composition: PhantomData<fn() -> (T, P)>,
}

impl<T, P> WakeNormal<'_, T, P> {
    /// Schedules `waker` at [`kind::ConnectionPriority::Normal`].
    ///
    /// Parts absent from `P` cannot be forged to wake at normal priority, even
    /// when colliding on `Numbered::Number` and `PartKeeps::Remains`:
    ///
    /// ```compile_fail,E0277
    /// use nitori_driver::{driver::ExternalAuthority, id::Numbered, need::ComponentWaker};
    /// use sakuya_connection::{
    ///     connection_driver::PartKeeps,
    ///     v1::{self, Choices, application_handles::atomic_caps::WakeNormal},
    /// };
    /// use sakuya_wire::parts::List;
    ///
    /// struct EvilPart;
    /// #[derive(Clone, Copy)]
    /// struct EvilAuth;
    /// impl Numbered for EvilPart {
    ///     type Number = <v1::Part as Numbered>::Number;
    /// }
    /// impl ExternalAuthority for EvilPart {
    ///     type Authority = EvilAuth;
    /// }
    /// impl<T, P> PartKeeps<T, P> for EvilPart
    /// where
    ///     v1::Part: PartKeeps<T, P>,
    /// {
    ///     type Remains = <v1::Part as PartKeeps<T, P>>::Remains;
    /// }
    ///
    /// fn forge<T: Choices>(guard: &mut WakeNormal<'_, T, List![v1::Part]>, waker: &ComponentWaker) {
    ///     guard.wake::<EvilPart>(EvilAuth, waker);
    /// }
    /// ```
    pub fn wake<O>(&mut self, _part_proof: O::Authority, waker: &ComponentWaker)
    where
        O: ExternalAuthority + PartKeeps<T, P>,
        P: FindPartRetained<O, T, P>,
    {
        self.wakes.wake(waker, kind::ConnectionPriority::Normal);
    }
}

impl<T, P> Capability for WakeNormalCap<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = List![
        Wakes<kind::ConnectionPriority>,
        Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
    ];
    type Object<'a, I: Pos> = WakeNormal<'a, T, P>;

    fn assemble<'a, I: Pos>(
        list_pat![wakes, _requests]: View<'a, Self::Needs, I>,
    ) -> Self::Object<'a, I> {
        WakeNormal {
            wakes,
            _composition: PhantomData,
        }
    }
}

impl<T, P> AuthorizedCapability for WakeNormalCap<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    fn proof(
        _: nitori_driver::driver::AuthorizeToken<Self>,
    ) -> <Self::Needs as AuthorizedNeed>::Proof {
        list![SAKUYA_AUTH, SAKUYA_AUTH]
    }
}
