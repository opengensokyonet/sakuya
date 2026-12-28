//! Atomic capability to claim a prepared path ID and queue a candidate link
//! path in one connection borrow.

use core::marker::PhantomData;

use nitori_driver::{
    capability::Capability,
    driver::{AuthorizedCapability, AuthorizedNeed, ExternalAuthority},
    need::{Cap, Members as _, Mut, Pos, Ref, SequentialNeeds, Under, View},
    nitori_hetero::{List, list, list_pat},
};
use sakuya_connection::{
    clock::LinkIdOf,
    connection_driver::{FindPartRetained, PartKeeps},
    error::ConnectionErrorsOf,
    kind::LogicalPathAdmissions,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, ClientSide, CloseCauseOf,
        application_handles::atomic_caps::{
            AddCandidateLinkError, AddLinkPathCap, AddLinkPathPosition, CandidateLinkOptions,
            WakeNormalCap,
        },
        close::CloseReasonRecord,
        close_request::DatagramAcceptance,
        confirmation::HandshakeConfirmation,
        connection_ids::PathDestinationConnectionIdsOf,
        driver_declarations::{HandshakeCancellation, PacketNumbers},
        migration::rules::ConnectionMigrationOf,
        send::PendingProbePings,
    },
};
use sakuya_link::Link as _;
use sakuya_stream_v1::connection::ConnectionClosedError;
use sakuya_wire_multipath::path_id::PathId;
use snafu::ResultExt as _;

use crate::{
    MULTIPATH_AUTH, MultipathChoices,
    application::states::PathHandleStates,
    paths::{
        PathAdmissions,
        claim::{ClaimPathError, OpenPathError},
        handshake_address::HandshakeAddressOf,
        preferred_address::{LiveLinksNeed, PreferredAddressesOf, live_link},
    },
    preparation::PathTableOf,
};

mod claim_cap_error {
    use sakuya_connection::v1::application_handles::atomic_caps::AddCandidateLinkError;
    use sakuya_stream_v1::connection::ConnectionClosedError;
    use snafu::Snafu;

    use super::{ClaimPathError, OpenPathError};

    /// Errors returned by [`ClaimPath::claim_next_and_add`](super::ClaimPath::claim_next_and_add).
    #[derive(Clone, Debug, PartialEq, Eq, Snafu)]
    #[snafu(module(claim_next_and_add_error), visibility(pub(crate)))]
    pub enum ClaimNextAndAddError<C> {
        /// The peer forbids additional paths to its handshake address (RFC 10069 §2.2).
        #[snafu(transparent)]
        HandshakeAddressForbidden {
            /// Why the address cannot be used.
            source: crate::paths::HandshakeAddressForbiddenError,
        },
        /// The link leads to the server's preferred address from the local
        /// address of the initial path, which has not migrated there (RFC
        /// 10069 §2.2).
        #[snafu(transparent)]
        PreferredAddressRequiresMigration {
            /// Why the address cannot be used.
            source: crate::paths::PreferredAddressRequiresMigrationError,
        },
        /// The connection is closed or closing.
        #[snafu(transparent)]
        ConnectionClosed {
            /// Why the connection closed.
            source: ConnectionClosedError<C>,
        },
        /// Claiming the next prepared path failed.
        #[snafu(display("failed to claim the next prepared path"))]
        Claim {
            /// Why claiming failed.
            source: OpenPathError,
        },
        /// Queuing the candidate link path failed.
        #[snafu(display("failed to queue the candidate link path"))]
        AddLink {
            /// Why queuing the link path failed.
            source: AddCandidateLinkError,
        },
    }

    /// Errors returned by [`ClaimPath::claim_and_add`](super::ClaimPath::claim_and_add).
    #[derive(Clone, Debug, PartialEq, Eq, Snafu)]
    #[snafu(module(claim_and_add_error), visibility(pub(crate)))]
    pub enum ClaimAndAddError<C> {
        /// The peer forbids additional paths to its handshake address (RFC 10069 §2.2).
        #[snafu(transparent)]
        HandshakeAddressForbidden {
            /// Why the address cannot be used.
            source: crate::paths::HandshakeAddressForbiddenError,
        },
        /// The link leads to the server's preferred address from the local
        /// address of the initial path, which has not migrated there (RFC
        /// 10069 §2.2).
        #[snafu(transparent)]
        PreferredAddressRequiresMigration {
            /// Why the address cannot be used.
            source: crate::paths::PreferredAddressRequiresMigrationError,
        },
        /// The connection is closed or closing.
        #[snafu(transparent)]
        ConnectionClosed {
            /// Why the connection closed.
            source: ConnectionClosedError<C>,
        },
        /// Claiming the named path failed.
        #[snafu(display("failed to claim the path"))]
        Claim {
            /// Why claiming failed.
            source: ClaimPathError,
        },
        /// Queuing the candidate link path failed.
        #[snafu(display("failed to queue the candidate link path"))]
        AddLink {
            /// Why queuing the link path failed.
            source: AddCandidateLinkError,
        },
    }
}

pub use claim_cap_error::{ClaimAndAddError, ClaimNextAndAddError};
use claim_cap_error::{claim_and_add_error, claim_next_and_add_error};

/// Position bounds required by [`ClaimPath`].
#[doc(hidden)]
pub trait ClaimPathPosition<T, P>:
    Pos<
    Inner: Pos<
        Tail: Pos<
            Tail: Pos<
                Head: Pos<Shape = nitori_driver::need::Keyed<PathId>>,
                Tail: Pos<
                    Tail: Pos<
                        Head: Pos<Shape = nitori_driver::need::Keyed<PathId>>,
                        Tail: Pos<
                            Head: Pos<Shape = nitori_driver::need::Keyed<PathId>>,
                            Tail: Pos<
                                Head: Pos<
                                    Shape = nitori_driver::need::Keyed<List![PathId, LinkIdOf<T>]>,
                                >,
                                Tail: Pos<
                                    Tail: Pos<
                                        Tail: Pos<Head: Pos<Inner: AddLinkPathPosition<T, P>>>,
                                    >,
                                >,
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
    P: LogicalPathKeys<Key = PathId> + 'static,
{
}

impl<I, T, P> ClaimPathPosition<T, P> for I
where
    T: Choices,
    P: LogicalPathKeys<Key = PathId> + 'static,
    I: Pos<
        Inner: Pos<
            Tail: Pos<
                Tail: Pos<
                    Head: Pos<Shape = nitori_driver::need::Keyed<PathId>>,
                    Tail: Pos<
                        Tail: Pos<
                            Head: Pos<Shape = nitori_driver::need::Keyed<PathId>>,
                            Tail: Pos<
                                Head: Pos<Shape = nitori_driver::need::Keyed<PathId>>,
                                Tail: Pos<
                                    Head: Pos<
                                        Shape = nitori_driver::need::Keyed<
                                            List![PathId, LinkIdOf<T>],
                                        >,
                                    >,
                                    Tail: Pos<
                                        Tail: Pos<
                                            Tail: Pos<Head: Pos<Inner: AddLinkPathPosition<T, P>>>,
                                        >,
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

/// Needs borrowed by [`ClaimPathCap`].
#[doc(hidden)]
pub type ClaimPathCapNeeds<T, P> = SequentialNeeds<
    List![
        List![Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,Ref<sakuya_connection::protocol::QuicBitState<P>>],
        Cap<HandshakeConfirmation>,
        LiveLinksNeed<T>,
        Under<
            DatagramAcceptance,
            List![
                Ref<HandshakeCancellation>,
                Ref<HandshakeAddressOf<T>>,
                Ref<PreferredAddressesOf<T>>,
                Ref<PathTableOf<T>>,
                Ref<LogicalPathAdmissions<P>>,
            ],
        >,
        Under<DatagramAcceptance, Ref<PacketNumbers>>,
        Under<
            DatagramAcceptance,
            List![
                Ref<PathDestinationConnectionIdsOf<T>>,
                Ref<ConnectionMigrationOf<T>>,
            ],
        >,
        Under<DatagramAcceptance, Ref<PendingProbePings>>,
        Under<DatagramAcceptance, List![Mut<PathTableOf<T>>, Ref<LogicalPathAdmissions<P>>]>,
        List![Mut<PathHandleStates>, Cap<WakeNormalCap<T, P>>],
        Cap<AddLinkPathCap<T, P>>,
    ],
>;

/// Capability to atomically claim a prepared multipath ID and queue its first
/// candidate link path in a single connection borrow.
pub struct ClaimPathCap<T, P>(PhantomData<fn() -> (T, P)>);

/// Guard lent by [`ClaimPathCap`] to claim a prepared path and queue a
/// candidate link path.
pub struct ClaimPath<
    'a,
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + 'static,
    I: Pos,
> {
    steps: View<'a, ClaimPathCapNeeds<T, P>, I>,
}

impl<T, P, I> ClaimPath<'_, T, P, I>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + 'static,
    I: ClaimPathPosition<T, P>,
{
    /// Claims the smallest prepared path ID for a client and queues a
    /// candidate link path over `link` with `options`, waking senders if a
    /// limit/blocked hint became pending.
    ///
    /// Parts absent from `P` cannot forge access, even when colliding on
    /// `Numbered::Number` and `PartKeeps::Remains`:
    ///
    /// ```compile_fail,E0277
    /// use nitori_driver::{driver::ExternalAuthority, id::Numbered};
    /// use sakuya_connection::{
    ///     connection_driver::PartKeeps,
    ///     error::ConnectionErrorsOf,
    ///     share::LogicalPathKeys,
    ///     start::PartStarts,
    ///     v1::{
    ///         self, Choices, ClientSide,
    ///         application_handles::atomic_caps::CandidateLinkOptions,
    ///     },
    /// };
    /// use sakuya_connection_multipath::{
    ///     self as multipath, MultipathChoices,
    ///     paths::{ClaimPath, ClaimPathPosition, PathAdmissions},
    /// };
    /// use sakuya_wire::parts::List;
    /// use sakuya_wire_multipath::path_id::PathId;
    ///
    /// struct EvilPart;
    /// #[derive(Clone, Copy)]
    /// struct EvilAuth;
    /// impl Numbered for EvilPart {
    ///     type Number = <multipath::Part as Numbered>::Number;
    /// }
    /// impl ExternalAuthority for EvilPart {
    ///     type Authority = EvilAuth;
    /// }
    /// impl<T, P> PartKeeps<T, P> for EvilPart
    /// where
    ///     multipath::Part: PartKeeps<T, P>,
    /// {
    ///     type Remains = <multipath::Part as PartKeeps<T, P>>::Remains;
    /// }
    ///
    /// type Parts = List![v1::Part, multipath::Part];
    ///
    /// fn forge<T, I>(guard: ClaimPath<'_, T, Parts, I>, link: T::Link)
    /// where
    ///     T: Choices<Side: ClientSide, Host: MultipathChoices>,
    ///     Parts: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
    ///         + PartStarts<T, Parts>
    ///         + ConnectionErrorsOf
    ///         + 'static,
    ///     I: ClaimPathPosition<T, Parts>,
    /// {
    ///     let _ = guard.claim_next_and_add::<EvilPart>(
    ///         EvilAuth,
    ///         link,
    ///         CandidateLinkOptions::auto_activate(),
    ///     );
    /// }
    /// ```
    ///
    /// Server endpoints cannot call `claim_next_and_add`:
    ///
    /// ```compile_fail,E0277
    /// use sakuya_connection::{
    ///     error::ConnectionErrorsOf,
    ///     share::LogicalPathKeys,
    ///     start::PartStarts,
    ///     v1::{
    ///         self, Choices, Server,
    ///         application_handles::atomic_caps::CandidateLinkOptions,
    ///         state_choices::StateSide,
    ///     },
    /// };
    /// use sakuya_connection_multipath::{
    ///     self as multipath, MultipathChoices,
    ///     paths::{ClaimPath, ClaimPathPosition, PathAdmissions},
    /// };
    /// use sakuya_wire::parts::List;
    /// use sakuya_wire_multipath::path_id::PathId;
    ///
    /// type Parts = List![v1::Part, multipath::Part];
    ///
    /// fn server_cannot_claim_next<T, E, Ti, I>(
    ///     guard: ClaimPath<'_, T, Parts, I>,
    ///     link: T::Link,
    /// ) where
    ///     T: Choices<Side = Server<E, Ti>, Host: MultipathChoices>,
    ///     Server<E, Ti>: sakuya_connection::v1::Side
    ///         + sakuya_connection::v1::common_choices::CommonSide
    ///         + StateSide,
    ///     Parts: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
    ///         + PartStarts<T, Parts>
    ///         + ConnectionErrorsOf
    ///         + 'static,
    ///     I: ClaimPathPosition<T, Parts>,
    /// {
    ///     let _ = guard.claim_next_and_add::<multipath::Part>(
    ///         todo!(),
    ///         link,
    ///         CandidateLinkOptions::auto_activate(),
    ///     );
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`ClaimNextAndAddError`] if the connection is closed/closing,
    /// the peer forbids this address, the initial path has to migrate to it
    /// first, no path could be claimed now, or
    /// queuing the candidate link path failed.
    pub fn claim_next_and_add<O>(
        self,
        _part_proof: O::Authority,
        link: T::Link,
        options: CandidateLinkOptions,
    ) -> Result<PathId, ClaimNextAndAddError<CloseCauseOf<T, P>>>
    where
        T::Side: ClientSide,
        O: ExternalAuthority + PartKeeps<T, P>,
        P: FindPartRetained<O, T, P> + FindPartRetained<crate::Part, T, P>,
    {
        let candidate = sakuya_connection::protocol::QuicBitLink::admitted(link);
        let ((reason, check), next) = self.steps.next(|list_pat![record, bit]| {
            (record.reason().cloned(), bit.check_capability(&candidate))
        });
        if let Some(reason) = reason {
            return Err(ConnectionClosedError::new(reason).into());
        }
        let (confirmation, next) = next.next(|confirmation| confirmation);
        let (initial, next) = next.next(|sides| {
            let list_pat![migration, active] = sides.get(&PathId::ZERO)?;
            live_link::<T>(migration, active)
        });
        check.map_err(|source| ClaimNextAndAddError::AddLink {
            source: source.into(),
        })?;
        let link_id = candidate.link().id().clone();
        let (check_path, next) = next.next(|open_nodes| {
            let Some((_, list_pat![_, address, preferred, table, admissions])) =
                open_nodes.iter().next()
            else {
                return Err(ClaimNextAndAddError::AddLink {
                    source: AddCandidateLinkError::NotOpen,
                });
            };
            address.check(&link_id.peer)?;
            // The first link path is a candidate, which only probes.
            preferred.check(&link_id, initial.as_ref())?;
            let check = (confirmation == HandshakeConfirmation::Confirmed)
                .then(|| table.peek_next_claimable())
                .flatten()
                .filter(|path| {
                    !admissions.paths.pending.contains(path)
                        && !table
                            .paths()
                            .is_some_and(|paths| paths.lacks_first_peer_id(*path))
                });
            Ok(check)
        });
        let check_path = check_path?;
        let (has_logical, next) =
            next.next(|logicals| check_path.is_none_or(|path| logicals.get(&path).is_some()));
        if !has_logical {
            return Err(ClaimNextAndAddError::AddLink {
                source: AddCandidateLinkError::PathMissing,
            });
        }
        let (side_live, next) = next.next(|sides| {
            check_path.is_none_or(|path| match sides.get(&path) {
                Some(list_pat![_, migration]) => !migration.is_abandoned(),
                None => false,
            })
        });
        if !side_live {
            return Err(ClaimNextAndAddError::AddLink {
                source: AddCandidateLinkError::SendSideEnded,
            });
        }
        let (occupied, next) = next.next(|links| {
            check_path.is_some_and(|path| links.get(&list![path, link_id.clone()]).is_some())
        });
        if occupied {
            return Err(ClaimNextAndAddError::AddLink {
                source: AddCandidateLinkError::LinkPathOccupied,
            });
        }
        let mut hinted = false;
        let (claimed, next) = next.next(|mut tables| {
            let Some((_, list_pat![table, admissions])) = tables.iter_mut().next() else {
                return Err(ClaimNextAndAddError::AddLink {
                    source: AddCandidateLinkError::NotOpen,
                });
            };
            table
                .claim_next(confirmation, &admissions.paths, || hinted = true)
                .context(claim_next_and_add_error::ClaimSnafu)
        });
        let (_, next) = next.next(|list_pat![states, mut wake]| {
            if hinted && let Some(waker) = states.hint_pending() {
                wake.wake::<crate::Part>(MULTIPATH_AUTH, &waker);
            }
        });
        let path = claimed?;
        next.next(|add| add.add_candidate_prepared(MULTIPATH_AUTH, path, candidate, options))
            .0
            .context(claim_next_and_add_error::AddLinkSnafu)?;
        Ok(path)
    }

    /// Claims the named prepared `path` ID (on either client or server) and
    /// queues its first candidate link path over `link` with `options`.
    ///
    /// Parts absent from `P` cannot forge access, even when colliding on
    /// `Numbered::Number` and `PartKeeps::Remains`:
    ///
    /// ```compile_fail,E0277
    /// use nitori_driver::{driver::ExternalAuthority, id::Numbered};
    /// use sakuya_connection::{
    ///     connection_driver::PartKeeps,
    ///     error::ConnectionErrorsOf,
    ///     share::LogicalPathKeys,
    ///     start::PartStarts,
    ///     v1::{self, Choices, application_handles::atomic_caps::CandidateLinkOptions},
    /// };
    /// use sakuya_connection_multipath::{
    ///     self as multipath, MultipathChoices,
    ///     paths::{ClaimPath, ClaimPathPosition, PathAdmissions},
    /// };
    /// use sakuya_wire::parts::List;
    /// use sakuya_wire_multipath::path_id::PathId;
    ///
    /// struct EvilPart;
    /// #[derive(Clone, Copy)]
    /// struct EvilAuth;
    /// impl Numbered for EvilPart {
    ///     type Number = <multipath::Part as Numbered>::Number;
    /// }
    /// impl ExternalAuthority for EvilPart {
    ///     type Authority = EvilAuth;
    /// }
    /// impl<T, P> PartKeeps<T, P> for EvilPart
    /// where
    ///     multipath::Part: PartKeeps<T, P>,
    /// {
    ///     type Remains = <multipath::Part as PartKeeps<T, P>>::Remains;
    /// }
    ///
    /// type Parts = List![v1::Part, multipath::Part];
    ///
    /// fn forge<T, I>(guard: ClaimPath<'_, T, Parts, I>, path: PathId, link: T::Link)
    /// where
    ///     T: Choices<Host: MultipathChoices>,
    ///     Parts: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
    ///         + PartStarts<T, Parts>
    ///         + ConnectionErrorsOf
    ///         + 'static,
    ///     I: ClaimPathPosition<T, Parts>,
    /// {
    ///     let _ = guard.claim_and_add::<EvilPart>(
    ///         EvilAuth,
    ///         path,
    ///         link,
    ///         CandidateLinkOptions::probe_only(),
    ///     );
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`ClaimAndAddError`] if the connection is closed/closing,
    /// the peer forbids this address, the initial path has to migrate to it
    /// first, `path` could not be claimed, or
    /// queuing the candidate link path failed.
    pub fn claim_and_add<O>(
        self,
        _part_proof: O::Authority,
        path: PathId,
        link: T::Link,
        options: CandidateLinkOptions,
    ) -> Result<(), ClaimAndAddError<CloseCauseOf<T, P>>>
    where
        O: ExternalAuthority + PartKeeps<T, P>,
        P: FindPartRetained<O, T, P>,
    {
        let candidate = sakuya_connection::protocol::QuicBitLink::admitted(link);
        let ((reason, check), next) = self.steps.next(|list_pat![record, bit]| {
            (record.reason().cloned(), bit.check_capability(&candidate))
        });
        if let Some(reason) = reason {
            return Err(ConnectionClosedError::new(reason).into());
        }
        let next = next.skip();
        let (initial, next) = next.next(|sides| {
            let list_pat![migration, active] = sides.get(&PathId::ZERO)?;
            live_link::<T>(migration, active)
        });
        check.map_err(|source| ClaimAndAddError::AddLink {
            source: source.into(),
        })?;
        let link_id = candidate.link().id().clone();
        let (can_claim, next) = next.next(|open_nodes| {
            let Some((_, list_pat![_, address, preferred, table, admissions])) =
                open_nodes.iter().next()
            else {
                return Err(ClaimAndAddError::AddLink {
                    source: AddCandidateLinkError::NotOpen,
                });
            };
            if path != PathId::ZERO {
                address.check(&link_id.peer)?;
                preferred.check(&link_id, initial.as_ref())?;
            }
            Ok(table.can_claim(path, &admissions.paths))
        });
        let can_claim = can_claim?;
        let (has_logical, next) = next.next(|logicals| !can_claim || logicals.get(&path).is_some());
        if !has_logical {
            return Err(ClaimAndAddError::AddLink {
                source: AddCandidateLinkError::PathMissing,
            });
        }
        let (side_live, next) = next.next(|sides| {
            !can_claim
                || match sides.get(&path) {
                    Some(list_pat![_, migration]) => !migration.is_abandoned(),
                    None => false,
                }
        });
        if !side_live {
            return Err(ClaimAndAddError::AddLink {
                source: AddCandidateLinkError::SendSideEnded,
            });
        }
        let (occupied, next) =
            next.next(|links| can_claim && links.get(&list![path, link_id.clone()]).is_some());
        if occupied {
            return Err(ClaimAndAddError::AddLink {
                source: AddCandidateLinkError::LinkPathOccupied,
            });
        }
        let (claimed, next) = next.next(|mut tables| {
            let Some((_, list_pat![table, admissions])) = tables.iter_mut().next() else {
                return Err(ClaimAndAddError::AddLink {
                    source: AddCandidateLinkError::NotOpen,
                });
            };
            table
                .claim(path, &admissions.paths)
                .context(claim_and_add_error::ClaimSnafu)
        });
        claimed?;
        // A claim by ID can take the smallest prepared path even while
        // opens are waiting for its first peer ID.
        let (_, next) = next.next(|list_pat![states, _]| states.wake_openers());
        next.next(|add| add.add_candidate_prepared(MULTIPATH_AUTH, path, candidate, options))
            .0
            .context(claim_and_add_error::AddLinkSnafu)
    }
}

impl<T, P> Capability for ClaimPathCap<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + 'static,
{
    type Needs = ClaimPathCapNeeds<T, P>;
    type Object<'a, I: Pos> = ClaimPath<'a, T, P, I>;

    fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        ClaimPath { steps }
    }
}

impl<T, P> AuthorizedCapability for ClaimPathCap<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + 'static,
{
    fn proof() -> <Self::Needs as AuthorizedNeed>::Proof {
        list![
            list![(), ()],
            (),
            list![(), ()],
            list![(), (), (), (), ()],
            (),
            list![(), ()],
            (),
            list![MULTIPATH_AUTH, ()],
            list![MULTIPATH_AUTH, ()],
            ()
        ]
    }
}
