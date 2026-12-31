//! Atomic capability to claim a prepared path ID and queue a candidate link
//! path in one connection borrow.

use core::marker::PhantomData;

use nitori_driver::{
    capability::Capability,
    driver::{AuthorizedCapability, AuthorizedNeed, ExternalAuthority},
    need::{
        Cap, Keyed, Members as _, Mut, NeedPos, Pos, ProjectPos, Ref, SequentialNeeds, Under, View,
    },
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
    application::states::PathWakeNeeds,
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

type LogicalNeed = Under<DatagramAcceptance, Ref<PacketNumbers>>;
type SendSideNeed<T> = Under<
    DatagramAcceptance,
    List![
        Ref<PathDestinationConnectionIdsOf<T>>,
        Ref<ConnectionMigrationOf<T>>
    ],
>;
type LinkNeed = Under<DatagramAcceptance, Ref<PendingProbePings>>;
type AddNeed<T, P> = Cap<AddLinkPathCap<T, P>>;

crate::branches::path_branches! {
    ClaimBranches<T, P>, branch => Labels {
        Connection: List![
            Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
            Ref<sakuya_connection::protocol::QuicBitState<P>>,
            Ref<sakuya_connection::shared::loans::LoanQueues<T,P>>,
        ],
        Confirmation: Cap<HandshakeConfirmation>,
        LiveLinks: LiveLinksNeed<T>,
        Open: Under<
            DatagramAcceptance,
            List![
                Ref<HandshakeCancellation>,
                Ref<HandshakeAddressOf<T>>,
                Ref<PreferredAddressesOf<T>>,
                Ref<PathTableOf<T>>,
                Ref<LogicalPathAdmissions<P>>,
            ],
        >,
        Logical: LogicalNeed,
        SendSide: SendSideNeed<T>,
        Link: LinkNeed,
        Paths: Under<DatagramAcceptance, List![Mut<PathTableOf<T>>, Ref<LogicalPathAdmissions<P>>]>,
        Wake: PathWakeNeeds<T, P>,
        Add: AddNeed<T, P>,
    }
}

/// Needs borrowed by [`ClaimPathCap`].
#[doc(hidden)]
pub type ClaimPathCapNeeds<T, P> = SequentialNeeds<ClaimBranches<T, P>>;

// The key constraints only depend on the shape of the branch list. Use
// the names to project that shape even before T and P can supply a loan.
// Each call also checks that the actual need occupies that same position.
type ClaimPos<I, B> = NeedPos<<I as Pos>::Inner, branch::Labels, Ref<B>, branch::Index<B>>;

type BranchView<'a, I, T, P, N, B> =
    View<'a, N, <ClaimBranches<T, P> as ProjectPos<N, branch::Index<B>>>::At<<I as Pos>::Inner>>;

// Each short loan keeps its original lifetime. Its view is unchanged, but
// the named associated position carries the key shape into generic code.
macro_rules! claim_views {
    ($t:ident, $p:ident; $($name:ident $method:ident: $need:ty => $bound:path;)+) => {
        #[doc(hidden)]
        pub trait ClaimViews<$t, $p>: Pos
        where
            $t: Choices,
            $p: LogicalPathKeys<Key = PathId> + 'static,
        {
            $(
                type $name: $bound;

                fn $method<'a>(
                    view: BranchView<'a, Self, $t, $p, $need, branch::$name>,
                ) -> View<'a, $need, Self::$name>
                where
                    $t: Choices<Host: MultipathChoices>,
                    $p: PartStarts<$t, $p> + ConnectionErrorsOf;
            )+
        }

        impl<I: Pos, $t, $p> ClaimViews<$t, $p> for I
        where
            $t: Choices,
            $p: LogicalPathKeys<Key = PathId> + 'static,
            $(ClaimPos<I, branch::$name>: $bound,)+
        {
            $(
                type $name = ClaimPos<I, branch::$name>;

                fn $method<'a>(
                    view: BranchView<'a, Self, $t, $p, $need, branch::$name>,
                ) -> View<'a, $need, Self::$name>
                where
                    $t: Choices<Host: MultipathChoices>,
                    $p: PartStarts<$t, $p> + ConnectionErrorsOf,
                {
                    view
                }
            )+
        }
    };
}

claim_views! {
    T, P;
    LiveLinks live_links: LiveLinksNeed<T> => Pos<Shape = Keyed<PathId>>;
    Logical logical: LogicalNeed => Pos<Shape = Keyed<PathId>>;
    SendSide send_side: SendSideNeed<T> => Pos<Shape = Keyed<PathId>>;
    Link link: LinkNeed => Pos<Shape = Keyed<List![PathId, LinkIdOf<T>]>>;
}

/// Checks the keys of the short loans and the nested add-link capability
/// by branch name. A caller of [`ClaimPath`] only needs this bound.
#[doc(hidden)]
pub trait ClaimPathPosition<T, P>: ClaimViews<T, P>
where
    T: Choices,
    P: LogicalPathKeys<Key = PathId> + 'static,
{
    fn add_candidate(
        guard: BranchView<'_, Self, T, P, AddNeed<T, P>, branch::Add>,
        proof: crate::MultipathAuth,
        path: PathId,
        candidate: sakuya_connection::protocol::QuicBitLink<T::Link>,
        options: CandidateLinkOptions,
    ) -> Result<(), AddCandidateLinkError>
    where
        T: Choices<Host: MultipathChoices>,
        P: LogicalPathKeys<Admission = PathAdmissions> + PartStarts<T, P> + ConnectionErrorsOf;
}

impl<I: ClaimViews<T, P>, T, P> ClaimPathPosition<T, P> for I
where
    T: Choices,
    P: LogicalPathKeys<Key = PathId> + 'static,
    // Cap lends the guard at the inner position of its branch.
    <ClaimPos<I, branch::Add> as Pos>::Inner: AddLinkPathPosition<T, P>,
{
    fn add_candidate(
        guard: BranchView<'_, Self, T, P, AddNeed<T, P>, branch::Add>,
        proof: crate::MultipathAuth,
        path: PathId,
        candidate: sakuya_connection::protocol::QuicBitLink<T::Link>,
        options: CandidateLinkOptions,
    ) -> Result<(), AddCandidateLinkError>
    where
        T: Choices<Host: MultipathChoices>,
        P: LogicalPathKeys<Admission = PathAdmissions> + PartStarts<T, P> + ConnectionErrorsOf,
    {
        guard.add_candidate_prepared(proof, path, candidate, options)
    }
}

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
        let ((reason, check, candidate), next) =
            self.steps.next(|list_pat![record, bit, queues]| {
                let candidate = queues.admit(link);
                (
                    record.reason().cloned(),
                    bit.check_capability(&candidate),
                    candidate,
                )
            });
        if let Some(reason) = reason {
            return Err(ConnectionClosedError::new(reason).into());
        }
        let (confirmation, next) = next.next(|confirmation| confirmation);
        let (initial, next) = next.next(|sides| {
            let sides = <I as ClaimViews<T, P>>::live_links(sides);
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
        let (has_logical, next) = next.next(|logicals| {
            let logicals = <I as ClaimViews<T, P>>::logical(logicals);
            check_path.is_none_or(|path| logicals.get(&path).is_some())
        });
        if !has_logical {
            return Err(ClaimNextAndAddError::AddLink {
                source: AddCandidateLinkError::PathMissing,
            });
        }
        let (side_live, next) = next.next(|sides| {
            let sides = <I as ClaimViews<T, P>>::send_side(sides);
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
            let links = <I as ClaimViews<T, P>>::link(links);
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
        let (_, next) = next.next(|list_pat![states, waker, wake]| {
            if hinted {
                states.hint_pending(waker, wake);
            }
        });
        let path = claimed?;
        next.next(|add| I::add_candidate(add, MULTIPATH_AUTH, path, candidate, options))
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
        let ((reason, check, candidate), next) =
            self.steps.next(|list_pat![record, bit, queues]| {
                let candidate = queues.admit(link);
                (
                    record.reason().cloned(),
                    bit.check_capability(&candidate),
                    candidate,
                )
            });
        if let Some(reason) = reason {
            return Err(ConnectionClosedError::new(reason).into());
        }
        let next = next.skip();
        let (initial, next) = next.next(|sides| {
            let sides = <I as ClaimViews<T, P>>::live_links(sides);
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
        let (has_logical, next) = next.next(|logicals| {
            let logicals = <I as ClaimViews<T, P>>::logical(logicals);
            !can_claim || logicals.get(&path).is_some()
        });
        if !has_logical {
            return Err(ClaimAndAddError::AddLink {
                source: AddCandidateLinkError::PathMissing,
            });
        }
        let (side_live, next) = next.next(|sides| {
            let sides = <I as ClaimViews<T, P>>::send_side(sides);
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
        let (occupied, next) = next.next(|links| {
            let links = <I as ClaimViews<T, P>>::link(links);
            can_claim && links.get(&list![path, link_id.clone()]).is_some()
        });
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
        let (_, next) = next.next(|list_pat![states, _, _]| states.wake_openers());
        next.next(|add| I::add_candidate(add, MULTIPATH_AUTH, path, candidate, options))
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
    fn proof(
        _: nitori_driver::driver::AuthorizeToken<Self>,
    ) -> <Self::Needs as AuthorizedNeed>::Proof {
        list![
            list![(), (), ()],
            (),
            list![(), ()],
            list![(), (), (), (), ()],
            (),
            list![(), ()],
            (),
            list![MULTIPATH_AUTH, ()],
            list![MULTIPATH_AUTH, (), ()],
            ()
        ]
    }
}
