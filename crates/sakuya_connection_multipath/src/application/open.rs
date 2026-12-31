use core::{future::Future, task::Poll};

use nitori_driver::{
    need::{Cap, Members as _, Mut, Ref, SequentialNeeds, Under},
    nitori_hetero::{List, list, list_pat},
};
use sakuya_connection::{
    error::ConnectionErrorsOf,
    kind::{LogicalPathAdmissions, RecoveryStart},
    share::LogicalPathKeys,
    shared::SharedConnection,
    start::PartStarts,
    v1::{
        Choices, ClientSide, CloseCauseOf,
        application_handles::{
            atomic_caps::{AddLinkPathCap, WakeNormalCap},
            capabilities::ConnectionCloseCause,
            connection::ConnectionHandle,
            entry::{ConnectionEnded, ConnectionLoan},
        },
        close::CloseReasonRecord,
        close_request::DatagramAcceptance,
        confirmation::HandshakeConfirmation,
    },
};
use sakuya_link::Link as _;
use sakuya_stream_v1::connection::ConnectionClosedError;
use sakuya_wire_multipath::path_id::PathId;
use snafu::Snafu;

use super::{
    ChoicesOf, DriverOf, LinkOf, PathAccess, PathHandle, PathOperations as _, ProtocolOf,
    path_handle,
    wait::{Waiter, wait_for},
};
use crate::{
    MULTIPATH_AUTH, MultipathChoices,
    error::MultipathNotNegotiatedError,
    paths::{
        PathAdmissions,
        claim::{OpenPathBlockedError, OpenPathError, PathConnectionIdsExhaustedError},
        handshake_address::HandshakeAddressOf,
        preferred_address::{FirstUse, LiveLinksNeed, PreferredAddressesOf},
    },
    preparation::PathTableOf,
};

/// Open additional paths of a connection, as its client (`OpenPaths`).
///
/// The host names the link a path opens over; the connection chooses the
/// path ID: the smallest it prepared and nobody took (RFC 10069 §3.1.1).
/// Opening claims that ID, asks for the path's first link path over the
/// link, active from the start, with its recovery layer, and gives the
/// path's handle ([`PathHandle`]), all in one borrow of the connection: in
/// one call of [`try_open_path`](Self::try_open_path), in one poll of
/// [`open_path`](Self::open_path). The link path is built once the
/// connection handles the requests, which may be after the handle is
/// given. An active link path may carry any frame from the start, within
/// the limits of anti-amplification and congestion control (RFC 10069
/// §3.1.2); the path's validation goes on in the connection, apart from
/// the open, and the open does not wait for it.
///
/// When the peer sent `disable_active_migration`, opening another path to
/// its handshake address fails without claiming an ID (RFC 10069 §2.2).
///
/// A link to the server's preferred address from the local address of the
/// initial path belongs to that path's migration (RFC 10069 §2.2). Until the
/// path has migrated there, opening another one fails without claiming an
/// ID. From another local address, or once the initial path is abandoned,
/// the path opens over a candidate link path instead: it only probes until
/// the address is validated (RFC 9000 §21.5.3), then becomes active. Its
/// handle is given at once; wait with
/// [`path_validated`](super::PathValidated::path_validated). If the
/// validation fails, the connection abandons the path.
///
/// Once opened, the connection manages the path. It abandons the path if
/// its last link ends before validation completes. Dropping its handles
/// does not abandon it.
///
/// Only a client opens a path (RFC 10069 §3.1): the connection handle of a
/// server does not implement it.
pub trait OpenPaths: ConnectionCloseCause + Sized {
    /// The link a path opens over.
    type Link;
    /// The future of [`open_path`](Self::open_path).
    type OpenPath<'a>: Future<Output = Result<PathHandle<Self>, OpenPathWaitError<Self::CloseCause>>>
        + 'a
    where
        Self: 'a;

    /// Open a path over `link`, once one can be opened.
    ///
    /// While the connection has no path to open ([`OpenPathBlockedError`]), it
    /// waits for one, as long as the connection is not closed. Dropped
    /// while it waits, it opens nothing and claims no path ID: the open
    /// claims the ID only in the poll that opens the path. The hints the
    /// waiting sent, such as a PATHS_BLOCKED frame, and the paths the
    /// connection prepares meanwhile, stay.
    ///
    /// # Errors
    ///
    /// [`OpenPathWaitError`] when no path can be opened by waiting: the
    /// peer forbids this address, the initial path has to migrate to it
    /// first, the connection did not negotiate multipath, cannot issue the
    /// path a connection ID, or is closed.
    fn open_path(&self, link: Self::Link) -> Self::OpenPath<'_>;

    /// Open a path over `link` now.
    ///
    /// When the connection has no path to open now, the error says why
    /// ([`TryOpenPathError::Blocked`]), and the open sends the hint the
    /// obstacle calls for, as [`open_path`](Self::open_path) does.
    ///
    /// # Errors
    ///
    /// [`TryOpenPathError`] when no path was opened.
    fn try_open_path(
        &self,
        link: Self::Link,
    ) -> Result<PathHandle<Self>, TryOpenPathError<Self::CloseCause>>;
}

/// [`OpenPaths::try_open_path`] opened no path; `C` is this endpoint's
/// reason for closing, which the connection's close reason carries.
#[derive(Debug, Clone, PartialEq, Eq, Snafu)]
pub enum TryOpenPathError<C> {
    /// The connection has no path to open now; a later change of the
    /// connection can remove the obstacle.
    #[snafu(transparent)]
    Blocked {
        /// The failure, with the obstacle.
        source: OpenPathBlockedError,
    },
    /// The new link cannot receive clear QUIC Bits as advertised.
    #[snafu(transparent)]
    IncompatibleQuicBit {
        /// The incompatible link.
        source: sakuya_connection::protocol::IncompatibleQuicBitError,
    },
    /// The connection did not negotiate multipath, so it has no additional
    /// path (RFC 10069 §2).
    #[snafu(transparent)]
    NotNegotiated {
        /// The failure.
        source: MultipathNotNegotiatedError,
    },
    /// The connection cannot issue a connection ID for the path to open,
    /// and the path cannot open without one.
    #[snafu(transparent)]
    ConnectionIdsExhausted {
        /// The failure.
        source: PathConnectionIdsExhaustedError,
    },
    /// The peer forbids additional paths to its handshake address (RFC 10069 §2.2).
    #[snafu(transparent)]
    HandshakeAddressForbidden {
        /// Why the address cannot be used.
        source: crate::paths::HandshakeAddressForbiddenError,
    },
    /// The link leads to the server's preferred address from the local
    /// address of the initial path, which has not migrated there (RFC 10069
    /// §2.2).
    #[snafu(transparent)]
    PreferredAddressRequiresMigration {
        /// Why the address cannot be used.
        source: crate::paths::PreferredAddressRequiresMigrationError,
    },
    /// The connection is closed, or closing.
    #[snafu(transparent)]
    ConnectionClosed {
        /// Why it closed.
        source: ConnectionClosedError<C>,
    },
}

/// [`OpenPaths::open_path`] opened no path, and waiting would not open
/// one; `C` is this endpoint's reason for closing, which the connection's
/// close reason carries.
#[derive(Debug, Clone, PartialEq, Eq, Snafu)]
pub enum OpenPathWaitError<C> {
    /// The new link cannot receive clear QUIC Bits as advertised.
    #[snafu(transparent)]
    IncompatibleQuicBit {
        /// The incompatible link.
        source: sakuya_connection::protocol::IncompatibleQuicBitError,
    },
    /// The connection did not negotiate multipath, so it has no additional
    /// path (RFC 10069 §2).
    #[snafu(transparent)]
    NotNegotiated {
        /// The failure.
        source: MultipathNotNegotiatedError,
    },
    /// The connection cannot issue a connection ID for the path to open,
    /// and the path cannot open without one.
    #[snafu(transparent)]
    ConnectionIdsExhausted {
        /// The failure.
        source: PathConnectionIdsExhaustedError,
    },
    /// The peer forbids additional paths to its handshake address (RFC 10069 §2.2).
    #[snafu(transparent)]
    HandshakeAddressForbidden {
        /// Why the address cannot be used.
        source: crate::paths::HandshakeAddressForbiddenError,
    },
    /// The link leads to the server's preferred address from the local
    /// address of the initial path, which has not migrated there (RFC 10069
    /// §2.2).
    #[snafu(transparent)]
    PreferredAddressRequiresMigration {
        /// Why the address cannot be used.
        source: crate::paths::PreferredAddressRequiresMigrationError,
    },
    /// The connection is closed, or closing.
    #[snafu(transparent)]
    ConnectionClosed {
        /// Why it closed.
        source: ConnectionClosedError<C>,
    },
}

crate::branches::path_branches! {
    OpenBranches<T, L>, branch {
        Connection: List![
            Ref<CloseReasonRecord<CloseCauseOf<T, L>>>,
            Ref<sakuya_connection::protocol::QuicBitState<L>>,
        ],
        Confirmation: Cap<HandshakeConfirmation>,
        LiveLinks: LiveLinksNeed<T>,
        Admissions: Under<
            DatagramAcceptance,
            List![
                Mut<PathTableOf<T>>,
                Ref<LogicalPathAdmissions<L>>,
                Ref<HandshakeAddressOf<T>>,
                Ref<PreferredAddressesOf<T>>,
            ],
        >,
        Wake: List![Mut<super::states::PathHandleStates>, Cap<WakeNormalCap<T, L>>],
        Add: Cap<AddLinkPathCap<T, L>>,
    }
}

/// What the path capabilities borrow of the connection node to open a
/// path: the close reason, the handshake's confirmation, the path table and
/// the permissions of the paths in preparation, what the host's path
/// capabilities keep with the normal wake capability, and the atomic
/// add-link-path capability.
#[doc(hidden)]
pub type OpenPathNeeds<T, L> = SequentialNeeds<OpenBranches<T, L>>;

/// Opening paths on the connection handle of a client: each call, and
/// each poll of a wait, borrows the connection once.
impl<S> OpenPaths for ConnectionHandle<S>
where
    S: SharedConnection<Composition: PathAccess>,
    ChoicesOf<S>: Choices<Side: ClientSide, Host: MultipathChoices>,
    ProtocolOf<S>: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + 'static,
{
    type Link = LinkOf<ChoicesOf<S>>;
    type OpenPath<'a>
        = impl Future<
            Output = Result<
                PathHandle<ConnectionHandle<S>>,
                OpenPathWaitError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>,
            >,
        > + 'a
    where
        Self: 'a;

    fn open_path(&self, link: LinkOf<ChoicesOf<S>>) -> Self::OpenPath<'_> {
        let mut link = Some(sakuya_connection::protocol::QuicBitLink::new(link));
        wait_for::<S, _>(self, None, move |waiter| {
            assert!(link.is_some(), "an open path is polled after it opened");
            Poll::Ready(match open::<S>(self, &mut link, Some(waiter)) {
                Ok(path) => Ok(path_handle(self, path)),
                Err(TryOpenPathError::IncompatibleQuicBit { source }) => Err(source.into()),
                Err(TryOpenPathError::Blocked { .. }) => return Poll::Pending,
                Err(TryOpenPathError::HandshakeAddressForbidden { source }) => {
                    Err(OpenPathWaitError::HandshakeAddressForbidden { source })
                }
                Err(TryOpenPathError::PreferredAddressRequiresMigration { source }) => {
                    Err(OpenPathWaitError::PreferredAddressRequiresMigration { source })
                }
                Err(TryOpenPathError::NotNegotiated { source }) => Err(source.into()),
                Err(TryOpenPathError::ConnectionIdsExhausted { source }) => Err(source.into()),
                Err(TryOpenPathError::ConnectionClosed { source }) => {
                    Err(OpenPathWaitError::ConnectionClosed { source })
                }
            })
        })
    }

    fn try_open_path(
        &self,
        link: LinkOf<ChoicesOf<S>>,
    ) -> Result<PathHandle<Self>, TryOpenPathError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>> {
        open::<S>(
            self,
            &mut Some(sakuya_connection::protocol::QuicBitLink::new(link)),
            None,
        )
        .map(|path| path_handle(self, path))
    }
}

type TryOpenResult<S> = Result<PathId, TryOpenPathError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>>;

/// Open a path over the link in `link` on `handle`'s connection, in one
/// borrow of it: the path's ID, the link taken. When no path can be opened
/// now, `waiter` is kept to be woken once one may be, and `link` stays.
fn open<S>(
    handle: &ConnectionHandle<S>,
    link: &mut Option<sakuya_connection::protocol::QuicBitLink<LinkOf<ChoicesOf<S>>>>,
    waiter: Option<Waiter<'_>>,
) -> TryOpenResult<S>
where
    S: SharedConnection<Composition: PathAccess>,
    ChoicesOf<S>: Choices<Side: ClientSide, Host: MultipathChoices>,
    ProtocolOf<S>: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + 'static,
{
    handle.lend_connection_with::<OpenPathNeeds<ChoicesOf<S>, ProtocolOf<S>>, (), _>(
        list![
            list![(), ()],
            (),
            list![(), ()],
            list![MULTIPATH_AUTH, (), (), ()],
            list![MULTIPATH_AUTH, ()],
            ()
        ],
        (),
        |loan| match loan {
            ConnectionLoan::Live(steps) => {
                let candidate = link.as_ref().expect("the link of an open");
                let ((reason, compatible), next) = steps.next(|list_pat![record, bit]| {
                    (record.reason().cloned(), bit.check_capability(candidate))
                });
                if let Some(reason) = reason {
                    if let Some(waiter) = waiter {
                        next.skip()
                            .skip()
                            .skip()
                            .next(|list_pat![states, _]| waiter.finish(states, None));
                    }
                    return Err(ConnectionClosedError::new(reason).into());
                }
                let (confirmation, next) = next.next(|confirmation| confirmation);
                let (initial, next) = next.next(DriverOf::<S>::initial_link);
                let mut hinted = false;
                let (claimed, next) = next.next(|mut tables| {
                    // invariant: the open node is there from the start of the
                    // connection until its close reason is written
                    let (_, list_pat![table, admissions, address, preferred]) =
                        tables.iter_mut().next().expect("an open connection");
                    // The link is taken only on success, which ends this open.
                    let target = candidate.link().id();
                    compatible?;
                    address.check(&target.peer)?;
                    let first_use = preferred.check(target, initial.as_ref())?;
                    let path = table
                        .claim_next(confirmation, &admissions.paths, || hinted = true)
                        .map_err(|error| -> TryOpenPathError<_> {
                            match error {
                                OpenPathError::Blocked { source } => source.into(),
                                OpenPathError::NotNegotiated { source } => source.into(),
                                OpenPathError::ConnectionIdsExhausted { source } => source.into(),
                            }
                        })?;
                    Ok((path, first_use))
                });
                let (claimed, next) = next.next(|list_pat![states, mut wake]| {
                    // The senders write the hint the open left pending.
                    if hinted && let Some(waker) = states.hint_pending() {
                        wake.wake::<crate::Part>(MULTIPATH_AUTH, &waker);
                    }
                    if let Some(waiter) = waiter {
                        if matches!(claimed, Err(TryOpenPathError::Blocked { .. })) {
                            states.keep_opener(waiter);
                        } else {
                            waiter.finish(states, None);
                        }
                    }
                    if let Ok((path, _)) = claimed {
                        states.opened_by_host(path);
                    }
                    claimed
                });
                match claimed {
                    Ok((path, first_use)) => {
                        // invariant: the caller gives the link until a path opens
                        let link = link
                            .take()
                            .expect("only the successful claim takes the link");
                        let (added, _) = next.next(|add| match first_use {
                            FirstUse::AtOnce => DriverOf::<S>::add_link_path(
                                add,
                                path,
                                link,
                                Some(RecoveryStart::default()),
                            ),
                            FirstUse::AfterValidation => {
                                DriverOf::<S>::add_candidate_link_path(add, path, link)
                            }
                        });
                        // invariant: no close reason is written, and the path
                        // was claimed in this borrow, as one whose logical path
                        // is built, that neither side abandoned and that has no
                        // link path: the table drops the path or takes it from
                        // the claimable ones in the borrow that changes any of it
                        if let Err(error) = added {
                            unreachable!("a path just claimed takes its first link path: {error}");
                        }
                        Ok(path)
                    }
                    Err(error) => Err(error),
                }
            }
            ConnectionLoan::Ended(ConnectionEnded { reason, .. }) => {
                Err(ConnectionClosedError::new(reason).into())
            }
        },
    )
}
