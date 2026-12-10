//! The connection as the host drives it on the nitori driver
//! ([`ConnectionDriver`]): the driver of the composition's tree, with what
//! the application's handles still read once the tree ended.
//!
//! The tree ends when its root ends, when the future that drives the
//! connection is dropped, or after a panic through one of the driver's
//! entries. In each case what the connection handle reads stays outside
//! the tree: the root's end hook hands it over, and after a panic, where
//! no end hook runs, the component hands it over as it is dropped with the
//! tree. A panic in an operation from outside (a handle's) does not reach
//! the future that drives the connection: the driver wakes that future, so
//! that its next poll drops the tree and wakes the handles that wait.

mod host;
mod kept;

pub use host::NativeComposition;
#[doc(hidden)]
pub use kept::{
    FindPartKept, PartKeeps, PartsKeep, PartsKeptOf, PartsRetain, RetainPart, part_kept,
};

use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};

use nitori_driver::{
    call::{ClockOf, Composition, PartsOf, RootOf},
    component::ArgsOf,
    driver::{Driver, Lend, Lent, OperateError, OperationSet, OperationView},
    need::{Mut, Need, Ref},
    structure::{KeyAddress, KindFor, NodeKind},
};

use crate::{
    error::ConnectionErrorsOf,
    kind::{self, ConnectionPriority, StartInitialPath, start_initial_path},
    share::{LogicalPathKeys, PathKey},
    shared::DrivenFromOutside,
    start::PartStarts,
    v1::{
        self, ApplicationErrorOf, CloseCauseOf,
        application_handles::connection::{ConnectionHandleStateOf, RetainedHandleStateOf},
        close::CloseReasonRecord,
        close_request::CloseRequestCell,
    },
};

/// A composition whose root is a connection of version 1
/// (`ConnectionComposition`): the choices and the list of protocol parts
/// of its root, and the connection's priorities.
#[doc(hidden)]
pub trait ConnectionComposition: Composition {
    /// The choices of the connection.
    type Choices: v1::Choices;
    /// The connection's list of protocol parts.
    type Protocol: LogicalPathKeys
        + PartStarts<Self::Choices, Self::Protocol>
        + PartsKeep<Self::Choices, Self::Protocol>
        + ConnectionErrorsOf
        + 'static;
}

impl<Q, T, P> ConnectionComposition for Q
where
    Q: Composition<Root = kind::Connection<T, P>, Priority = ConnectionPriority>,
    T: v1::Choices,
    P: LogicalPathKeys + PartStarts<T, P> + PartsKeep<T, P> + ConnectionErrorsOf + 'static,
{
    type Choices = T;
    type Protocol = P;
}

/// The operations of a connection's composition that the driver lends
/// in `scoped` loans (`ConnectionOperations`), since external lending does
/// not reach every reaction they fire. `__v1_native_calls!` implements it.
#[doc(hidden)]
pub trait ConnectionOperations: ConnectionComposition {
    /// Record the application's close with `error` and begin closing, as
    /// [`close_in_driver`](crate::v1::close_request::close_in_driver) does.
    fn close_application(
        driver: &mut Driver<Self>,
        error: ApplicationErrorOf<Self::Choices>,
    ) -> Result<Option<()>, OperateError>;
}

/// What the driver lends at the root when it is made: the connection
/// handle's state and close record, to keep their values outside the tree,
/// and the cell of the application's close request.
type RootRecords<T, P> = ::nitori_driver::nitori_hetero::List![
    Mut<ConnectionHandleStateOf<T, P>>,
    Mut<CloseReasonRecord<CloseCauseOf<T, P>>>,
    Ref<CloseRequestCell<ApplicationErrorOf<T>>>,
];

/// Where the composition `Q` lends the requests that start the first path.
type StartPosition<Q, T, P> = <Q as Lend<kind::Connection<T, P>, StartInitialPath<T, P>>>::Position;

/// The connection's driver (`ConnectionDriver`): a future that runs the
/// composition `Q`'s tree until its root ends, and lends the tree's nodes
/// to operations from outside it, such as the application's handles.
///
/// The application's close request ([`CloseRequestCell`]) is applied at
/// the start of every poll, before any call. A request made while a poll
/// runs wakes the future, and the next poll applies it.
///
/// The connection handle's records stay readable after the tree ended
/// ([`remains`](Self::remains)): the reason the connection closed for,
/// the handshake's facts and the identities and ends of the layers whose
/// handles were given. After a panic through an entry the reason is
/// `Aborted(Panicked)` unless the close record already had one. What
/// the protocol parts keep outside the tree stays readable too
/// ([`parts_kept`](Self::parts_kept)).
pub struct ConnectionDriver<Q: ConnectionComposition> {
    /// The driver, until the future that drives the connection is dropped.
    driver: Option<Driver<Q>>,
    kept: RetainedHandleStateOf<Q::Choices, Q::Protocol>,
    /// The protocol parts' slots, taken as the driver was made.
    parts_kept: PartsKeptOf<Q::Choices, Q::Protocol>,
    close: CloseRequestCell<ApplicationErrorOf<Q::Choices>>,
    /// The waker of the last poll, woken after a panic in an operation.
    outer: Option<Waker>,
}

impl<Q, T, P> ConnectionDriver<Q>
where
    Q: Composition<Root = kind::Connection<T, P>, Priority = ConnectionPriority>
        + ConnectionComposition<Choices = T, Protocol = P>
        + Lend<kind::Connection<T, P>, RootRecords<T, P>>
        + Lend<kind::Connection<T, P>, StartInitialPath<T, P>>,
    kind::Connection<T, P>: KindFor<PartsOf<Q>>,
    T: v1::Choices,
    P: LogicalPathKeys + PartStarts<T, P> + PartsRetain<T, P, Q> + ConnectionErrorsOf + 'static,
{
    /// The driver of a new connection: its root built from `start` and
    /// the parts' arguments `args`, read on `clock`, with the logical path
    /// `path` and its active link path over `link` asked for before the
    /// first poll.
    pub fn new(
        clock: ClockOf<Q>,
        start: <kind::Connection<T, P> as NodeKind>::Start,
        args: ArgsOf<PartsOf<Q>>,
        path: PathKey<P>,
        link: T::Link,
    ) -> Self {
        let mut driver = Driver::new(clock, start, args, ConnectionPriority::Normal);
        let root = KeyAddress::here();
        let lent = driver.lend::<_, RootRecords<T, P>, _>(
            &root,
            |::nitori_driver::nitori_hetero::list_pat![state, record, close]| {
                let kept = state.retain_after_end();
                record.retain_reason(kept.close_record_slot());
                (kept, close.clone())
            },
        );
        let (kept, close) = match lent {
            Ok(Some(records)) => records,
            // A panic in `Driver::new` unwinds out of it, and no reaction
            // to the root's start ends a connection: a fresh driver has
            // its root.
            Ok(None) | Err(_) => unreachable!("a fresh connection driver has its root"),
        };
        let parts_kept = P::retain(&mut driver);
        let started = driver.lend::<_, StartInitialPath<T, P>, _>(&root, |requests| {
            start_initial_path::<T, P, StartPosition<Q, T, P>>(requests, path, link);
        });
        debug_assert_eq!(
            started,
            Ok(Some(())),
            "the root is there until the first poll"
        );
        Self {
            driver: Some(driver),
            kept,
            parts_kept,
            close,
            outer: None,
        }
    }
}

impl<Q: ConnectionComposition> ConnectionDriver<Q> {
    /// What the connection handle reads once the tree ended.
    #[doc(hidden)]
    pub fn remains(&self) -> &RetainedHandleStateOf<Q::Choices, Q::Protocol> {
        &self.kept
    }

    /// What the protocol parts keep outside the tree, one slot per part in
    /// protocol order; [`part_kept`] finds a part's.
    #[doc(hidden)]
    pub fn parts_kept(&self) -> &PartsKeptOf<Q::Choices, Q::Protocol> {
        &self.parts_kept
    }

    /// Run `op` on the driver, and wake the future that drives the
    /// connection if `op` unwinds. `Ended` once that future was dropped.
    fn enter<R>(
        &mut self,
        op: impl FnOnce(&mut Driver<Q>) -> Result<R, OperateError>,
    ) -> Result<R, OperateError> {
        let Some(driver) = &mut self.driver else {
            return Err(OperateError::Ended);
        };
        let notice = UnwindNotice(self.outer.as_ref());
        let out = op(driver);
        notice.disarm();
        out
    }

    /// Borrow the complete view of the node at `at` for `f`; see
    /// [`Driver::operate`]. A panic in `f` stops the driver: the future
    /// that drives the connection is woken and ends at its next poll.
    pub fn operate<K: NodeKind, O>(
        &mut self,
        at: &KeyAddress<RootOf<Q>, K>,
        f: impl for<'a> FnOnce(<Q as OperationView<K>>::View<'a>) -> O,
    ) -> Result<Option<O>, OperateError>
    where
        Q: OperationView<K>,
    {
        self.enter(|driver| driver.operate(at, f))
    }

    /// Record the application's close with `error` and begin closing at
    /// once, as [`ConnectionOperations::close_application`] does; nothing
    /// once the tree ended. A panic stops the driver as in
    /// [`operate`](Self::operate).
    pub(crate) fn close_application(
        &mut self,
        error: ApplicationErrorOf<Q::Choices>,
    ) -> Result<Option<()>, OperateError>
    where
        Q: ConnectionOperations,
    {
        self.enter(|driver| Q::close_application(driver, error))
    }

    /// Borrow the needs `N` at `at` for `f`; see [`Driver::lend`]. A panic
    /// in `f` stops the driver as in [`operate`](Self::operate).
    pub fn lend<K: NodeKind, N: Need, R>(
        &mut self,
        at: &KeyAddress<RootOf<Q>, K>,
        f: impl for<'a> FnOnce(Lent<'a, Q, K, N>) -> R,
    ) -> Result<Option<R>, OperateError>
    where
        Q: Lend<K, N>,
    {
        self.enter(|driver| driver.lend::<K, N, R>(at, f))
    }

    /// Run `f` on the composition's named operations; see
    /// [`Driver::operate_named`]. A panic in `f` or in an operation stops
    /// the driver as in [`operate`](Self::operate).
    pub fn operate_named<R>(
        &mut self,
        f: impl FnOnce(Q::Operations<'_>) -> R,
    ) -> Result<R, OperateError>
    where
        Q: OperationSet,
    {
        self.enter(|driver| Ok(driver.with_named_operations(f)))
    }
}

impl<Q: ConnectionOperations> Future for ConnectionDriver<Q> {
    type Output = ();

    /// Apply the application's close request, then run the tree; see
    /// [`Driver`]'s poll. Ready once the root ended, after a panic through
    /// an entry, or once the future that drives it was dropped.
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let Some(driver) = &mut this.driver else {
            return Poll::Ready(());
        };
        match &mut this.outer {
            Some(outer) => outer.clone_from(cx.waker()),
            outer @ None => *outer = Some(cx.waker().clone()),
        }
        if let Poll::Ready(error) = this.close.poll_take(cx) {
            // An ended connection has nothing to close.
            let _ = Q::close_application(driver, error);
        }
        let polled = Pin::new(driver).poll(cx);
        if polled.is_ready() {
            this.outer = None;
            this.close.clear_waker();
        }
        polled
    }
}

/// The future that drives it is dropped: the tree ends as when the driver
/// is dropped, or, after a panic through an entry, is dropped as it is.
/// What the connection handle reads stays.
impl<Q: ConnectionOperations> DrivenFromOutside for ConnectionDriver<Q> {
    fn driving_dropped(&mut self) {
        self.outer = None;
        self.close.clear_waker();
        drop(self.driver.take());
    }
}

impl<Q: ConnectionComposition> Drop for ConnectionDriver<Q> {
    fn drop(&mut self) {
        self.outer = None;
        self.close.clear_waker();
    }
}

/// Nothing of it is pinned structurally: the driver keeps its calls in
/// boxes of their own.
impl<Q: ConnectionComposition> Unpin for ConnectionDriver<Q> {}

/// Wakes the future that drives the connection when dropped armed: an
/// operation unwound through the driver, and only that future's next poll
/// drops the tree and wakes the handles that wait.
struct UnwindNotice<'a>(Option<&'a Waker>);

impl UnwindNotice<'_> {
    fn disarm(self) {
        core::mem::forget(self);
    }
}

impl Drop for UnwindNotice<'_> {
    fn drop(&mut self) {
        if let Some(outer) = self.0 {
            outer.wake_by_ref();
        }
    }
}
