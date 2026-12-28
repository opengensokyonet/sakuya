//! The connection as the host drives it on the nitori driver
//! ([`ConnectionDriver`]): the driver of the composition's tree, with what
//! the protocol parts keep outside it for the application's handles once
//! the tree ended.
//!
//! The tree ends when its root ends, when the future that drives the
//! connection is dropped, or after a panic through one of the driver's
//! entries. In each case what the parts keep stays, as they keep it outside
//! the tree while it runs. A
//! panic in an operation from outside (a handle's) does not reach the future
//! that drives the connection: the driver wakes that future, so that its
//! next poll ends it. The tree is dropped, and the handles that wait are
//! woken, by the next entry through the driver or as that future is dropped,
//! whichever comes first.
//!
//! Dropping a tree runs code of others: that of the wakers it kept, which
//! may enter the connection again. A driver in a wrapper therefore only
//! gives its tree up while it is borrowed, and whoever borrowed it drops the
//! tree afterwards. The end of the
//! connection and of its layers is settled as the tree is given up, and what
//! the other parts keep is outside the tree already, so an entry in between
//! reads the same as every later one, and what it writes there stays.
//!
//! The nodes that end while the tree runs, and the whole tree once its root
//! ended, are given up in the same way after every entry. So what they hold,
//! such as the connection's link and its routes, is released at once, however
//! long the driver itself is kept, and what they wake as they are dropped is
//! woken then. A panic of such a drop unwinds through the caller of the
//! entry alone: the entry was over, so the connection goes on as it was.
//!
//! Compositions that [select application components later](crate::v1::continuation)
//! use [`Running`](crate::v1::continuation::Running) to drive the same
//! transport through those choices. Polling the bare driver alone cannot
//! complete a pending selection.

mod ended;
pub(crate) mod handshake_watch;
mod host;
mod kept;

pub(crate) use ended::EndedNodesOf;
pub(crate) use kept::RetainedCell;
#[doc(hidden)]
pub use kept::{
    BasePartRetained, FindPartRetained, PartKeeps, PartsKeep, PartsRetain, PartsRetainedOf,
    RetainPart, Retained,
};

use alloc::{sync::Arc, vec::Vec};
use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};

use crate::protocol::IncompatibleQuicBitError;
use crate::v1::continuation::Attachment;
use ended::EndedInEntry;
use nitori_driver::{
    call::{ClockOf, Composition, PartsOf, RootOf},
    component::ArgsOf,
    driver::{
        AuthorizedNeed, Driver, Lend, Lent, OperateError, OperationSet, OperationView, PublicNeed,
    },
    need::Need,
    structure::{KeyAddress, KindFor, NodeKind},
};
use sakuya_stream_v1::{
    connection::{AbortCause, CloseReason},
    waker_registration::WakerRegistration,
};

use crate::{
    clock::ConnectionChoices,
    error::ConnectionErrorsOf,
    kind::{self, ConnectionPriority, StartInitialPath, start_connection},
    share::{LogicalPathKeys, PathKey},
    start::{ConnectionArgsOf, PartStarts},
    v1::{
        self, CloseCauseOf,
        application_handles::connection::{ConnectionHandleRemains, ConnectionHandleRemainsOf},
    },
};

/// A composition whose root is a connection of version 1
/// (`ConnectionComposition`): the choices, the list of protocol parts,
/// the driver composition of its root, and the connection constructor.
/// The first of the parts, the connection's base part, keeps the
/// connection handle's records outside the tree.
pub trait ConnectionComposition: Sized + 'static {
    /// The choices of the connection.
    type Choices: v1::Choices;
    /// The connection's list of protocol parts.
    type Protocol: crate::protocol::ProtocolList
        + LogicalPathKeys
        + PartStarts<Self::Choices, Self::Protocol>
        + BasePartRetained<
            Self::Choices,
            Self::Protocol,
            Remains = ConnectionHandleRemainsOf<Self::Choices, Self::Protocol>,
        > + ConnectionErrorsOf
        + 'static;
    /// The driver composition that runs this connection's tree.
    type Driver: Composition<
            Root = kind::Connection<Self::Choices, Self::Protocol>,
            Priority = ConnectionPriority,
        > + Lend<
            kind::Connection<Self::Choices, Self::Protocol>,
            StartInitialPath<Self::Choices, Self::Protocol>,
        > + Lend<
            kind::Connection<Self::Choices, Self::Protocol>,
            nitori_driver::need::Cap<
                v1::application_handles::atomic_caps::RecordCloseCap<Self::Choices, Self::Protocol>,
            >,
        >;

    /// The driver of a new connection: its parts made from `connection`,
    /// read on `clock`, with the logical path `path` and its active link
    /// path over `link` asked for before the first poll.
    ///
    /// The host bounds how long the handshake may take. The idle timeout does
    /// not: it starts when a packet is processed or an ack-eliciting one is
    /// sent, so a server that receives no packet it can open stays until the
    /// host ends it.
    ///
    /// # Panics
    /// If the initial link cannot receive the configured QUIC Bit values.
    /// Use [`Self::try_connection`] for fallible admission.
    fn connection(
        clock: <Self::Choices as ConnectionChoices>::Clock,
        connection: ConnectionArgsOf<Self::Choices, Self::Protocol>,
        path: PathKey<Self::Protocol>,
        link: <Self::Choices as ConnectionChoices>::Link,
    ) -> v1::handshake::Started<Self>;

    /// Construct a connection after checking its first link.
    ///
    /// # Errors
    /// Returns [`IncompatibleQuicBitError`] before constructing any nodes if
    /// the connection would advertise support for packets the link cannot deliver.
    fn try_connection(
        clock: <Self::Choices as ConnectionChoices>::Clock,
        connection: ConnectionArgsOf<Self::Choices, Self::Protocol>,
        path: PathKey<Self::Protocol>,
        link: <Self::Choices as ConnectionChoices>::Link,
    ) -> Result<v1::handshake::Started<Self>, IncompatibleQuicBitError> {
        // Hand-written compositions can keep their original constructor.
        let connection = Self::Protocol::check_initial_link(connection, &link)?;
        Ok(Self::connection(clock, connection, path, link))
    }

    /// Drops the live driver tree without forcing generic callers to re-prove
    /// `KindFor` on the normalized root kind.
    #[doc(hidden)]
    fn drop_driver(driver: core::mem::ManuallyDrop<Driver<Self::Driver>>);
}

/// Where the driver composition `Q` lends the requests that start the first path.
type StartPosition<Q, T, P> = <Q as Lend<kind::Connection<T, P>, StartInitialPath<T, P>>>::Position;

/// The connection's driver (`ConnectionDriver`): a future that runs the
/// composition `C`'s tree until its root ends, returning the
/// [`CloseReason`], and lends the tree's nodes to operations from outside
/// it, such as the application's handles.
///
/// The application's close request
/// ([`ApplicationCloseRequest`](crate::v1::close_request::ApplicationCloseRequest))
/// is not the driver's: the connection handle lends the connection node and wakes
/// the request's component, whose call runs first in the next poll.
///
/// What the protocol parts keep outside the tree stays with it once the
/// tree ended ([`PartKeeps`]), version 1's among them: the reason the
/// connection closed for, the handshake's facts and the identities and
/// ends of the layers whose handles were given. After a panic through an
/// entry the reason is `Aborted(Panicked)` unless the close record already
/// had one. The handles read it through the connection's entry
/// ([`ConnectionHandle::lend_connection`](crate::v1::application_handles::connection::ConnectionHandle::lend_connection)),
/// found by its type.
pub struct ConnectionDriver<C: ConnectionComposition> {
    /// The driver, until the future that drives the connection is dropped,
    /// finishes, or an entry after a panic drops it.
    tree: Tree<C>,
    /// What the protocol parts keep outside the tree, one cell per part in
    /// protocol order, taken as the driver was made. The handshake shares it.
    outside: Arc<PartsRetainedOf<C::Choices, C::Protocol>>,
    /// The waker of the last poll, woken after a panic in an operation.
    outer: Option<Waker>,
    /// The driving future's wait for a close, while the application's
    /// components are to be selected.
    selection_wait: Option<WakerRegistration>,
    /// Whether an entry into the tree runs. Still set at the next entry, the
    /// last one unwound, or an operation on what the owner selected did.
    entered: bool,
    /// Whether whoever borrowed the connection drops what it gives up.
    deferring: bool,
    /// What the driver gave up and nobody dropped yet.
    discarded: Discarded<C>,
    pub(crate) writers: crate::shared::writer_wakes::Queue,
    /// Whether `Future::poll` has already returned `Poll::Ready`.
    completed: bool,
    handshake_watch: Option<handshake_watch::Watch>,
    pub(crate) attachment: Attachment,
}

impl<C, T, P> ConnectionDriver<C>
where
    C: ConnectionComposition<Choices = T, Protocol = P>,
    kind::Connection<T, P>: KindFor<PartsOf<C::Driver>>,
    T: v1::Choices,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + PartsRetain<T, P, C::Driver>
        + ConnectionErrorsOf
        + 'static,
{
    /// Start a new connection and return its driver and handshake authority.
    /// The root is built from `start` and
    /// the parts' arguments `args`, read on `clock`, with the logical path
    /// `path` and its active link path over `link` asked for before the
    /// first poll.
    ///
    /// # Panics
    /// If the link cannot receive the advertised QUIC Bit values.
    pub fn start(
        clock: ClockOf<C::Driver>,
        start: P::Starts,
        args: ArgsOf<PartsOf<C::Driver>>,
        path: PathKey<P>,
        link: T::Link,
    ) -> v1::handshake::Started<C>
    where
        P: v1::BaseConnectionStart<T, P> + crate::protocol::ProtocolList,
        crate::protocol::VersionOf<P>:
            sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    {
        Self::try_start(clock, start, args, path, link)
            .expect("initial link cannot receive the advertised QUIC Bit values")
    }

    /// Check the initial link before constructing any driver nodes.
    ///
    /// # Errors
    /// Returns [`IncompatibleQuicBitError`] if the configured receive
    /// commitment exceeds the link's capabilities. The inputs are dropped.
    pub fn try_start(
        clock: ClockOf<C::Driver>,
        start: P::Starts,
        args: ArgsOf<PartsOf<C::Driver>>,
        path: PathKey<P>,
        link: T::Link,
    ) -> Result<v1::handshake::Started<C>, IncompatibleQuicBitError>
    where
        P: v1::BaseConnectionStart<T, P> + crate::protocol::ProtocolList,
        crate::protocol::VersionOf<P>:
            sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    {
        let mut starts = kind::split_for_root::<T, P>(start);
        crate::protocol::QuicBitState::<P>::check_initial(starts.accepts_clear, &link)?;
        if !starts.accepts_clear {
            P::initial_path_start_mut(&mut starts.initial.path.path)
                .first_flight
                .require_fixed_bit(
                    P::open_start_mut(&mut starts.open),
                    P::initial_send_side_start_mut(&mut starts.initial.path.send_side),
                );
        }
        let mut driver = Driver::new(clock, starts.root, args, ConnectionPriority::Normal);
        let root = KeyAddress::here();
        let outside = Arc::new(P::retain(&mut driver));
        let versions = P::handshake_parameters(&mut starts.open);
        let open = P::open_start_mut(&mut starts.open);
        let (watch, handshake) =
            handshake_watch::Watch::new::<C>(open, versions, Arc::clone(&outside));
        let started = driver.lend::<_, StartInitialPath<T, P>, _>(&root, |requests| {
            start_connection::<T, P, StartPosition<C::Driver, T, P>>(
                requests,
                starts.open,
                starts.initial,
                path,
                link,
            );
        });
        debug_assert_eq!(
            started,
            Ok(Some(())),
            "the root is there until the first poll"
        );
        let driver = Self {
            tree: Tree::Running(core::mem::ManuallyDrop::new(driver)),
            writers: Self::writer_queue(&outside),
            outside,
            outer: None,
            selection_wait: None,
            entered: false,
            deferring: false,
            discarded: Discarded::default(),
            completed: false,
            handshake_watch: Some(watch),
            attachment: Attachment::Transport,
        };
        Ok(v1::handshake::Started { driver, handshake })
    }
}

impl<C: ConnectionComposition> ConnectionDriver<C> {
    fn writer_queue(
        outside: &PartsRetainedOf<C::Choices, C::Protocol>,
    ) -> crate::shared::writer_wakes::Queue {
        <C::Protocol as BasePartRetained<C::Choices, C::Protocol>>::base(outside)
            .lend_filled(|kept| kept.writers.clone())
    }

    /// What the protocol parts keep outside the tree, one cell per part in
    /// protocol order: read by the connection's entries only.
    pub(crate) fn outside(&self) -> &PartsRetainedOf<C::Choices, C::Protocol> {
        &self.outside
    }

    /// Reads the close reason retained by the base part once the tree ended.
    pub(crate) fn close_reason_once_ended(
        &self,
    ) -> CloseReason<CloseCauseOf<C::Choices, C::Protocol>> {
        let base = <C::Protocol as BasePartRetained<C::Choices, C::Protocol>>::base(&self.outside);
        base.lend(|kept| ConnectionHandleRemains::reason_once_ended(kept.as_deref()))
    }

    /// Ends the connection, whose driving future is gone, unless its tree
    /// ended or was given up before.
    pub(crate) fn abandon(&mut self) {
        self.give_up_waits();
        self.give_up_tree(OperateError::Ended);
        self.drop_discarded();
    }

    /// Run `op` with this driver borrowed from its wrapper. What the driver
    /// gives up meanwhile is moved into `discarded`, also when `op` unwinds,
    /// for the caller to drop once the connection is let go.
    pub(crate) fn deferring<R>(
        &mut self,
        discarded: &mut Discarded<C>,
        op: impl FnOnce(&mut Self) -> R,
    ) -> R {
        struct Deferring<'a, C: ConnectionComposition> {
            driver: &'a mut ConnectionDriver<C>,
            discarded: &'a mut Discarded<C>,
        }

        impl<C: ConnectionComposition> Drop for Deferring<'_, C> {
            fn drop(&mut self) {
                self.driver.deferring = false;
                self.discarded.append(&mut self.driver.discarded);
            }
        }

        // The caller keeps this batch past the outer connection borrow,
        // including an unwind or a second entry for panic cleanup.
        discarded
            .writer_hold
            .get_or_insert_with(|| self.writers.hold());
        self.deferring = true;
        let borrowed = Deferring {
            driver: self,
            discarded,
        };
        op(&mut *borrowed.driver)
    }

    /// Settle how the connection ended and give the tree up, if it is still
    /// there; later entries report `after`.
    fn give_up_tree(&mut self, after: OperateError) {
        if !matches!(self.tree, Tree::Running(_)) {
            return;
        }
        let cause = if self.entered {
            AbortCause::Panicked
        } else {
            AbortCause::DriverDropped
        };
        <C::Protocol as BasePartRetained<C::Choices, C::Protocol>>::base(&self.outside).lend(
            |kept| {
                if let Some(kept) = kept {
                    kept.end(cause);
                }
            },
        );
        if let Tree::Running(driver) = core::mem::replace(&mut self.tree, Tree::Dropped(after)) {
            self.discarded.tree = GivenUpTree(Some(driver));
        }
    }

    /// Give up what the driving future waited with.
    fn give_up_waits(&mut self) {
        self.give_up_handshake();
        self.discarded.outer.extend(self.outer.take());
        self.discarded
            .selection_wait
            .extend(self.selection_wait.take());
    }

    /// Wake the driving future through `waker` from now on. The waker it
    /// replaces is given up: it may be the last one of its task.
    fn keep_outer(&mut self, waker: &Waker) {
        if self
            .outer
            .as_ref()
            .is_some_and(|outer| outer.will_wake(waker))
        {
            return;
        }
        if let Some(replaced) = self.outer.replace(waker.clone()) {
            self.discarded.outer.push(replaced);
            self.drop_discarded();
        }
    }

    fn give_up_handshake(&mut self) {
        if let Some(watch) = self.handshake_watch.take() {
            self.discarded.handshake_watch = Some(watch);
        }
    }

    /// Drop what was given up, unless whoever borrowed the connection does.
    fn drop_discarded(&mut self) {
        if !self.deferring {
            drop(core::mem::take(&mut self.discarded));
        }
    }

    /// Give up the nodes that ended in an entry.
    fn give_up_ended(&mut self, ended: Option<EndedInEntry<C::Driver>>) {
        if let Some(ended) = ended {
            self.discarded.ended.push(ended);
            self.drop_discarded();
        }
    }

    /// Run `op` on the driver, and wake the future that drives the
    /// connection if `op` unwinds. `Ended` once that future was dropped.
    /// The nodes that ended in it are given up.
    /// When an operation panicked through the driver before, the tree is
    /// given up here, with the end of the connection settled before the
    /// caller reads it; this entry and the later ones report the panic until
    /// that future is dropped.
    pub(crate) fn enter<R>(
        &mut self,
        op: impl FnOnce(&mut Driver<C::Driver>) -> Result<R, OperateError>,
    ) -> Result<R, OperateError> {
        self.give_up_after_panic();
        let driver = match &mut self.tree {
            Tree::Running(driver) => &mut **driver,
            Tree::Dropped(after) => return Err(*after),
        };
        self.entered = true;
        let notice = UnwindNotice(self.outer.as_ref());
        let out = op(driver);
        notice.disarm();
        let ended = EndedInEntry::take_from(driver);
        self.entered = false;
        self.give_up_ended(ended);
        out
    }

    /// Run `op`, which uses what the owner of the connection selected and
    /// keeps outside the tree. If it unwinds, that may be left half changed,
    /// so the connection ends as after a panic in an entry. `op` itself may
    /// enter the driver.
    pub(crate) fn with_selected<R>(&mut self, op: impl FnOnce(&mut Self) -> R) -> R {
        struct Selected<'a, C: ConnectionComposition>(&'a mut ConnectionDriver<C>);

        impl<C: ConnectionComposition> Drop for Selected<'_, C> {
            fn drop(&mut self) {
                self.0.entered = true;
                self.0.wake_driver();
            }
        }

        let selected = Selected(self);
        let out = op(&mut *selected.0);
        core::mem::forget(selected);
        out
    }

    /// Whether an operation panicked through the driver or through what its
    /// owner selected, or the tree was given up.
    pub(crate) fn is_stopped(&self) -> bool {
        self.entered || matches!(self.tree, Tree::Dropped(_))
    }

    /// Give the tree up if an earlier entry unwound. It is not entered
    /// again: the tree's own driver would drop it at once.
    pub(crate) fn give_up_after_panic(&mut self) {
        if self.entered && matches!(self.tree, Tree::Running(_)) {
            self.give_up_handshake();
            self.give_up_tree(OperateError::Panicked);
            self.drop_discarded();
        }
    }

    /// Borrow the complete view of the node at `at` for `f`; see
    /// [`Driver::operate`]. A panic in `f` stops the driver: the future
    /// that drives the connection is woken and ends at its next poll.
    pub fn operate<K: NodeKind, O>(
        &mut self,
        at: &KeyAddress<RootOf<C::Driver>, K>,
        f: impl for<'a> FnOnce(<C::Driver as OperationView<K>>::View<'a>) -> O,
    ) -> Result<Option<O>, OperateError>
    where
        C::Driver: OperationView<K>,
    {
        self.enter(|driver| driver.operate(at, f))
    }

    /// Borrow the needs `N` at `at` for `f`; see [`Driver::lend`]. A panic
    /// in `f` stops the driver as in [`operate`](Self::operate).
    pub fn lend<K: NodeKind, N: Need, R>(
        &mut self,
        at: &KeyAddress<RootOf<C::Driver>, K>,
        f: impl for<'a> FnOnce(Lent<'a, C::Driver, K, N>) -> R,
    ) -> Result<Option<R>, OperateError>
    where
        C::Driver: Lend<K, N>,
    {
        let _links = crate::protocol::LinkLoan::enter();
        self.enter(|driver| driver.lend::<K, N, R>(at, f))
    }

    /// Borrow the public needs `N` at `at` for `f`; see [`Driver::lend_public`].
    pub(crate) fn lend_public<K: NodeKind, N: PublicNeed, R>(
        &mut self,
        at: &KeyAddress<RootOf<C::Driver>, K>,
        f: impl for<'a> FnOnce(Lent<'a, C::Driver, K, N>) -> R,
    ) -> Result<Option<R>, OperateError>
    where
        C::Driver: Lend<K, N>,
    {
        self.enter(|driver| driver.lend_public::<K, N, R>(at, f))
    }

    /// Borrow the authorized needs `N` at `at` for `f`; see
    /// [`Driver::lend_authorized`].
    pub(crate) fn lend_authorized<K: NodeKind, N: AuthorizedNeed, R>(
        &mut self,
        at: &KeyAddress<RootOf<C::Driver>, K>,
        proof: N::Proof,
        f: impl for<'a> FnOnce(Lent<'a, C::Driver, K, N>) -> R,
    ) -> Result<Option<R>, OperateError>
    where
        C::Driver: Lend<K, N>,
    {
        self.enter(|driver| driver.lend_authorized::<K, N, R>(at, proof, f))
    }

    /// Run `f` on the composition's named operations; see
    /// [`Driver::operate_named`]. A panic in `f` or in an operation stops
    /// the driver as in [`operate`](Self::operate).
    pub fn operate_named<R>(
        &mut self,
        f: impl FnOnce(<C::Driver as OperationSet>::Operations<'_>) -> R,
    ) -> Result<R, OperateError>
    where
        C::Driver: OperationSet,
    {
        self.enter(|driver| {
            let _ = driver.lend::<_, StartInitialPath<C::Choices, C::Protocol>, _>(
                &KeyAddress::here(),
                |_| (),
            )?;
            Ok(driver.with_named_operations(f))
        })
    }
}

impl<C: ConnectionComposition> Future for ConnectionDriver<C> {
    type Output = CloseReason<CloseCauseOf<C::Choices, C::Protocol>>;

    /// Run the tree; see [`Driver`]'s poll. Ready once the root ended, after
    /// a panic through an entry, or once the future that drives it was
    /// dropped.
    ///
    /// # Panics
    ///
    /// When polled again after it completed.
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut()
            .poll_entry(cx, false, |driver, cx| Pin::new(driver).poll(cx))
    }
}

impl<C: ConnectionComposition> ConnectionDriver<C> {
    pub(crate) fn wake_driver(&self) {
        if let Some(waker) = &self.outer {
            crate::shared::writer_wakes::isolate(|| waker.wake_by_ref());
        }
    }

    pub(crate) fn poll_attached<X>(
        &mut self,
        cx: &mut Context<'_>,
        application: &mut v1::packet_service::Attached<X>,
    ) -> Poll<<Self as Future>::Output>
    where
        v1::packet_service::Attached<X>: nitori_driver::call::Respond<C::Driver>,
    {
        self.poll_entry(cx, true, |driver, cx| driver.poll_with(cx, application))
    }

    fn poll_entry(
        &mut self,
        cx: &mut Context<'_>,
        attached: bool,
        poll: impl FnOnce(&mut Driver<C::Driver>, &mut Context<'_>) -> Poll<()>,
    ) -> Poll<<Self as Future>::Output> {
        let this = self;
        assert!(!this.completed, "a connection is not polled after it ended");
        this.poll_handshake_watch(cx.waker());
        // Do not admit another packet until this owner has selected a
        // representation. A close or an abandoned handshake still runs.
        if matches!(this.attachment, Attachment::Choosing(_))
            || matches!(this.attachment, Attachment::Selected) && !attached
        {
            use crate::v1::application_handles::atomic_caps::RecordCloseCap;
            use nitori_driver::need::Cap;
            let waiting = this.lend_public::<_, Cap<RecordCloseCap<C::Choices, C::Protocol>>, _>(
                &KeyAddress::here(),
                |mut close| close.wait_at_selection(cx.waker()),
            );
            if let Ok(Some(wait @ Some(_))) = waiting {
                let replaced = core::mem::replace(&mut this.selection_wait, wait);
                this.discarded.selection_wait.extend(replaced);
                this.keep_outer(cx.waker());
                this.drop_discarded();
                return Poll::Pending;
            }
            this.attachment = Attachment::Transport;
        }
        this.give_up_after_panic();
        this.keep_outer(cx.waker());
        let driver = match &mut this.tree {
            Tree::Running(driver) => &mut **driver,
            Tree::Dropped(_) => return Poll::Ready(this.complete()),
        };
        this.entered = true;
        let polled = poll(driver, cx);
        let ended = EndedInEntry::take_from(driver);
        this.entered = false;
        this.give_up_ended(ended);
        // Once ready, the root has ended, so outside records are settled, and
        // its tree was given up; keep the driver so subsequent entries
        // continue to report `OperateError::Ended`.
        polled.map(|()| this.complete())
    }

    /// The driving future is done: the reason it returns.
    fn complete(&mut self) -> CloseReason<CloseCauseOf<C::Choices, C::Protocol>> {
        self.completed = true;
        self.give_up_waits();
        self.drop_discarded();
        self.close_reason_once_ended()
    }
}

impl<C: ConnectionComposition> Drop for ConnectionDriver<C> {
    fn drop(&mut self) {
        self.give_up_waits();
        self.give_up_tree(OperateError::Ended);
        drop(core::mem::take(&mut self.discarded));
    }
}

/// Nothing of it is pinned structurally: the driver keeps its calls in
/// boxes of their own.
impl<C: ConnectionComposition> Unpin for ConnectionDriver<C> {}

/// The driver of a connection's tree, or what an entry reports once the
/// tree was dropped (`Tree`).
enum Tree<C: ConnectionComposition> {
    /// The driver runs the tree.
    Running(core::mem::ManuallyDrop<Driver<C::Driver>>),
    /// The tree was given up to be dropped: `Panicked` by an entry after a
    /// panic, `Ended` with the driving future.
    Dropped(OperateError),
}

/// What a driver gave up (`Discarded`): the nodes of its tree that ended,
/// the tree itself, and what its driving future waited with. Dropping it runs
/// the code of the wakers and of the host's values in it, and so waits until
/// the connection is let go.
#[must_use = "it is dropped once the connection is let go"]
pub(crate) struct Discarded<C: ConnectionComposition> {
    // Dropped in this order, also when one of them panics. The watch goes
    // first: a drop below that uses the handshake's owner finds the
    // connection closed.
    handshake_watch: Option<handshake_watch::Watch>,
    outer: Vec<Waker>,
    ended: EndedNodesOf<C>,
    tree: GivenUpTree<C>,
    selection_wait: Vec<WakerRegistration>,
    writer_hold: Option<crate::shared::writer_wakes::Hold>,
}

impl<C: ConnectionComposition> Discarded<C> {
    /// Move everything `other` holds into `self`, dropping nothing.
    pub(crate) fn append(&mut self, other: &mut Self) {
        if other.handshake_watch.is_some() {
            debug_assert!(
                self.handshake_watch.is_none(),
                "a connection has at most one handshake watch"
            );
            self.handshake_watch = other.handshake_watch.take();
        }
        self.outer.append(&mut other.outer);
        self.ended.append(&mut other.ended);
        if other.tree.0.is_some() {
            debug_assert!(self.tree.0.is_none(), "a connection has at most one tree");
            self.tree.0 = other.tree.0.take();
        }
        self.selection_wait.append(&mut other.selection_wait);
    }

    /// Move the nodes that ended to `ended`, for a caller that borrows other
    /// state as well and drops them once that is let go too. A tree given up
    /// before its root ended is ended here, as its end is told before that;
    /// its nodes follow. After a panic through an entry of [`Driver`] it
    /// cannot be ended: it stays, and tells its end as it drops with the rest.
    pub(crate) fn take_ended(&mut self, ended: &mut EndedNodesOf<C>) {
        // First: they are the caller's also if a waker panics below.
        ended.append(&mut self.ended);
        // Before the tree, as when all of it is dropped.
        self.handshake_watch = None;
        self.outer.clear();
        if let Some(driver) = &mut self.tree.0 {
            driver.end();
            ended.extend(EndedInEntry::take_from(driver));
        }
    }
}

/// Nothing was given up.
impl<C: ConnectionComposition> Default for Discarded<C> {
    fn default() -> Self {
        Self {
            handshake_watch: None,
            outer: Vec::new(),
            ended: Vec::new(),
            tree: GivenUpTree(None),
            selection_wait: Vec::new(),
            writer_hold: None,
        }
    }
}

/// The driver that was given up, if any, with its tree unless the root had
/// ended.
struct GivenUpTree<C: ConnectionComposition>(Option<core::mem::ManuallyDrop<Driver<C::Driver>>>);

impl<C: ConnectionComposition> Drop for GivenUpTree<C> {
    fn drop(&mut self) {
        if let Some(driver) = self.0.take() {
            C::drop_driver(driver);
        }
    }
}

/// Wakes the future that drives the connection when dropped armed: an
/// operation unwound through the driver, and that future's next poll ends
/// it, whether or not an entry comes first and drops the tree.
struct UnwindNotice<'a>(Option<&'a Waker>);

impl UnwindNotice<'_> {
    fn disarm(self) {
        core::mem::forget(self);
    }
}

impl Drop for UnwindNotice<'_> {
    fn drop(&mut self) {
        if let Some(outer) = self.0 {
            crate::shared::writer_wakes::isolate(|| outer.wake_by_ref());
        }
    }
}
