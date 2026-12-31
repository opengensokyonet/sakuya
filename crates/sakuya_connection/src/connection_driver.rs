//! Passive connection state and its unique polling future.
//!
//! Put the connection from [`v1::handshake::Started`] in storage of your
//! choice and claim it with [`ConnectionDriver::new`]. For direct ownership,
//! use [`ConnectionDriver::exclusive`]. An unwind through the tree stops it.
//! Protocol records survive termination. Shared handles and drivers release
//! deferred work after the storage borrow ends.

mod access;
pub(crate) mod handshake_watch;
mod host;
mod kept;
mod poll;

pub(crate) use kept::RetainedCell;
#[doc(hidden)]
pub use kept::{
    BasePartRetained, FindPartRetained, PartKeeps, PartsKeep, PartsRetain, PartsRetainedOf,
    RetainPart, Retained,
};

use alloc::sync::Arc;
use core::task::Waker;
#[cfg(feature = "test-util")]
use nitori_driver::driver::OperationView;

use crate::protocol::IncompatibleQuicBitError;
use crate::shared::{
    loans::LoanQueues,
    writer_wakes::{Hold, Queue},
};
use crate::v1::continuation::Attachment;
use nitori_driver::host::{
    ClaimTransaction, Deferred, DriverClaim, DriverClaimedError, DriverHost, DriverLifecycle,
    Termination, Transaction,
};
use nitori_driver::{
    call::{ClockOf, Composition, PartsOf, RootOf},
    component::ArgsOf,
    driver::{
        AuthorizedNeed, AuthorizedProof, Driver, Lend, Lent, OperateError, OperationSet, PublicNeed,
    },
    structure::{KeyAddress, KindFor, NodeKind},
};
use nitori_sync::{Exclusive, MutState};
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
    /// The driver composition that runs this connection's tree. Its root
    /// lends the same retirement and event queues to every activation.
    type Driver: Composition<
            Root = kind::Connection<Self::Choices, Self::Protocol>,
            Priority = ConnectionPriority,
        > + Lend<
            kind::Connection<Self::Choices, Self::Protocol>,
            StartInitialPath<Self::Choices, Self::Protocol>,
        > + Lend<
            kind::Connection<Self::Choices, Self::Protocol>,
            nitori_driver::need::Ref<LoanQueues<Self::Choices, Self::Protocol>>,
        > + Lend<
            kind::Connection<Self::Choices, Self::Protocol>,
            nitori_driver::need::Cap<
                v1::application_handles::atomic_caps::RecordCloseCap<Self::Choices, Self::Protocol>,
            >,
        >;

    /// A new connection and handshake, with the parts made from `connection`,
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
}

/// Where the driver composition `Q` lends the requests that start the first path.
type StartPosition<Q, T, P> = <Q as Lend<kind::Connection<T, P>, StartInitialPath<T, P>>>::Position;

impl<C, T, P> Connection<C>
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
    /// Construct a connection and its handshake authority.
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
        let loans = driver
            .lend_authorized::<_, nitori_driver::need::Ref<LoanQueues<T, P>>, _>(
                &root,
                (),
                |queues| queues.clone(),
            )
            .expect("fresh driver")
            .expect("connection root");
        let outside = Arc::new(P::retain(&mut driver));
        let versions = P::handshake_parameters(&mut starts.open);
        let open = P::open_start_mut(&mut starts.open);
        let (watch, handshake) =
            handshake_watch::Watch::new::<C>(open, versions, Arc::clone(&outside));
        let started = driver.lend_authorized::<_, StartInitialPath<T, P>, _>(
            &root,
            nitori_hetero::list![crate::SAKUYA_AUTH, crate::SAKUYA_AUTH],
            |requests| {
                start_connection::<T, P, StartPosition<C::Driver, T, P>>(
                    requests,
                    starts.open,
                    starts.initial,
                    path,
                    link,
                );
            },
        );
        debug_assert_eq!(
            started,
            Ok(Some(())),
            "the root is there until the first poll"
        );

        let writers = Self::queue(&outside);
        let records = Records {
            loans,
            writers,
            outside,
            selection_wait: None,
            selection_task: None,
            handshake_watch: Some(watch),
            attachment: Attachment::Transport,
        };
        let connection = Self {
            host: Owned::new(DriverHost::new(driver, records)),
        };
        Ok(v1::handshake::Started {
            connection,
            handshake,
        })
    }
}
/// A connection independent of storage and polling policy.
///
/// Public access cannot mutate the close request, even when that node
/// supports an authorized loan of the record.
///
/// ```compile_fail,E0277
/// use nitori_driver::{call::RootOf, driver::Lend, need::Mut, structure::KeyAddress};
/// use sakuya_connection::{connection_driver::{Connection, ConnectionComposition},
///                         v1::close_request::ApplicationCloseRequest};
/// fn mutate<C: ConnectionComposition>(state: &mut Connection<C>)
/// where C::Driver: Lend<RootOf<C::Driver>, Mut<ApplicationCloseRequest>> {
///     state.lend::<_, Mut<ApplicationCloseRequest>, _>(&KeyAddress::here(), |_| ());
/// }
/// ```
#[must_use = "claim this connection to drive the transport"]
pub struct Connection<C: ConnectionComposition> {
    host: Owned<DriverHost<C::Driver, Records<C>>>,
}
pub(crate) struct Records<C: ConnectionComposition> {
    loans: LoanQueues<C::Choices, C::Protocol>,
    outside: Arc<PartsRetainedOf<C::Choices, C::Protocol>>,
    writers: Queue,
    selection_wait: Option<WakerRegistration>,
    selection_task: Option<Waker>,
    handshake_watch: Option<handshake_watch::Watch>,
    attachment: Attachment,
}
impl<C: ConnectionComposition> DriverLifecycle<C::Driver> for Records<C> {
    fn terminated(&mut self, reason: Termination, deferred: &mut Deferred<'_, C::Driver>) {
        let cause = if reason == Termination::Panicked {
            AbortCause::Panicked
        } else {
            AbortCause::DriverDropped
        };
        C::Protocol::base(&self.outside).lend_filled(|kept| kept.end(cause));
        if let Some(watch) = self.handshake_watch.take() {
            deferred.later().discard(watch);
        }
        if let Some(wait) = self.selection_wait.take() {
            deferred.later().discard(wait);
        }
        if let Some(task) = self.selection_task.take() {
            if reason == Termination::Panicked {
                deferred.wakes().wake(task)
            } else {
                deferred.wakes().discard(task)
            }
        }
    }
}

/// Associates a protocol composition with any mutable access to a [`Connection`].
pub trait ConnectionState: MutState<State = Connection<Self::Composition>> {
    /// The protocol composition.
    type Composition: ConnectionComposition;
}
impl<S, C: ConnectionComposition> ConnectionState for S
where
    S: MutState<State = Connection<C>>,
{
    type Composition = C;
}

struct Project<S>(S);
impl<S: ConnectionState> MutState for Project<S> {
    type State =
        DriverHost<<S::Composition as ConnectionComposition>::Driver, Records<S::Composition>>;
    fn with_mut<R>(&mut self, op: impl FnOnce(&mut Self::State) -> R) -> R {
        self.0.with_mut(|connection| op(&mut connection.host))
    }
}

/// Cleanup shared by the connection and any enclosing application slot.
/// Field order keeps writer notifications held through tree destruction.
#[doc(hidden)]
pub struct Cleanup<Q: Composition> {
    deferred: Owned<Deferred<'static, Q>>,
    hold: Option<Hold>,
    pub(crate) effects: Option<v1::streams::delivery::Scope>,
}

impl<Q: Composition> Default for Cleanup<Q> {
    fn default() -> Self {
        Self {
            deferred: Owned::default(),
            hold: None,
            effects: None,
        }
    }
}

impl<Q: Composition> Cleanup<Q> {
    pub(crate) fn run<R>(op: impl FnOnce(&mut Self) -> R) -> R {
        v1::streams::delivery::within(|scope| {
            let mut cleanup = Self::default();
            let result = nitori_sync::unwinding::catch(|| op(&mut cleanup));
            *scope = cleanup.effects.take();
            let mut steps = nitori_sync::unwinding::Steps::new();
            steps.run(|| drop(cleanup));
            steps.finish_with(result)
        })
    }

    pub(crate) fn hold_writers(&mut self, queue: &Queue) {
        self.hold.get_or_insert_with(|| queue.hold());
    }

    // A layer operation that creates handles has to distinguish failure
    // of its final notifications from unrelated cleanup failures.
    pub(crate) fn release_layer(self) -> std::thread::Result<()> {
        drop(self.deferred);
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(self.hold)))
    }
}

/// A synchronous connection borrow without the polling right.
/// When already inside a borrow, use [`Self::lend_checked`] with a proof
/// prepared before entering the borrow for any external capability.
pub struct ConnectionEntry<'a, 'b, 'c, C: ConnectionComposition> {
    tx: Entry<'a, 'b, 'c, C>,
}

enum Entry<'a, 'b, 'c, C: ConnectionComposition> {
    Loan(&'a mut Transaction<'c, 'static, C::Driver, Records<C>>),
    Claim(&'a mut ClaimTransaction<'b, 'c, 'static, C::Driver, Records<C>>),
}

impl<C: ConnectionComposition> Entry<'_, '_, '_, C> {
    fn host(&self) -> &DriverHost<C::Driver, Records<C>> {
        match self {
            Self::Loan(tx) => tx.host(),
            Self::Claim(tx) => tx.host(),
        }
    }
    fn update<R>(
        &mut self,
        op: impl FnOnce(&mut Records<C>, &mut Deferred<'static, C::Driver>) -> R,
    ) -> R {
        match self {
            Self::Loan(tx) => tx.update(op),
            Self::Claim(tx) => tx.update(op),
        }
    }
}

/// The unique polling right. Dropping it terminates the connection.
///
/// The polling right does not grant permission to enqueue internal requests.
///
/// ```compile_fail,E0277
/// use nitori_driver::structure::KeyAddress;
/// use sakuya_connection::{connection_driver::{ConnectionComposition, ExclusiveDriver},
///                         kind::StartInitialPath};
/// fn enqueue<C: ConnectionComposition>(driver: &mut ExclusiveDriver<C>) {
///     driver.lend::<_, StartInitialPath<C::Choices, C::Protocol>, _>(
///         &KeyAddress::here(), |_| (),
///     );
/// }
/// ```
#[must_use = "poll the connection driver, dropping it terminates the connection"]
pub struct ConnectionDriver<S: ConnectionState> {
    claim: DriverClaim<
        Project<S>,
        <S::Composition as ConnectionComposition>::Driver,
        Records<S::Composition>,
    >,
    writers: Queue,
    returned: bool,
}

/// The driver for a connection owned directly by the polling task.
pub type ExclusiveDriver<C> = ConnectionDriver<Exclusive<Connection<C>>>;

impl<C: ConnectionComposition> Connection<C> {
    fn queue(outside: &PartsRetainedOf<C::Choices, C::Protocol>) -> Queue {
        C::Protocol::base(outside).lend_filled(|kept| kept.writers.clone())
    }
    /// Whether the driver has ever been claimed, including after termination.
    pub fn claimed(&self) -> bool {
        self.host.claimed()
    }
    pub(crate) fn writers(&self) -> &Queue {
        &self.host.lifecycle().writers
    }
    pub(crate) fn transact<R>(
        &mut self,
        cleanup: &mut Cleanup<C::Driver>,
        op: impl FnOnce(&mut ConnectionEntry<'_, '_, '_, C>) -> R,
    ) -> R {
        cleanup
            .effects
            .get_or_insert_with(|| self.host.lifecycle().loans.hold());
        cleanup.hold.get_or_insert_with(|| self.writers().hold());
        self.host.transact_deferred(&mut cleanup.deferred, |tx| {
            op(&mut ConnectionEntry {
                tx: Entry::Loan(tx),
            })
        })
    }
    /// Run a synchronous operation on directly owned state. Shared callers
    /// should use a handle so cleanup happens after unlocking.
    pub fn with_driver<R>(
        &mut self,
        op: impl FnOnce(&mut ConnectionEntry<'_, '_, '_, C>) -> R,
    ) -> R {
        scope::<C, _>(|deferred| self.transact(deferred, op))
    }
}

fn scope<C: ConnectionComposition, R>(op: impl FnOnce(&mut Cleanup<C::Driver>) -> R) -> R {
    Cleanup::run(op)
}
impl<C: ConnectionComposition> ConnectionEntry<'_, '_, '_, C> {
    pub(crate) fn records(&self) -> &Records<C> {
        self.tx.host().lifecycle()
    }
    pub(crate) fn outside(&self) -> &PartsRetainedOf<C::Choices, C::Protocol> {
        &self.tx.host().lifecycle().outside
    }
    pub(crate) fn is_stopped(&self) -> bool {
        self.tx.host().completed()
    }
    pub(crate) fn attachment(&self) -> Attachment {
        self.tx.host().lifecycle().attachment
    }
    pub(crate) fn set_attachment(&mut self, attachment: Attachment) {
        self.tx.update(|records, _| records.attachment = attachment);
    }
    pub(crate) fn wake_driver(&mut self) {
        self.tx.update(|records, deferred| {
            if let Some(task) = records.selection_task.take() {
                deferred.wakes().wake(task)
            }
        });
    }
    fn reason(&self) -> CloseReason<CloseCauseOf<C::Choices, C::Protocol>> {
        C::Protocol::base(self.outside())
            .lend(|kept| ConnectionHandleRemains::reason_once_ended(kept.as_deref()))
    }
}
impl<S: ConnectionState> ConnectionDriver<S> {
    /// Claims the polling right. Returns [`DriverClaimedError`] if the host
    /// has stopped or a driver has already claimed it.
    pub fn new(mut state: S) -> Result<Self, DriverClaimedError> {
        let writers = state.with_mut(|connection| connection.writers().clone());
        let claim = DriverHost::claim(Project(state))?;
        Ok(Self {
            claim,
            writers,
            returned: false,
        })
    }
    pub(crate) fn writers(&self) -> &Queue {
        &self.writers
    }
    /// Runs an operation without lending the polling right.
    pub fn with_driver<R>(
        &mut self,
        op: impl FnOnce(&mut ConnectionEntry<'_, '_, '_, S::Composition>) -> R,
    ) -> R {
        scope::<S::Composition, _>(|deferred| self.with_driver_deferred(deferred, op))
    }
    pub(crate) fn with_driver_deferred<R>(
        &mut self,
        deferred: &mut Cleanup<<S::Composition as ConnectionComposition>::Driver>,
        op: impl FnOnce(&mut ConnectionEntry<'_, '_, '_, S::Composition>) -> R,
    ) -> R {
        self.with_claim(deferred, |tx| {
            op(&mut ConnectionEntry {
                tx: Entry::Claim(tx),
            })
        })
    }

    fn with_claim<R>(
        &mut self,
        cleanup: &mut Cleanup<<S::Composition as ConnectionComposition>::Driver>,
        op: impl FnOnce(
            &mut ClaimTransaction<
                '_,
                '_,
                'static,
                <S::Composition as ConnectionComposition>::Driver,
                Records<S::Composition>,
            >,
        ) -> R,
    ) -> R {
        self.claim
            .transact_claim_deferred(&mut cleanup.deferred, |tx| {
                // A waiting borrower must never inherit an earlier borrow's wakes.
                cleanup
                    .effects
                    .get_or_insert_with(|| tx.host().lifecycle().loans.hold());
                cleanup.hold.get_or_insert_with(|| self.writers.hold());
                op(tx)
            })
    }
    pub(crate) fn stop_deferred(
        &mut self,
        deferred: &mut Cleanup<<S::Composition as ConnectionComposition>::Driver>,
    ) {
        self.with_claim(deferred, |tx| tx.stop(Termination::DriverDropped));
    }
}
impl<C: ConnectionComposition> ConnectionDriver<Exclusive<Connection<C>>> {
    /// Claims a freshly constructed connection without synchronization.
    pub fn exclusive(connection: Connection<C>) -> Result<Self, DriverClaimedError> {
        Self::new(Exclusive::new(connection))
    }
}
impl<S: ConnectionState> Drop for ConnectionDriver<S> {
    fn drop(&mut self) {
        let mut steps = nitori_sync::unwinding::Steps::new();
        steps.run(|| scope::<S::Composition, _>(|deferred| self.stop_deferred(deferred)));
    }
}

// Keep destruction generic over the whole value. Otherwise drop checking
// normalizes the composition root and asks every caller to prove KindFor.
pub(crate) struct Owned<T>(Option<core::mem::ManuallyDrop<T>>);
impl<T> Owned<T> {
    fn new(value: T) -> Self {
        Self(Some(core::mem::ManuallyDrop::new(value)))
    }
}
impl<T: Default> Default for Owned<T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}
impl<T> core::ops::Deref for Owned<T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.0.as_deref().expect("taken only in drop")
    }
}
impl<T> core::ops::DerefMut for Owned<T> {
    fn deref_mut(&mut self) -> &mut T {
        self.0.as_deref_mut().expect("taken only in drop")
    }
}
impl<T> Drop for Owned<T> {
    fn drop(&mut self) {
        if let Some(value) = self.0.take() {
            drop(core::mem::ManuallyDrop::into_inner(value))
        }
    }
}
impl<C: ConnectionComposition> Records<C> {
    pub(crate) fn outside(&self) -> &PartsRetainedOf<C::Choices, C::Protocol> {
        &self.outside
    }
    pub(crate) fn base(&self) -> &Retained<ConnectionHandleRemainsOf<C::Choices, C::Protocol>> {
        C::Protocol::base(&self.outside)
    }
}
