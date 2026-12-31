//! The packet header bit negotiated independently of version and path.
use crate::{
    send_strategy::PlannedPacketKind,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::Choices,
};
use core::{cell::RefCell, mem::ManuallyDrop, task::Waker};
use sakuya_wire::version::Version;
use sakuya_wire_v1::{header::QuicBitReception, role::Role};
use std::{
    collections::{HashMap, hash_map::Entry},
    sync::{LazyLock, Mutex, MutexGuard, PoisonError},
    thread::{ThreadId, current_id},
};

/// A link that cannot deliver every first byte cannot meet this connection's promise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, snafu::Snafu)]
#[snafu(display("link cannot receive packets with a clear QUIC Bit"))]
pub struct IncompatibleQuicBitError;

/// Public header facts at the start of a new packet.
#[derive(Clone, Copy, Debug)]
pub struct QuicBitContext<'a, K> {
    /// Packet type, including the distinction between ordinary and probing packets.
    pub kind: PlannedPacketKind,
    /// Whether this is a newly sealed close packet.
    pub closing: bool,
    /// The sending endpoint.
    pub role: Role,
    /// The version of the keys actually used.
    pub version: Version,
    /// Logical path on which the packet is sent.
    pub path: &'a K,
}
/// QUIC Bit behavior retained through closing.
pub trait QuicBitSpec: 'static {
    /// Receive rule promised locally.
    fn reception(&self) -> QuicBitReception;
    /// Choose the bit at packet start, including any required permission check.
    fn fixed_bit<K: crate::layer::LogicalPathKey>(
        &mut self,
        context: QuicBitContext<'_, K>,
    ) -> bool;
}
/// Initialize the connection-wide state from its part's inputs.
pub trait QuicBitStart<T: Choices, P: PartStarts<T, P>>: QuicBitSpec {
    /// Take the configured policy, using the explicitly configured crypto backend.
    fn start(input: &mut ConnectionStartOf<T, P>, crypto: &T::Crypto) -> Self;
}
/// Consume only fully validated, current peer parameters.
pub trait PeerQuicBit<P, S>: QuicBitSpec {
    /// Called on acceptance, including while remembered limits are still active.
    fn received(&mut self, slots: &S);
}
/// Strict RFC 9000 behavior.
#[derive(Default, Debug)]
pub struct FixedQuicBit;
impl QuicBitSpec for FixedQuicBit {
    fn reception(&self) -> QuicBitReception {
        QuicBitReception::SetOnly
    }
    fn fixed_bit<K: crate::layer::LogicalPathKey>(&mut self, _: QuicBitContext<'_, K>) -> bool {
        true
    }
}
impl<T: Choices, P: PartStarts<T, P>> QuicBitStart<T, P> for FixedQuicBit {
    fn start(_: &mut ConnectionStartOf<T, P>, _: &T::Crypto) -> Self {
        Self
    }
}
impl<P, S> PeerQuicBit<P, S> for FixedQuicBit {
    fn received(&mut self, _: &S) {}
}
/// A link waiting to be committed to a path request. Prepare it outside
/// the loan when the transport supplies its capability dynamically.
pub struct QuicBitLink<L: 'static> {
    link: Option<L>,
    allows_clear: bool,
}

impl<L: sakuya_link::Link + 'static> QuicBitLink<L> {
    /// Sample the transport before entering the connection.
    pub fn new(link: L) -> Self {
        Self::admitted(link)
    }

    /// Take ownership before querying the link so even an unwinding
    /// guard defers destruction until the outermost loan ends.
    pub fn admitted(link: L) -> Self {
        let mut candidate = Self {
            link: Some(link),
            allows_clear: false,
        };
        candidate.allows_clear = candidate.link().allows_any_first_byte();
        candidate
    }

    /// The link before submission.
    pub fn link(&self) -> &L {
        self.link.as_ref().expect("a pending request owns its link")
    }

    pub(crate) fn commit(mut self) -> L {
        self.link.take().expect("a request commits once")
    }
}

// A by-value guard may be given the last handle *inside* a shared loan.
// Keep rejected handles until the outermost synchronous lender has
// unlocked, even during unwinding. Release needs type erasure:
// nested loans may involve unrelated link types, including !Send ones.
type Releases = Vec<Box<dyn core::any::Any>>;

#[derive(Default)]
struct LoanEnd {
    releases: Releases,
    tasks: Vec<Waker>,
}

std::thread_local! {
    static LOAN_END: RefCell<Option<LoanEnd>> = const { RefCell::new(None) };
    // !Send values cannot go in the process-wide table. This slot has
    // no TLS destructor. The outer guard takes the entire Vec, including
    // its allocation, before invoking any callbacks.
    static EXIT_RELEASES: ManuallyDrop<RefCell<Releases>> =
        const { ManuallyDrop::new(RefCell::new(Vec::new())) };
}

// Only used by destructors running after LOAN_END. The thread ID survives
// teardown even if the thread handle itself is no longer available.
#[cold]
fn exit_loans() -> MutexGuard<'static, HashMap<ThreadId, Vec<Waker>>> {
    static LOANS: LazyLock<Mutex<HashMap<ThreadId, Vec<Waker>>>> = LazyLock::new(Mutex::default);
    LOANS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Wake an extension waiter once the outermost shared connection loan
/// on this thread has returned. Without such a loan, wake it immediately.
#[doc(hidden)]
pub fn wake_after_loan(task: Waker) {
    let mut task = Some(task);
    let mut enqueue = |tasks: &mut Vec<Waker>| tasks.extend(task.take());
    if LOAN_END
        .try_with(|pending| {
            if let Some(end) = pending.borrow_mut().as_mut() {
                enqueue(&mut end.tasks);
            }
        })
        .is_err()
        && let Some(tasks) = exit_loans().get_mut(&current_id())
    {
        enqueue(tasks);
    }
    if let Some(task) = task {
        task.wake();
    }
}

// The guard must take the releases on the thread that entered the loan.
pub(crate) struct LinkLoan(LoanScope, core::marker::PhantomData<LoanEnd>);

enum LoanScope {
    Nested,
    Local,
    DuringExit(ThreadId),
}

impl LinkLoan {
    pub(crate) fn enter() -> Self {
        let scope = LOAN_END
            .try_with(|pending| {
                let mut pending = pending.borrow_mut();
                if pending.is_some() {
                    return LoanScope::Nested;
                }
                *pending = Some(LoanEnd::default());
                LoanScope::Local
            })
            .unwrap_or_else(|_| {
                let id = current_id();
                match exit_loans().entry(id) {
                    Entry::Occupied(_) => LoanScope::Nested,
                    Entry::Vacant(slot) => {
                        slot.insert(Vec::new());
                        LoanScope::DuringExit(id)
                    }
                }
            });
        Self(scope, core::marker::PhantomData)
    }
}

impl Drop for LinkLoan {
    fn drop(&mut self) {
        let end = match self.0 {
            LoanScope::Nested => return,
            LoanScope::Local => LOAN_END
                .with_borrow_mut(Option::take)
                .expect("the outer loan owns the batch"),
            LoanScope::DuringExit(id) => {
                let tasks = exit_loans()
                    .remove(&id)
                    .expect("the outer loan owns the batch");
                let releases = EXIT_RELEASES.with(|slot| slot.take());
                LoanEnd { tasks, releases }
            }
        };
        let mut batch = crate::shared::writer_wakes::WakeBatch::default();
        for task in end.tasks {
            batch.wake(task);
        }
        for release in end.releases {
            batch.run(|| drop(release));
        }
    }
}

fn release_after_loan<L: 'static>(link: &mut Option<L>) {
    if link.is_none() || !core::mem::needs_drop::<L>() {
        return;
    }
    let mut defer = |releases: &mut Releases| {
        if let Some(link) = link.take() {
            releases.push(Box::new(link));
        }
    };
    if LOAN_END
        .try_with(|pending| {
            if let Some(end) = pending.borrow_mut().as_mut() {
                defer(&mut end.releases);
            }
        })
        .is_err()
        && exit_loans().contains_key(&current_id())
    {
        EXIT_RELEASES.with(|slot| defer(&mut slot.borrow_mut()));
    }
}

impl<L> Drop for QuicBitLink<L> {
    fn drop(&mut self) {
        release_after_loan(&mut self.link);
    }
}

/// A retained link or link-path identity. Removal inside a shared
/// connection or application loan releases the endpoint values on this
/// thread after the outermost synchronous loan. No Send bound is needed.
#[derive(Debug)]
pub struct DeferredLinkId<L: 'static>(Option<L>);

impl<L> DeferredLinkId<L> {
    /// Protect an owned identity immediately upon acquiring it.
    pub fn new(id: L) -> Self {
        Self(Some(id))
    }
}

impl<L> core::ops::Deref for DeferredLinkId<L> {
    type Target = L;
    fn deref(&self) -> &L {
        self.0.as_ref().expect("only drop removes the identity")
    }
}
impl<L> Drop for DeferredLinkId<L> {
    fn drop(&mut self) {
        release_after_loan(&mut self.0);
    }
}

#[cfg(feature = "test-util")]
/// Run a test operation with the same thread-local link retention as a
/// connection loan. Deferred identities are released on this thread when
/// the outermost loan returns or unwinds. No connection lock is acquired.
pub fn with_link_loan<R>(op: impl FnOnce() -> R) -> R {
    let _loan = LinkLoan::enter();
    op()
}

/// Root state shared by ordinary packet processing and closing.
pub struct QuicBitState<P: LogicalPathKeys>(pub(crate) P::QuicBit);
impl<P: LogicalPathKeys> QuicBitState<P> {
    /// Check the actual transport before constructing a driver.
    /// # Errors
    /// The link cannot receive the bit values in the initial commitment.
    pub fn check_initial(
        accepts_clear: bool,
        link: &impl sakuya_link::Link,
    ) -> Result<(), IncompatibleQuicBitError> {
        if accepts_clear && !link.allows_any_first_byte() {
            Err(IncompatibleQuicBitError)
        } else {
            Ok(())
        }
    }

    /// Check the receiving transport without calling it during migration.
    /// # Errors
    /// The receiving link cannot meet the connection's commitment.
    pub fn check_arrival<L: sakuya_link::Link>(
        &self,
        arrival: &sakuya_link::ArrivalFacts<L>,
    ) -> Result<(), IncompatibleQuicBitError> {
        self.check_reception(arrival.allows_any_first_byte())
    }

    /// Validate a capability sampled before a path claim.
    /// # Errors
    /// The link cannot receive all advertised bit values.
    pub fn check_capability<L>(
        &self,
        link: &QuicBitLink<L>,
    ) -> Result<(), IncompatibleQuicBitError> {
        self.check_reception(link.allows_clear)
    }

    fn check_reception(&self, allows_clear: bool) -> Result<(), IncompatibleQuicBitError> {
        if self.0.reception().accepts(false) && !allows_clear {
            Err(IncompatibleQuicBitError)
        } else {
            Ok(())
        }
    }
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct QuicBitState;
}
impl<P: LogicalPathKeys> nitori_driver::id::Numbered for QuicBitState<P> {
    type Number = <number::QuicBitState as nitori_driver::id::Numbered>::Number;
}

#[cfg(test)]
mod tests {
    use super::{LinkLoan, wake_after_loan};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::task::Wake;

    #[derive(Default)]
    struct Task(AtomicUsize);
    impl Wake for Task {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn extension_waiters_wake_after_the_outermost_loan() {
        let task = Arc::new(Task::default());
        let outer = LinkLoan::enter();
        let inner = LinkLoan::enter();
        wake_after_loan(task.clone().into());
        drop(inner);
        assert_eq!(task.0.load(Ordering::Relaxed), 0);
        drop(outer);
        assert_eq!(task.0.load(Ordering::Relaxed), 1);
        wake_after_loan(task.clone().into());
        assert_eq!(task.0.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn teardown_defers_wakes_and_local_releases_until_the_outermost_loan_ends() {
        use std::{cell::Cell, rc::Rc, sync::mpsc};

        struct LocalId {
            task: Arc<Task>,
            wakes_at_drop: Rc<Cell<Option<usize>>>,
        }
        impl Drop for LocalId {
            fn drop(&mut self) {
                self.wakes_at_drop
                    .set(Some(self.task.0.load(Ordering::Relaxed)));
            }
        }

        struct DuringExit(mpsc::Sender<(bool, usize, Option<usize>)>);
        impl Drop for DuringExit {
            fn drop(&mut self) {
                let destroyed = super::LOAN_END.try_with(|_| ()).is_err();
                let task = Arc::new(Task::default());
                let wakes_at_drop = Rc::new(Cell::new(None));
                let observe = || {
                    let _ = self.0.send((
                        destroyed,
                        task.0.load(Ordering::Relaxed),
                        wakes_at_drop.get(),
                    ));
                };
                let outer = LinkLoan::enter();
                let inner = LinkLoan::enter();
                wake_after_loan(task.clone().into());
                drop(super::DeferredLinkId::new(LocalId {
                    task: task.clone(),
                    wakes_at_drop: wakes_at_drop.clone(),
                }));
                drop(inner);
                observe();
                drop(outer);
                observe();
                wake_after_loan(task.clone().into());
                observe();
            }
        }

        std::thread_local! {
            static EXIT: Cell<Option<DuringExit>> = const { Cell::new(None) };
        }
        let (send, receive) = mpsc::channel();
        std::thread::spawn(move || {
            // Destructors run in reverse order of initialization.
            EXIT.set(Some(DuringExit(send)));
            drop(LinkLoan::enter());
        })
        .join()
        .unwrap();
        assert_eq!(
            receive.into_iter().collect::<Vec<_>>(),
            [(true, 0, None), (true, 1, Some(1)), (true, 2, Some(1)),]
        );
    }
}
