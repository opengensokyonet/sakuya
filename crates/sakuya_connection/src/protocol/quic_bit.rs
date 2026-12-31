//! The packet header bit negotiated independently of version and path.
use super::Releases;
use crate::{
    send_strategy::PlannedPacketKind,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::Choices,
};
use sakuya_wire::version::Version;
use sakuya_wire_v1::{header::QuicBitReception, role::Role};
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
    sampled: bool,
    releases: Option<Releases<L>>,
}

impl<L: sakuya_link::Link + 'static> QuicBitLink<L> {
    /// Sample the transport before entering the connection.
    pub fn new(link: L) -> Self {
        Self::admitted(link)
    }

    /// Sample a standalone candidate. Connection capabilities attach
    /// their own retirement queue before validating a submission.
    pub fn admitted(link: L) -> Self {
        Self::sample(link, None)
    }
    pub(crate) fn unsampled(link: L) -> Self {
        Self {
            link: Some(link),
            allows_clear: false,
            releases: None,
            sampled: false,
        }
    }
    pub(crate) fn prepare(&mut self, releases: Releases<L>) {
        self.releases = Some(releases);
        if !self.sampled {
            self.allows_clear = self.link().allows_any_first_byte();
            self.sampled = true;
        }
    }
    pub(crate) fn protected(link: L, releases: Releases<L>) -> Self {
        Self::sample(link, Some(releases))
    }
    fn sample(link: L, releases: Option<Releases<L>>) -> Self {
        let mut candidate = Self {
            sampled: true,
            releases,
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

impl<L> Drop for QuicBitLink<L> {
    fn drop(&mut self) {
        if let Some(queue) = &self.releases
            && let Some(link) = self.link.take()
        {
            queue.retire(link);
        }
    }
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
    use super::Releases;
    use crate::shared::writer_wakes::Queue;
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
        let queue = Queue::default();
        let outer = queue.hold();
        let inner = queue.hold();
        queue.wake(task.clone().into());
        drop(inner);
        assert_eq!(task.0.load(Ordering::Relaxed), 0);
        drop(outer);
        assert_eq!(task.0.load(Ordering::Relaxed), 1);
        queue.wake(task.clone().into());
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
                let destroyed = SENTINEL.try_with(|_| ()).is_err();
                let task = Arc::new(Task::default());
                let wakes_at_drop = Rc::new(Cell::new(None));
                let observe = || {
                    let _ = self.0.send((
                        destroyed,
                        task.0.load(Ordering::Relaxed),
                        wakes_at_drop.get(),
                    ));
                };
                let releases = Releases::default();
                let outer_ids = releases.hold();
                let inner_ids = releases.hold();
                let queue = Queue::default();
                let outer = queue.hold();
                let inner = queue.hold();
                queue.wake(task.clone().into());
                drop(releases.protect(LocalId {
                    task: task.clone(),
                    wakes_at_drop: wakes_at_drop.clone(),
                }));
                drop(inner);
                drop(inner_ids);
                observe();
                drop(outer);
                drop(outer_ids);
                observe();
                queue.wake(task.clone().into());
                observe();
            }
        }

        std::thread_local! {
            static SENTINEL: String = String::from("test");
            static EXIT: Cell<Option<DuringExit>> = const { Cell::new(None) };
        }
        let (send, receive) = mpsc::channel();
        std::thread::spawn(move || {
            // Destructors run in reverse order of initialization.
            EXIT.set(Some(DuringExit(send)));
            SENTINEL.with(|_| ());
        })
        .join()
        .unwrap();
        assert_eq!(
            receive.into_iter().collect::<Vec<_>>(),
            [(true, 0, None), (true, 1, Some(1)), (true, 2, Some(1)),]
        );
    }
}
