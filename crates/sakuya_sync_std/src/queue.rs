//! The delivery queue of a receiver whose deliverers post from other
//! threads.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use sakuya_connection::v1::input::LogicalPathDatagramReceiver;
use sakuya_datagram_routing_v1::claim::candidate::DatagramClaimCandidate;
use sakuya_datagram_routing_v1::claim::finish::UnclaimedHandoff;
use sakuya_datagram_routing_v1::claim::queue::{
    DatagramDeliveryPoster, DatagramDeliveryQueue, DatagramDeliveryQueueState, PostRefusedError,
    QueueByteCapacityError,
};
use sakuya_link::{CopiedPayload, Link, ReceivedDatagram};

/// The state of a queue behind its mutex.
type Shared<Inner, L, Handoff> = Mutex<DatagramDeliveryQueueState<Inner, L, Handoff>>;

/// Locks `shared`, taking a lock a panic poisoned as it is: the state holds
/// no invariant a panic could break midway, and the queue is closed while a
/// panic unwinds.
fn lock<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>>(
    shared: &Shared<Inner, L, Handoff>,
) -> MutexGuard<'_, DatagramDeliveryQueueState<Inner, L, Handoff>> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The delivery queue of a receiver whose deliverers post from other
/// threads (`MutexDatagramDeliveryQueue`): its state behind a mutex of std,
/// which the queue holds through an `Arc` and its posters through a weak
/// one.
///
/// It and its posters are `Send` and `Sync` when the records are `Send`:
/// the owned datagram and the handoff of the candidates, and the link of
/// the arrival facts.
pub struct MutexDatagramDeliveryQueue<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> {
    shared: Arc<Shared<Inner, L, Handoff>>,
}

impl<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> DatagramDeliveryQueue<Inner, L, Handoff>
    for MutexDatagramDeliveryQueue<Inner, L, Handoff>
{
    type Poster = MutexDatagramDeliveryPoster<Inner, L, Handoff>;
    type Locked<'a>
        = MutexGuard<'a, DatagramDeliveryQueueState<Inner, L, Handoff>>
    where
        Self: 'a;

    fn new(byte_capacity: usize) -> Result<Self, QueueByteCapacityError> {
        Ok(Self {
            shared: Arc::new(Mutex::new(DatagramDeliveryQueueState::new(byte_capacity)?)),
        })
    }

    fn poster(&self) -> MutexDatagramDeliveryPoster<Inner, L, Handoff> {
        MutexDatagramDeliveryPoster {
            shared: Arc::downgrade(&self.shared),
        }
    }

    fn lock(&mut self) -> MutexGuard<'_, DatagramDeliveryQueueState<Inner, L, Handoff>> {
        lock(&self.shared)
    }
}

impl<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> Drop
    for MutexDatagramDeliveryQueue<Inner, L, Handoff>
{
    fn drop(&mut self) {
        let closed = lock(&self.shared).close();
        // the records and the waker go outside the lock: dropping a
        // candidate may hand a datagram off
        drop(closed);
    }
}

impl<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> fmt::Debug
    for MutexDatagramDeliveryQueue<Inner, L, Handoff>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MutexDatagramDeliveryQueue")
            .field("queued", &lock(&self.shared).len())
            .finish_non_exhaustive()
    }
}

/// A delivery queue whose deliverers post from other threads is a receiver
/// of a logical path.
impl<Lk, H> LogicalPathDatagramReceiver<Lk>
    for MutexDatagramDeliveryQueue<ReceivedDatagram<CopiedPayload, Lk>, Lk, H>
where
    Lk: Link,
    H: UnclaimedHandoff<ReceivedDatagram<CopiedPayload, Lk>>,
{
    type Handoff = H;
    type Locked<'a>
        = MutexGuard<'a, DatagramDeliveryQueueState<ReceivedDatagram<CopiedPayload, Lk>, Lk, H>>
    where
        Self: 'a;

    fn lock(&mut self) -> Self::Locked<'_> {
        lock(&self.shared)
    }
}

/// The poster of a [`MutexDatagramDeliveryQueue`].
pub struct MutexDatagramDeliveryPoster<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> {
    shared: Weak<Shared<Inner, L, Handoff>>,
}

impl<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> DatagramDeliveryPoster<Inner, L, Handoff>
    for MutexDatagramDeliveryPoster<Inner, L, Handoff>
{
    fn post(
        &self,
        datagram: &ReceivedDatagram<&[u8], L>,
        candidate: DatagramClaimCandidate<Inner, L::Local, Handoff>,
    ) -> Result<(), PostRefusedError> {
        let Some(shared) = self.shared.upgrade() else {
            return Err(PostRefusedError::Closed);
        };
        let posted = lock(&shared).try_post(datagram, candidate);
        // A closed or full queue hands the candidate back, dropped here,
        // outside the lock.
        match posted {
            Ok(waker) => {
                if let Some(waker) = waker {
                    waker.wake();
                }
                Ok(())
            }
            Err(refused) => Err(refused.error),
        }
    }

    fn is_closed(&self) -> bool {
        self.shared
            .upgrade()
            .is_none_or(|shared| lock(&shared).is_closed())
    }
}

impl<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> Clone
    for MutexDatagramDeliveryPoster<Inner, L, Handoff>
{
    fn clone(&self) -> Self {
        Self {
            shared: Weak::clone(&self.shared),
        }
    }
}

impl<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> fmt::Debug
    for MutexDatagramDeliveryPoster<Inner, L, Handoff>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MutexDatagramDeliveryPoster")
            .field("closed", &self.is_closed())
            .finish()
    }
}
