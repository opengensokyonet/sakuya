//! One ordered log per layer for driver notifications and returned stream halves.
//! The owner takes them before calling any stream code.

use core::{marker::PhantomData, task::Waker};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use sakuya_stream_sets::resets::StreamResets;
use sakuya_stream_v1::{connection::LayerEnd, send_options::destination::Unfulfilled};
use sakuya_wire_v1::stream_id::StreamId;

use crate::v1::{
    send_planning::{HostSendStrategyTypes, StrategyPublisherForTicket, StrategyPublisherOf},
    streams::{
        FlowControlParameters,
        control::{ByOwner, Control},
        send::{StreamIntent, StreamIntentKey, StreamSetFrameSummary},
    },
};

pub(super) enum Notice<Support> {
    Parameters(FlowControlParameters, Support),
    Window(usize),
    Delivered(StreamSetFrameSummary),
    Lost(StreamSetFrameSummary),
    Unfulfilled(StreamIntentKey, Unfulfilled),
    ReclaimWriter(StreamId),
    ReclaimReader(StreamId),
}

enum End<Lc> {
    Live,
    Normal(LayerEnd<Lc>),
    Panicked(LayerEnd<Lc>),
    Notified(LayerEnd<Lc>),
}

struct Pending<Lc, Support> {
    queue: VecDeque<Notice<Support>>,
    // Clone only the Arc under lock. The connection queue owns delivery.
    driver: Option<Arc<crate::shared::writer_wakes::DeferredTask>>,
    // An unwind must be able to record the end without allocating.
    end: End<Lc>,
}

/// The driver's control component for a stream set held by the owner.
/// Each activation shares one record with its owner and held stream halves.
pub struct StreamNotices<Lc, Support, Params> {
    pending: Arc<Mutex<Pending<Lc, Support>>>,
    parameters: PhantomData<fn() -> Params>,
    pub(super) wakes: crate::shared::writer_wakes::Queue,
}

pub(super) enum Delivery<Lc, Support> {
    Next(Notice<Support>),
    End(LayerEnd<Lc>),
    Wake(LayerEnd<Lc>),
    Idle,
    Finished,
}

impl<Lc, Support, Params> StreamNotices<Lc, Support, Params> {
    pub(super) fn new(window: Option<usize>, wakes: crate::shared::writer_wakes::Queue) -> Self {
        let mut queue = VecDeque::new();
        if let Some(window) = window {
            queue.push_back(Notice::Window(window));
        }
        Self {
            wakes,
            pending: Arc::new(Mutex::new(Pending {
                queue,
                driver: None,
                end: End::Live,
            })),
            parameters: PhantomData,
        }
    }

    pub(super) fn share(&self) -> Self {
        Self {
            wakes: self.wakes.clone(),
            pending: Arc::clone(&self.pending),
            parameters: PhantomData,
        }
    }

    pub(super) fn same_layer(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.pending, &other.pending)
    }

    fn lock(&self) -> MutexGuard<'_, Pending<Lc, Support>> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn push(&self, notice: Notice<Support>) {
        let mut pending = self.lock();
        if matches!(pending.end, End::Live) {
            pending.queue.push_back(notice);
        }
    }

    pub(super) fn register(&self, waker: &Waker) {
        {
            let pending = self.lock();
            if !matches!(pending.end, End::Live)
                || pending
                    .driver
                    .as_ref()
                    .is_some_and(|old| old.will_wake(waker))
            {
                return;
            }
        }
        let next = self.wakes.deferred_task(waker.clone());
        let previous = {
            let mut pending = self.lock();
            if !matches!(pending.end, End::Live) {
                return;
            }
            pending.driver.replace(next)
        };
        drop(previous);
    }

    pub(super) fn reclaim(&self, notice: Notice<Support>) {
        let driver = {
            let mut pending = self.lock();
            if !matches!(pending.end, End::Live) {
                return;
            }
            pending.queue.push_back(notice);
            pending.driver.clone()
        };
        if let Some(driver) = driver {
            std::task::Wake::wake(driver);
        }
    }

    pub(super) fn end(&self) -> Option<LayerEnd<Lc>> {
        match &self.lock().end {
            End::Live => None,
            End::Normal(end) | End::Panicked(end) | End::Notified(end) => Some(end.clone()),
        }
    }

    // The normal end hook may unwind. Leave the original cause available
    // to the driver's cleanup path until that hook has actually returned.
    pub(super) fn deliver_end(&self, end: LayerEnd<Lc>, apply: impl FnOnce(LayerEnd<Lc>)) {
        self.lock().end = End::Panicked(end.clone());
        apply(end.clone());
        self.lock().end = End::Notified(end);
    }

    // Read outside the notice lock. A concurrent end hook wins if it
    // recorded a reason first, and cannot reopen a delivered end.
    pub(super) fn take_after_loss<F, A>(
        &self,
        layer: &crate::v1::application_handles::connection::driver::RetainedLayer<Lc, F, A>,
    ) -> Delivery<Lc, Support> {
        if let Some(end) = layer.end() {
            self.finish(End::Panicked(end));
        }
        self.take(false)
    }

    fn finish(&self, end: End<Lc>) {
        let driver = {
            let mut pending = self.lock();
            if !matches!(pending.end, End::Live) {
                return;
            }
            pending.end = end;
            pending.driver.take()
        };
        drop(driver);
    }

    // Leave the terminal notification in the record while processing
    // earlier feedback. If that panics, a later cleanup can still wake
    // waiters with the recorded reason, without using the publisher.
    pub(super) fn take(&self, publishing: bool) -> Delivery<Lc, Support> {
        let mut pending = self.lock();
        if publishing
            && !matches!(pending.end, End::Panicked(_))
            && let Some(notice) = pending.queue.pop_front()
        {
            return Delivery::Next(notice);
        }
        let (reason, delivery) = match &pending.end {
            End::Live => return Delivery::Idle,
            End::Notified(_) => return Delivery::Finished,
            End::Normal(end) if publishing => (end.clone(), Delivery::End(end.clone())),
            End::Normal(end) | End::Panicked(end) => (end.clone(), Delivery::Wake(end.clone())),
        };
        pending.end = End::Notified(reason);
        let remaining = core::mem::take(&mut pending.queue);
        drop(pending);
        drop(remaining);
        delivery
    }
}

impl<Lc, I, X, Params> Control<Lc, I, X, ByOwner> for StreamNotices<Lc, X::PeerSupport, Params>
where
    I: HostSendStrategyTypes,
    X: StreamResets,
{
    type SendParameters = Params;

    fn peer_transport_parameters_known<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        granted: FlowControlParameters,
        reset: X::PeerSupport,
    ) where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<Params>, Ij, Kp>,
    {
        self.push(Notice::Parameters(granted, reset));
    }

    fn layer_ended<Ij, Kp>(&mut self, _: &mut StrategyPublisherOf<I>, end: LayerEnd<Lc>)
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<Params>, Ij, Kp>,
    {
        self.finish(End::Normal(end));
    }

    fn driver_panicked(&mut self, end: LayerEnd<Lc>) {
        self.finish(End::Panicked(end));
    }

    fn update_congestion_window(&mut self, window: usize) {
        self.push(Notice::Window(window));
    }

    fn on_frame_delivered<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        summary: StreamSetFrameSummary,
    ) where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<Params>, Ij, Kp>,
    {
        self.push(Notice::Delivered(summary));
    }

    fn on_frame_lost<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        summary: StreamSetFrameSummary,
    ) where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<Params>, Ij, Kp>,
    {
        self.push(Notice::Lost(summary));
    }

    fn on_intent_unfulfilled<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        key: StreamIntentKey,
        cause: Unfulfilled,
    ) where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<Params>, Ij, Kp>,
    {
        self.push(Notice::Unfulfilled(key, cause));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Notices = StreamNotices<(), (), ()>;

    #[test]
    fn the_owner_finishes_before_the_discarding_thread_drops_the_stream_node() {
        use crate::v1::application_handles::connection::ConnectionHandleState;
        use sakuya_stream_v1::connection::{AbortCause, CloseReason};

        let mut state = ConnectionHandleState::<(), (), (), ()>::new();
        let id = state.building_layer();
        state.keep_selection(());
        state.layer_built();
        let layer = state.retain_after_end().retain_layer(Some(id));
        let owner = Notices::new(Some(4096), Default::default());
        let driver = owner.share();
        assert!(matches!(owner.take_after_loss(&layer), Delivery::Idle));

        // The connection records are final. Keep the tree's stream node
        // until the owner on the other thread has finished cleanup.
        drop(state);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                assert!(matches!(
                    owner.take_after_loss(&layer),
                    Delivery::Wake(LayerEnd::ConnectionClosed(CloseReason::Aborted(
                        AbortCause::Panicked
                    )))
                ));
                assert!(owner.lock().queue.is_empty());
            });
        });
        driver.finish(End::Panicked(layer.end().unwrap()));
        assert!(matches!(owner.take_after_loss(&layer), Delivery::Finished));
    }

    #[test]
    fn unwinding_end_hook_keeps_the_first_reason_for_cleanup() {
        let owner = Notices::new(None, Default::default());
        owner.finish(End::Normal(LayerEnd::ZeroRttRejected));
        let Delivery::End(end) = owner.take(true) else {
            panic!("expected normal end")
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            owner.deliver_end(end, |_| panic!("injected end failure"));
        }));
        assert!(result.is_err());
        assert!(matches!(
            owner.take(false),
            Delivery::Wake(LayerEnd::ZeroRttRejected)
        ));
        assert!(matches!(owner.take(false), Delivery::Finished));
    }

    #[test]
    fn notices_use_the_activation_identity_and_precede_a_normal_end() {
        let owner = Notices::new(Some(4096), Default::default());
        let driver = owner.share();
        assert!(owner.same_layer(&driver));
        assert!(!owner.same_layer(&Notices::new(Some(4096), Default::default())));
        driver.push(Notice::Unfulfilled(
            StreamIntentKey::MaxData,
            Unfulfilled::Ended,
        ));
        driver.push(Notice::Window(8192));
        driver.finish(End::Normal(LayerEnd::ZeroRttRejected));
        driver.push(Notice::Window(16384));

        assert!(matches!(
            owner.take(true),
            Delivery::Next(Notice::Window(4096))
        ));
        assert!(matches!(
            owner.take(true),
            Delivery::Next(Notice::Unfulfilled(
                StreamIntentKey::MaxData,
                Unfulfilled::Ended
            ))
        ));
        assert!(matches!(
            owner.take(true),
            Delivery::Next(Notice::Window(8192))
        ));
        assert!(matches!(
            owner.take(true),
            Delivery::End(LayerEnd::ZeroRttRejected)
        ));
        driver.finish(End::Panicked(LayerEnd::ZeroRttRejected));
        assert!(matches!(owner.take(false), Delivery::Finished));
    }

    #[test]
    fn missing_publisher_preserves_live_feedback_and_wakes_only_once_at_end() {
        let owner = Notices::new(Some(4096), Default::default());
        let driver = owner.share();
        assert!(matches!(owner.take(false), Delivery::Idle));
        assert!(matches!(
            owner.take(true),
            Delivery::Next(Notice::Window(4096))
        ));
        driver.push(Notice::Window(8192));
        driver.finish(End::Normal(LayerEnd::ZeroRttRejected));
        assert!(matches!(
            owner.take(false),
            Delivery::Wake(LayerEnd::ZeroRttRejected)
        ));
        assert!(matches!(owner.take(true), Delivery::Finished));
        assert!(owner.lock().queue.is_empty());
    }

    #[test]
    fn panic_bypasses_outstanding_feedback_even_when_the_publisher_survives() {
        let owner = Notices::new(Some(4096), Default::default());
        let driver = owner.share();
        driver.finish(End::Panicked(LayerEnd::ZeroRttRejected));
        assert!(matches!(
            owner.take(true),
            Delivery::Wake(LayerEnd::ZeroRttRejected)
        ));
        assert!(matches!(owner.take(false), Delivery::Finished));
        assert!(owner.lock().queue.is_empty());
    }

    #[test]
    fn returning_halves_wakes_the_latest_owner_outside_the_lock_until_rejection() {
        use sakuya_wire_v1::stream_id::{Directionality, Initiator, StreamId};
        use std::{
            sync::atomic::{AtomicUsize, Ordering},
            task::Wake,
        };

        struct Driver {
            record: Notices,
            wakes: AtomicUsize,
        }

        impl Wake for Driver {
            fn wake(self: Arc<Self>) {
                assert!(self.record.pending.try_lock().is_ok());
                self.wakes.fetch_add(1, Ordering::Relaxed);
            }
        }

        let owner = Notices::new(None, Default::default());
        let task = || {
            Arc::new(Driver {
                record: owner.share(),
                wakes: AtomicUsize::new(0),
            })
        };
        let first = task();
        let current = task();
        owner.register(&Waker::from(first.clone()));
        owner.register(&Waker::from(current.clone()));
        let id = StreamId::new(Initiator::Client, Directionality::Bidirectional, 0).unwrap();
        owner.reclaim(Notice::ReclaimWriter(id));
        owner.reclaim(Notice::ReclaimReader(id));
        assert_eq!(first.wakes.load(Ordering::Relaxed), 0);
        assert!(current.wakes.load(Ordering::Relaxed) > 0);
        assert!(matches!(owner.take(true), Delivery::Next(Notice::ReclaimWriter(w)) if w == id));
        assert!(matches!(owner.take(true), Delivery::Next(Notice::ReclaimReader(r)) if r == id));
        assert!(matches!(owner.take(true), Delivery::Idle));
        owner.finish(End::Normal(LayerEnd::ZeroRttRejected));
        assert!(matches!(owner.end(), Some(LayerEnd::ZeroRttRejected)));
        assert!(matches!(
            owner.take(true),
            Delivery::End(LayerEnd::ZeroRttRejected)
        ));
        owner.finish(End::Panicked(LayerEnd::ConnectionClosed(
            sakuya_stream_v1::connection::CloseReason::IdleTimeout,
        )));
        assert!(matches!(owner.end(), Some(LayerEnd::ZeroRttRejected)));
        let wakes = current.wakes.load(Ordering::Relaxed);
        owner.reclaim(Notice::ReclaimWriter(id));
        assert!(owner.lock().queue.is_empty());
        assert_eq!(current.wakes.load(Ordering::Relaxed), wakes);
        assert_eq!(Arc::strong_count(&current), 1);
    }
}
