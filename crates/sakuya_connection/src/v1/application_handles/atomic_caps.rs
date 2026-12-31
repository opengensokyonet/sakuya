//! Atomic [`AuthorizedCapability`] capabilities for external lending.
//!
//! External callers (including official extensions) borrow these capabilities
//! via [`Cap`](nitori_driver::need::Cap) in [`lend_connection`](super::entry) /
//! [`lend_layer`](super::entry) instead of mutating core components directly.

mod paths;
mod probe;

pub use paths::{
    AbandonPath, AbandonPathCap, AbandonPathCapNeeds, AbandonPathError, AbandonPathPosition,
    AddCandidateLinkError, AddLinkPath, AddLinkPathCap, AddLinkPathCapNeeds, AddLinkPathError,
    AddLinkPathPosition, PingPath, PingPathCap, WakeNormal, WakeNormalCap,
};
pub use probe::{
    CandidateLinkOptions, ProbeLinkPath, ProbeLinkPathCap, ProbeLinkPathCapNeeds,
    ProbeLinkPathError, ProbeLinkPathPosition,
};

use core::{marker::PhantomData, task::Waker};

use nitori_driver::{
    capability::Capability,
    driver::{AuthorizedCapability, AuthorizedNeed, ExternalAuthority},
    need::{
        At, BranchSource, ComponentWaker, Fire, Firing, Mut, Pos, Ref, Requests, View, WakeBox,
    },
    nitori_hetero::{List, list, list_pat},
    request::NodeRequest,
};
use sakuya_stream_v1::waker_registration::WakerRegistration;

use super::connection::{
    CloseRequestNeeds, ConnectionHandleStateOf, LayerId, driver::note_close_reason,
};
use crate::{
    SAKUYA_AUTH,
    component_event::Happened,
    connection_driver::{FindPartRetained, PartKeeps},
    error::ConnectionErrorsOf,
    kind,
    send_strategy::{
        IntentTicketChanges, KnownSendIntent, MinimumLengths, PlacedPublisher, PublishOutcome,
        PublishTo, SendIntent, SendIntentPublisher, SendStrategyTypes,
        datagram_room::WatchDatagramRoom,
    },
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        ApplicationErrorOf, Choices, CloseCauseOf,
        close::CloseReasonRecord,
        close_request::{ApplicationCloseRequest, DatagramAcceptance, application_reason},
        component_events::SendIntentsChanged,
        send::SendTypes,
        send_planning::{
            HostSendStrategyTypes, PublisherOf, SendDestinationOf, SendStrategyCore,
            SendStrategyOf, SendStrategyPublisher,
        },
    },
};

// Only root fields can be borrowed together here. Each path capability
// checks the open child in a separate sequential step.
type LinkAdmissionNeeds<T, P> = List![
    Ref<crate::shared::loans::LoanQueues<T, P>>,
    Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
    Ref<crate::protocol::QuicBitState<P>>,
];

/// Capability to record an application close error and schedule closing
/// atomically at the connection node.
///
/// Only accepts [`ApplicationErrorOf<T>`]; transport close errors and abort
/// causes cannot be injected from outside the core crate.
pub struct RecordCloseCap<T, P>(PhantomData<fn() -> (T, P)>);

/// Guard lent by [`RecordCloseCap`] to initiate an application close once.
pub struct RecordClose<'a, T: Choices, P: ConnectionErrorsOf> {
    record: &'a mut CloseReasonRecord<CloseCauseOf<T, P>>,
    state: &'a mut ConnectionHandleStateOf<T, P>,
    request: &'a mut ApplicationCloseRequest,
    request_waker: ComponentWaker,
    wakes: WakeBox<'a, kind::ConnectionPriority>,
}

impl<T: Choices, P: ConnectionErrorsOf> RecordClose<'_, T, P> {
    /// Records `error` if no close reason has been recorded yet, notifies the
    /// handle state, and schedules closing at `StartOrClose` priority.
    pub fn close(&mut self, error: ApplicationErrorOf<T>) {
        self.record_first(application_reason::<T, P>(error));
    }

    /// [`close`](Self::close) while `layer` is the layer the connection has
    /// now; nothing once it ended, also when another took its place.
    pub(super) fn close_from_layer(&mut self, layer: LayerId, error: ApplicationErrorOf<T>) {
        if self.state.is_current(layer) {
            self.close(error);
        }
    }

    pub(crate) fn closing(&self) -> bool {
        self.record.is_written()
    }

    /// Leave the prepared task with the caller if closing has begun.
    pub(crate) fn wait_at_selection(
        &mut self,
        task: &mut Option<Waker>,
    ) -> Option<WakerRegistration> {
        if self.closing() {
            return None;
        }
        task.take().map(|waker| self.state.register_waker(waker))
    }

    pub(crate) fn handshake_abandoned(&mut self) {
        use crate::v1::close::LocalCloseCause;
        use alloc::sync::Arc;
        use sakuya_stream_v1::connection::CloseReason;

        self.record_first(CloseReason::Local(Arc::new(
            LocalCloseCause::HandshakeAbandoned,
        )));
    }

    fn record_first(
        &mut self,
        reason: sakuya_stream_v1::connection::CloseReason<CloseCauseOf<T, P>>,
    ) {
        if self.record.record(reason).is_some() {
            if let Some(reason) = self.record.reason() {
                note_close_reason::<T, P>(self.state, reason);
            }
            self.request.ask_begin();
            self.wakes
                .wake(&self.request_waker, kind::ConnectionPriority::StartOrClose);
        }
    }
}

impl<T, P> Capability for RecordCloseCap<T, P>
where
    T: Choices,
    P: ConnectionErrorsOf + 'static,
{
    type Needs = CloseRequestNeeds<T, P>;
    type Object<'a, I: Pos> = RecordClose<'a, T, P>;

    fn assemble<'a, I: Pos>(
        list_pat![record, state, request, request_waker, wakes]: View<'a, Self::Needs, I>,
    ) -> Self::Object<'a, I> {
        RecordClose {
            record,
            state,
            request,
            request_waker,
            wakes,
        }
    }
}

impl<T, P> AuthorizedCapability for RecordCloseCap<T, P>
where
    T: Choices,
    P: ConnectionErrorsOf + 'static,
{
    fn proof(
        _: nitori_driver::driver::AuthorizeToken<Self>,
    ) -> <Self::Needs as AuthorizedNeed>::Proof {
        list![SAKUYA_AUTH, SAKUYA_AUTH, SAKUYA_AUTH, (), SAKUYA_AUTH]
    }
}

/// Capability to borrow a scoped send-intent publisher gated by each intent
/// type's [`ExternalAuthority`] proof.
pub struct SendIntentPublisherCap<T, P>(PhantomData<fn() -> (T, P)>);

/// Guard lent by [`SendIntentPublisherCap`] that issues intent-scoped
/// publishers.
pub struct SendIntentPublisherGuard<'a, R, T, P> {
    publisher: &'a mut SendStrategyPublisher<R>,
    _connection: PhantomData<fn() -> (T, P)>,
}

impl<T, P> SendIntentPublisherGuard<'_, PublisherOf<T, P>, T, P>
where
    T: Choices,
    SendTypes<T, P>: HostSendStrategyTypes,
    PublisherOf<T, P>: SendIntentPublisher,
{
    /// Returns a publisher restricted to intent type `J`, destination
    /// [`SendDestinationOf<T, P>`], and slot `Idx`, requiring `J`'s
    /// [`ExternalAuthority`] proof, `<SendTypes<T, P> as
    /// SendStrategyTypes>::SendIntents: KnownSendIntent<J, Idx>`, and
    /// `PublisherOf<T, P>: PublishTo<J, SendDestinationOf<T, P>, Idx>` so callers
    /// cannot forge another part's intents or invent a local destination type.
    ///
    /// Forged intents or local destination/index types cannot bypass the
    /// connection's sealed [`KnownSendIntent`] check or destination lock:
    ///
    /// ```compile_fail,E0277
    /// use nitori_driver::driver::ExternalAuthority;
    /// use sakuya_connection::{
    ///     send_strategy::{
    ///         MinimumLengths, PublishOutcome, PublishTo, SendIntent, SendStrategyTypes,
    ///         ranked::{KeyIntentTicket, RankedSendPublisher},
    ///     },
    ///     v1::{
    ///         self, Choices,
    ///         application_handles::atomic_caps::SendIntentPublisherGuard,
    ///         send::SendTypes,
    ///         send_planning::{HostSendStrategyTypes, PublisherOf},
    ///     },
    /// };
    /// use sakuya_wire::parts::List;
    /// use sakuya_wire_v1::frame::write::InFlightClass;
    ///
    /// struct EvilIntent;
    /// #[derive(Clone, Copy)]
    /// struct EvilAuth;
    /// struct EvilDest;
    /// struct EvilIdx;
    ///
    /// impl ExternalAuthority for EvilIntent {
    ///     type Authority = EvilAuth;
    /// }
    ///
    /// impl SendIntent for EvilIntent {
    ///     type SourceKey = ();
    ///     type Class = InFlightClass;
    ///     fn source_key(&self) {}
    ///     fn min_lengths(&self) -> MinimumLengths {
    ///         MinimumLengths { with_length: 1, as_last: 1 }
    ///     }
    /// }
    ///
    /// impl<I: SendStrategyTypes> PublishOutcome<EvilIntent, EvilDest> for RankedSendPublisher<I> {
    ///     type Outcome = KeyIntentTicket;
    /// }
    ///
    /// impl<I: SendStrategyTypes> PublishTo<EvilIntent, EvilDest, EvilIdx> for RankedSendPublisher<I> {
    ///     fn publish_to(&mut self, _: EvilIntent, _: EvilDest) -> KeyIntentTicket {
    ///         unreachable!()
    ///     }
    /// }
    ///
    /// fn forge<T>(
    ///     guard: &mut SendIntentPublisherGuard<'_, PublisherOf<T, List![v1::Part]>, T, List![v1::Part]>,
    /// ) where
    ///     T: Choices,
    ///     SendTypes<T, List![v1::Part]>: HostSendStrategyTypes,
    ///     PublisherOf<T, List![v1::Part]>: PublishTo<EvilIntent, EvilDest, EvilIdx>,
    /// {
    ///     let _ = guard.scoped::<EvilIntent, EvilIdx>(EvilAuth);
    /// }
    /// ```
    pub fn scoped<J, Idx>(
        &mut self,
        _proof: J::Authority,
    ) -> ScopedSendIntentPublisher<'_, PublisherOf<T, P>, J, SendDestinationOf<T, P>, Idx>
    where
        J: SendIntent + ExternalAuthority,
        <SendTypes<T, P> as SendStrategyTypes>::SendIntents: KnownSendIntent<J, Idx>,
        PublisherOf<T, P>: PublishTo<J, SendDestinationOf<T, P>, Idx>,
    {
        ScopedSendIntentPublisher {
            publisher: self.publisher,
            _scope: PhantomData,
        }
    }
}

type IntentScope<J, D, Idx> = PhantomData<fn() -> (J, D, Idx)>;

/// Restricted wrapper around a strategy publisher `R` that only forwards
/// publishing, change consumption, and ticket operations for `(J, D, Idx)`.
pub struct ScopedSendIntentPublisher<'a, R, J, D, Idx> {
    publisher: &'a mut SendStrategyPublisher<R>,
    _scope: IntentScope<J, D, Idx>,
}

impl<R, J, D, Idx> ScopedSendIntentPublisher<'_, R, J, D, Idx> {
    /// Returns a placed [`IntentPublisher`](crate::send_strategy::IntentPublisher)
    /// for intent type `J` at sum index `Idx`.
    pub fn placed(&mut self) -> PlacedPublisher<'_, Self, J, Idx> {
        PlacedPublisher::new(self)
    }
}

impl<R: SendIntentPublisher, J, D, Idx> ScopedSendIntentPublisher<'_, R, J, D, Idx> {
    /// Returns whether published, resized, or withdrawn intents may change a
    /// waiting link path's plan, yielding the token to pass to
    /// [`NotifySendIntents::notify`].
    #[must_use = "what happened is to be published via `NotifySendIntentsCap`"]
    pub fn take_changed(&mut self) -> Option<Happened<SendIntentsChanged>> {
        self.publisher.take_changed()
    }
}

impl<R, J: SendIntent, D, Idx> PublishOutcome<J, D> for ScopedSendIntentPublisher<'_, R, J, D, Idx>
where
    R: PublishOutcome<J, D>,
{
    type Outcome = <R as PublishOutcome<J, D>>::Outcome;
}

impl<R, J: SendIntent, D, Idx> PublishTo<J, D, Idx> for ScopedSendIntentPublisher<'_, R, J, D, Idx>
where
    R: SendIntentPublisher + PublishTo<J, D, Idx>,
{
    fn publish_to(&mut self, intent: J, destination: D) -> Self::Outcome {
        self.publisher
            .publisher_mut()
            .publish_to(intent, destination)
    }
}

impl<R, J, D, Idx> IntentTicketChanges<<R as PublishOutcome<J, D>>::Outcome>
    for ScopedSendIntentPublisher<'_, R, J, D, Idx>
where
    J: SendIntent,
    R: SendIntentPublisher
        + PublishOutcome<J, D>
        + IntentTicketChanges<<R as PublishOutcome<J, D>>::Outcome>,
{
    fn resize(&mut self, ticket: &mut <R as PublishOutcome<J, D>>::Outcome, min: MinimumLengths) {
        self.publisher.publisher_mut().resize(ticket, min);
    }

    fn set_ready_len(
        &mut self,
        ticket: &mut <R as PublishOutcome<J, D>>::Outcome,
        ready_len: usize,
    ) {
        self.publisher
            .publisher_mut()
            .set_ready_len(ticket, ready_len);
    }

    fn withdraw(&mut self, ticket: <R as PublishOutcome<J, D>>::Outcome) {
        self.publisher.publisher_mut().withdraw(ticket);
    }

    fn release_written(&mut self, ticket: <R as PublishOutcome<J, D>>::Outcome) {
        self.publisher.publisher_mut().release_written(ticket);
    }

    fn waits_too_large(&self, ticket: &<R as PublishOutcome<J, D>>::Outcome) -> bool {
        self.publisher.publisher().waits_too_large(ticket)
    }
}

impl<T, P> Capability for SendIntentPublisherCap<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    PublisherOf<T, P>: 'static,
{
    type Needs = List![
        Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
        Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
    ];
    type Object<'a, I: Pos> = SendIntentPublisherGuard<'a, PublisherOf<T, P>, T, P>;

    fn assemble<'a, I: Pos>(
        list_pat![_requests, publisher]: View<'a, Self::Needs, I>,
    ) -> Self::Object<'a, I> {
        SendIntentPublisherGuard {
            publisher,
            _connection: PhantomData,
        }
    }
}

impl<T, P> AuthorizedCapability for SendIntentPublisherCap<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    PublisherOf<T, P>: 'static,
{
    fn proof(
        _: nitori_driver::driver::AuthorizeToken<Self>,
    ) -> <Self::Needs as AuthorizedNeed>::Proof {
        list![SAKUYA_AUTH, SAKUYA_AUTH]
    }
}

/// Capability to fire [`SendIntentsChanged`] reactions after consuming the
/// change token from [`ScopedSendIntentPublisher::take_changed`].
pub struct NotifySendIntentsCap;

/// Guard lent by [`NotifySendIntentsCap`] to fire [`SendIntentsChanged`].
pub struct NotifySendIntents<'a, B: BranchSource>(Firing<'a, SendIntentsChanged, B>);

impl<B: BranchSource> NotifySendIntents<'_, B> {
    /// Consumes `changed` and fires immediate [`SendIntentsChanged`] reactions.
    pub fn notify(&mut self, _changed: Happened<SendIntentsChanged>) {
        self.0.fire(());
    }
}

impl Capability for NotifySendIntentsCap {
    type Needs = At<DatagramAcceptance, Fire<SendIntentsChanged>>;
    type Object<'a, I: Pos> = NotifySendIntents<'a, <<I as Pos>::Inner as Pos>::Branches>;

    fn assemble<'a, I: Pos>(firing: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        NotifySendIntents(firing)
    }
}

impl AuthorizedCapability for NotifySendIntentsCap {
    fn proof(
        _: nitori_driver::driver::AuthorizeToken<Self>,
    ) -> <Self::Needs as AuthorizedNeed>::Proof {
        SAKUYA_AUTH
    }
}

/// Needs borrowed by [`WatchDatagramRoomCap`].
#[doc(hidden)]
pub type WatchDatagramRoomCapNeeds<T, P> = List![
    Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
    Mut<SendStrategyCore<SendStrategyOf<T, P>>>,
];

/// Capability to subscribe to and observe datagram-room changes on the send
/// strategy core without exposing mutable strategy access.
pub struct WatchDatagramRoomCap<T, P>(PhantomData<fn() -> (T, P)>);

/// Guard lent by [`WatchDatagramRoomCap`] exposing only datagram-room watch
/// operations on the strategy core when presented with a protocol part's
/// [`ExternalAuthority`] proof.
pub struct WatchDatagramRoomGuard<'a, T: Choices, P: 'static>
where
    SendTypes<T, P>: HostSendStrategyTypes,
{
    core: &'a mut SendStrategyCore<SendStrategyOf<T, P>>,
    _composition: PhantomData<fn() -> (T, P)>,
}

impl<T: Choices, P: 'static> WatchDatagramRoomGuard<'_, T, P>
where
    SendTypes<T, P>: HostSendStrategyTypes,
{
    /// Subscribes the strategy to link-path room input changes and returns the
    /// current datagram-room generation.
    ///
    /// Parts absent from `P` cannot be forged to watch datagram room, even
    /// when colliding on `Numbered::Number` and `PartKeeps::Remains`:
    ///
    /// ```compile_fail,E0277
    /// use nitori_driver::{driver::ExternalAuthority, id::Numbered};
    /// use sakuya_connection::{
    ///     connection_driver::PartKeeps,
    ///     send_strategy::{SendStrategyTypes, datagram_room::WatchDatagramRoom},
    ///     v1::{
    ///         self, Choices,
    ///         application_handles::atomic_caps::WatchDatagramRoomGuard,
    ///         send_planning::{HostSendStrategyTypes, SendStrategyOf},
    ///     },
    /// };
    /// use sakuya_wire::parts::List;
    ///
    /// struct EvilPart;
    /// #[derive(Clone, Copy)]
    /// struct EvilAuth;
    /// impl Numbered for EvilPart {
    ///     type Number = <v1::Part as Numbered>::Number;
    /// }
    /// impl ExternalAuthority for EvilPart {
    ///     type Authority = EvilAuth;
    /// }
    /// impl<T, P> PartKeeps<T, P> for EvilPart
    /// where
    ///     v1::Part: PartKeeps<T, P>,
    /// {
    ///     type Remains = <v1::Part as PartKeeps<T, P>>::Remains;
    /// }
    ///
    /// fn forge<T, I>(guard: &mut WatchDatagramRoomGuard<'_, T, List![v1::Part]>)
    /// where
    ///     T: Choices,
    ///     I: SendStrategyTypes,
    ///     sakuya_connection::v1::send::SendTypes<T, List![v1::Part]>: HostSendStrategyTypes,
    ///     SendStrategyOf<T, List![v1::Part]>: WatchDatagramRoom<I>,
    /// {
    ///     let _ = guard.watch_datagram_room::<I, EvilPart>(EvilAuth);
    /// }
    /// ```
    pub fn watch_datagram_room<I, O>(&mut self, _part_proof: O::Authority) -> u64
    where
        I: SendStrategyTypes,
        SendStrategyOf<T, P>: WatchDatagramRoom<I>,
        O: ExternalAuthority + PartKeeps<T, P>,
        P: FindPartRetained<O, T, P>,
    {
        self.core.watch_datagram_room::<I>()
    }

    /// Returns the current datagram-room generation.
    pub fn datagram_room_generation<I, O>(&self, _part_proof: O::Authority) -> u64
    where
        I: SendStrategyTypes,
        SendStrategyOf<T, P>: WatchDatagramRoom<I>,
        O: ExternalAuthority + PartKeeps<T, P>,
        P: FindPartRetained<O, T, P>,
    {
        self.core.strategy().datagram_room_generation()
    }

    /// Registers `waker` to be woken on the next datagram-room generation change.
    pub fn wake_on_datagram_room_change<I, O>(&mut self, _part_proof: O::Authority, waker: &Waker)
    where
        I: SendStrategyTypes,
        SendStrategyOf<T, P>: WatchDatagramRoom<I>,
        O: ExternalAuthority + PartKeeps<T, P>,
        P: FindPartRetained<O, T, P>,
    {
        self.core.strategy_mut().wake_on_datagram_room_change(waker);
    }
}

impl<T, P> Capability for WatchDatagramRoomCap<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    SendStrategyOf<T, P>: 'static,
{
    type Needs = WatchDatagramRoomCapNeeds<T, P>;
    type Object<'a, I: Pos> = WatchDatagramRoomGuard<'a, T, P>;

    fn assemble<'a, I: Pos>(
        list_pat![_requests, core]: View<'a, Self::Needs, I>,
    ) -> Self::Object<'a, I> {
        WatchDatagramRoomGuard {
            core,
            _composition: PhantomData,
        }
    }
}

impl<T, P> AuthorizedCapability for WatchDatagramRoomCap<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    SendStrategyOf<T, P>: 'static,
{
    fn proof(
        _: nitori_driver::driver::AuthorizeToken<Self>,
    ) -> <Self::Needs as AuthorizedNeed>::Proof {
        list![SAKUYA_AUTH, SAKUYA_AUTH]
    }
}
