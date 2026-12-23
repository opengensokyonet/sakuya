//! How much one datagram can hold now, through a loan of the established
//! layer: its queues keep the peer's limit and the strategy answers for
//! the destination. A change to either can end the same wait.

use core::{
    fmt,
    future::{Future, poll_fn},
    task::{Context, Poll},
};

use nitori_driver::{
    driver::Lend,
    need::{Cap, Mut, Ref},
    nitori_hetero::{List, list, list_pat},
};
use sakuya_connection::{
    connection_driver::{ConnectionComposition, FindPartRetained},
    error::ConnectionErrorsOf,
    kind,
    send_strategy::{
        SendStrategyTypes,
        datagram_room::{AnswerDatagramRoom, WatchDatagramRoom},
    },
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    shared::SharedConnection,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        application_handles::{
            atomic_caps::WatchDatagramRoomCap,
            connection::ConnectionAccess,
            entry::{LayerEnded, LayerLoan},
            established_layer::{EstablishedLayerHandle, SharedEstablishedLayer},
        },
        datagram_room::{DatagramRoomNeeds, LendDatagramRoom},
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, SendDestinationOf, SendStrategyOf,
        },
    },
};
use sakuya_stream_v1::{
    connection::LayerEndedError,
    send_options::{destination::SendDestination, urgency::Urgency},
    waker_registration::WakerRegistration,
};

use crate::{
    DATAGRAM_AUTH, DatagramChoices, DatagramQueues, DatagramQueuesFamilyOf, DatagramQueuesOf,
    DatagramSide,
    application::{DatagramPayloadSize, WatchDatagramPayloadSize},
    driver::DriverDatagramQueuesOf,
    send::DatagramIntent,
};

type ChoicesOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Choices;
type ProtocolOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Protocol;
type DriverOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Driver;

type ReadQueues<T, L> = Ref<DriverDatagramQueuesOf<T, L>>;
type ReadRoom<T, L> = DatagramRoomNeeds<T, L, ReadQueues<T, L>>;

/// A shared connection whose layers answer how much a datagram can hold
/// now (`AnswersPayloadSize`): what [`DatagramPayloadSize`] asks of `S`,
/// said once.
pub trait AnswersPayloadSize: SharedConnection {
    /// Where the connection's send strategy sends a datagram.
    type Destination;

    /// What a datagram to `destination` can hold on `layer` now; `None`
    /// also once the layer ended.
    fn payload_size(
        layer: &SharedEstablishedLayer<Self>,
        destination: &Self::Destination,
    ) -> Option<usize>;
}

impl<S> AnswersPayloadSize for S
where
    S: SharedConnection<
        Composition: ConnectionAccess<
            Driver: LendDatagramRoom<
                ChoicesOf<S>,
                ProtocolOf<S>,
                ReadQueues<ChoicesOf<S>, ProtocolOf<S>>,
            >,
        >,
    >,
    ChoicesOf<S>: Choices<Side: DatagramSide, Host: DatagramChoices>,
    ProtocolOf<S>:
        LogicalPathKeys + PartStarts<ChoicesOf<S>, ProtocolOf<S>> + ConnectionErrorsOf + 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes
        + SendStrategyTypes<LinkPathIdentifier = LinkPathIdentifierOf<ChoicesOf<S>, ProtocolOf<S>>>,
    SendStrategyOf<ChoicesOf<S>, ProtocolOf<S>>:
        AnswerDatagramRoom<SendTypes<ChoicesOf<S>, ProtocolOf<S>>>,
    SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>:
        SendDestination<Current = SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>>,
    DatagramQueuesFamilyOf<ChoicesOf<S>>:
        ComponentPublishing<SendTypes<ChoicesOf<S>, ProtocolOf<S>>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<ChoicesOf<S>, ProtocolOf<S>>: DatagramQueues<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
        > + crate::control::Control<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            crate::control::PlacementOf<ChoicesOf<S>>,
        > + 'static,
{
    type Destination = SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>;

    fn payload_size(
        layer: &SharedEstablishedLayer<S>,
        destination: &Self::Destination,
    ) -> Option<usize> {
        let current = destination.current();
        layer.lend_layer::<ReadRoom<ChoicesOf<S>, ProtocolOf<S>>, (), _>(|loan| {
            let LayerLoan::Live(view) = loan else {
                return None;
            };
            let (peer, frame) = DriverOf::<S>::answer_datagram_room(
                view,
                |queues| {
                    queues
                        .limits::<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>, SendTypes<ChoicesOf<S>, ProtocolOf<S>>>()
                        .peer
                },
                &current,
            );
            // Last in the packet, a DATAGRAM needs only its one-byte
            // type. The peer limit already counts a Length field.
            Some(frame?.checked_sub(1)?.min(peer))
        })
    }
}

type WatchRoom<T, L> = List![
    Mut<DriverDatagramQueuesOf<T, L>>,
    Cap<WatchDatagramRoomCap<T, L>>,
];

/// Which change of the size this is: the counts of its two sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadSizeGeneration {
    strategy: u64,
    peer: u64,
}

/// A shared connection whose layers tell of a possible change to how much a
/// datagram can hold (`WatchesPayloadSize`): what
/// [`WatchDatagramPayloadSize`] asks of `S`, said once.
pub trait WatchesPayloadSize: AnswersPayloadSize {
    /// This endpoint's reason for closing, which the layer's end carries.
    type CloseCause;

    /// The change the size is at on `layer`; `None` once the layer ended.
    /// From the first call on, the strategy counts the changes to the link
    /// paths too.
    fn payload_size_generation(
        layer: &SharedEstablishedLayer<Self>,
    ) -> Option<PayloadSizeGeneration>;

    /// Ready once the size is at another change than `seen`, or with the
    /// error once the layer ended; until then `wait` holds the task's
    /// registration.
    fn poll_payload_size_changed(
        layer: &SharedEstablishedLayer<Self>,
        seen: Option<PayloadSizeGeneration>,
        wait: &mut Option<WakerRegistration>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), LayerEndedError<Self::CloseCause>>>;
}

impl<S> WatchesPayloadSize for S
where
    S: AnswersPayloadSize
        + SharedConnection<
            Composition: ConnectionAccess<
                Driver: Lend<
                    kind::Established<ChoicesOf<S>, ProtocolOf<S>>,
                    WatchRoom<ChoicesOf<S>, ProtocolOf<S>>,
                >,
            >,
        >,
    ChoicesOf<S>: Choices<Side: DatagramSide, Host: DatagramChoices>,
    ProtocolOf<S>: LogicalPathKeys
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + FindPartRetained<crate::Part, ChoicesOf<S>, ProtocolOf<S>>
        + 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    SendStrategyOf<ChoicesOf<S>, ProtocolOf<S>>:
        WatchDatagramRoom<SendTypes<ChoicesOf<S>, ProtocolOf<S>>> + 'static,
    DatagramQueuesFamilyOf<ChoicesOf<S>>:
        ComponentPublishing<SendTypes<ChoicesOf<S>, ProtocolOf<S>>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<ChoicesOf<S>, ProtocolOf<S>>: DatagramQueues<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
        > + crate::control::Control<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            crate::control::PlacementOf<ChoicesOf<S>>,
        > + 'static,
{
    type CloseCause = CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>;

    fn payload_size_generation(layer: &SharedEstablishedLayer<S>) -> Option<PayloadSizeGeneration> {
        layer.lend_layer_with::<WatchRoom<ChoicesOf<S>, ProtocolOf<S>>, (), _>(
            list![DATAGRAM_AUTH, ()],
            (),
            |loan| {
                let LayerLoan::Live(list_pat![queues, mut core]) = loan else {
                    return None;
                };
                Some(PayloadSizeGeneration {
                    strategy: core
                        .watch_datagram_room::<SendTypes<ChoicesOf<S>, ProtocolOf<S>>, crate::Part>(
                            DATAGRAM_AUTH,
                        ),
                    peer: queues.2.peer_generation(),
                })
            },
        )
    }

    fn poll_payload_size_changed(
        layer: &SharedEstablishedLayer<S>,
        seen: Option<PayloadSizeGeneration>,
        wait: &mut Option<WakerRegistration>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), LayerEndedError<Self::CloseCause>>> {
        // The registration this poll replaces is dropped after the loan: its
        // waker may run the application's code.
        let replaced = wait.take();
        let polled = layer.lend_layer_with::<WatchRoom<ChoicesOf<S>, ProtocolOf<S>>, (), _>(
            list![DATAGRAM_AUTH, ()],
            (),
            |loan| {
                let list_pat![queues, mut core] = match loan {
                    LayerLoan::Live(lent) => lent,
                    // before any change not read yet: it would be told
                    // again and again to who reads and then waits
                    LayerLoan::Ended(LayerEnded { end, .. }) => {
                        return Poll::Ready(Err(LayerEndedError::new(end)));
                    }
                };
                let peer = queues.2.peer_generation();
                let strategy = core.datagram_room_generation::<
                    SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
                    crate::Part,
                >(DATAGRAM_AUTH);
                if seen != Some(PayloadSizeGeneration { strategy, peer }) {
                    return Poll::Ready(Ok(()));
                }
                let wake = queues.2.register(wait, cx.waker());
                core.wake_on_datagram_room_change::<
                    SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
                    crate::Part,
                >(DATAGRAM_AUTH, &wake);
                // The peer limit cannot change during the loan, but an
                // independent intake may have changed the strategy.
                if core.datagram_room_generation::<
                    SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
                    crate::Part,
                >(DATAGRAM_AUTH)
                    == strategy
                {
                    Poll::Pending
                } else {
                    Poll::Ready(Ok(()))
                }
            },
        );
        drop(replaced);
        polled
    }
}

/// How much a datagram can hold on the layer is asked of the layer, not of
/// a writer, for any queues that are in the connection; it makes none.
impl<S: AnswersPayloadSize> DatagramPayloadSize for EstablishedLayerHandle<S> {
    type Destination = S::Destination;

    fn datagram_payload_size(&self, destination: &S::Destination) -> Option<usize> {
        S::payload_size(self.reach(), destination)
    }
}

impl<S> WatchDatagramPayloadSize for EstablishedLayerHandle<S>
where
    S: WatchesPayloadSize<Destination: Clone>,
{
    type Watch = DatagramPayloadSizeWatch<S>;

    fn watch_datagram_payload_size(&self, destination: S::Destination) -> Self::Watch {
        DatagramPayloadSizeWatch {
            layer: self.reach().clone(),
            destination,
            seen: S::payload_size_generation(self.reach()),
        }
    }
}

/// Watches how much a datagram to one destination can hold on a layer
/// (`DatagramPayloadSizeWatch`), as
/// [`WatchDatagramPayloadSize`] gives it.
///
/// It holds the connection in its wrapper, the layer's identity and the
/// destination, so it may go to another task. It keeps no copy of the size: a
/// read borrows the connection twice, and tells a change between the two
/// again; each poll of a wait borrows it once. It
/// remembers which change it last read, so a change between a read and the
/// wait after it is not missed, nor is one while a wait was dropped. A clone
/// starts from the change this one last read, and then remembers its own.
pub struct DatagramPayloadSizeWatch<S: AnswersPayloadSize> {
    layer: SharedEstablishedLayer<S>,
    destination: S::Destination,
    /// The change last read, or the one the watch was taken at; `None` when
    /// the layer had ended then.
    seen: Option<PayloadSizeGeneration>,
}

impl<S: WatchesPayloadSize> DatagramPayloadSizeWatch<S> {
    /// The size now, as
    /// [`datagram_payload_size`](DatagramPayloadSize::datagram_payload_size)
    /// gives it; [`changed`](Self::changed) then waits for a change after
    /// it.
    ///
    /// `None` says only that no such datagram can be sent now: `changed`
    /// tells a layer that ended from one that has no link path for it at
    /// the moment.
    pub fn read(&mut self) -> Option<usize> {
        // The change first: one between the two loans is then told again,
        // not missed.
        self.seen = S::payload_size_generation(&self.layer);
        S::payload_size(&self.layer, &self.destination)
    }

    /// Waits until the size may have changed since the last
    /// [`read`](Self::read), or since the watch was taken when nothing was
    /// read: read it again then, which may give the same. After a change,
    /// every wait is ready at once until the size is read.
    ///
    /// Dropping the wait takes the task's waker back, and misses no change.
    ///
    /// # Errors
    ///
    /// [`LayerEndedError`] once the layer ended, at once and every time,
    /// also when a change was not read yet.
    pub fn changed(
        &self,
    ) -> impl Future<Output = Result<(), LayerEndedError<S::CloseCause>>> + use<'_, S> {
        let mut wait = None;
        poll_fn(move |cx| {
            let changed = S::poll_payload_size_changed(&self.layer, self.seen, &mut wait, cx);
            if changed.is_ready() {
                wait = None;
            }
            changed
        })
    }
}

impl<S: AnswersPayloadSize<Destination: Clone>> Clone for DatagramPayloadSizeWatch<S> {
    fn clone(&self) -> Self {
        Self {
            layer: self.layer.clone(),
            destination: self.destination.clone(),
            seen: self.seen,
        }
    }
}

impl<S: AnswersPayloadSize<Destination: fmt::Debug>> fmt::Debug for DatagramPayloadSizeWatch<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatagramPayloadSizeWatch")
            .field("layer", &self.layer)
            .field("destination", &self.destination)
            .finish_non_exhaustive()
    }
}
