//! The established layer's stream set in the driver.

use crate::v1::confirmation::HandshakeConfirmation;
use core::marker::PhantomData;

use nitori_driver::{
    capability::{CompositionContributions, ContributionsOf, EachByPart},
    component::{ArgsOf, Build, Component, EndCause, Part as DriverPart, PartList},
    id::Numbered,
    need::{At, Fire, Mut, Pos, Ref, SequentialNeeds, View},
    nitori_hetero::{List, list_pat},
};
use sakuya_stream_sets::resets::{StreamResets, StreamResetsOf, StreamResetsOfParts};
use sakuya_stream_v1::connection::{AbortCause, CloseReason, LayerEnd};
use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};

use crate::{
    error::ConnectionErrorsOf,
    kind,
    layer::EstablishedEnd,
    part::DriverComposition,
    share::LogicalPathKeys,
    v1::{
        Choices, CloseCauseOf, EventsOf, Part, SendParametersOf, SharedEventsOf, StreamSetConfigOf,
        StreamSetFamilyOf,
        application_handles::connection::{ConnectionHandleStateOf, RetainedHandleStateOf},
        close::CloseReasonRecord,
        common_choices::CommonSide,
        component_events::SendIntentsChanged,
        events::{ConnectionEventSink, ConnectionEvents},
        parameters::{LocalTransportParameters, PeerTransportParameters},
        send::SendTypes,
        send_planning::{
            ComponentIntake, ComponentPublishing, HostSendStrategyTypes, PublisherOf,
            SendStrategyCore, SendStrategyOf, SendStrategyPublisher, StrategyPublisherFor,
        },
    },
};

use super::{
    FlowControlParameterSlots, StreamSet, StreamSetConfig, StreamSetFacts, StreamsOf,
    send::StreamIntent,
};

pub mod peer_reset_support;
pub(in crate::v1) mod position;
mod receive;
mod refresh;
mod send;

use peer_reset_support::{PeerResetReaderLoan, ReadersOf, ReadingOf, read_peer_reset_support};
pub(in crate::v1) use position::AckDelayExponentOffset;
pub use position::StreamSetPositions;
pub use receive::receive_stream_reset_fields;
pub use refresh::{__nitori_Reaction_RefreshStreamSetFromPeer, RefreshStreamSetFromPeer};
pub(in crate::v1) use send::supply_stream_frame;

/// The established layer's stream set, with positions for peer limits and send intents.
///
/// Dropped with the tree after a panic, where no end hook runs, the set is
/// told the layer ended as the connection did: `R` is the connection
/// handle's records outside the tree, which have the reason by then.
pub struct DriverStreamSet<S, Peer, Intent, R> {
    streams: S,
    /// What tells the set its end if it is dropped with the tree after a
    /// panic, until its end hook ran.
    after_panic: Option<SetAfterPanic<S, R>>,
    positions: PhantomData<fn() -> (Peer, Intent)>,
}

/// What the stream set `S` is told with when it is dropped with the tree
/// after a panic (`SetAfterPanic`).
struct SetAfterPanic<S, R> {
    /// The connection handle's records outside the tree.
    handle: R,
    /// Tells the set its end; written where the set's operations are
    /// known.
    notify: fn(&mut S, &R),
}

/// Dropped without the end hook having run, which happens only after a
/// panic through an entry of the driver: the set is told the layer ended,
/// which wakes who waits to open, accept, write or read.
impl<S, Peer, Intent, R> Drop for DriverStreamSet<S, Peer, Intent, R> {
    fn drop(&mut self) {
        if let Some(after) = self.after_panic.take() {
            (after.notify)(&mut self.streams, &after.handle);
        }
    }
}

/// The flow-control and intent positions of the established layer's stream set
/// follow from its protocol parts.
pub type DriverStreamSetOf<T, P> = DriverStreamSet<
    StreamsOf<T, P>,
    <P as StreamSetPositions>::Peer,
    <P as StreamSetPositions>::Intent,
    RetainedHandleStateOf<T, P>,
>;

/// The stream set is dropped with the tree after a panic: it is told the
/// layer ended as the connection did, for the reason the connection
/// handle's records outside the tree have.
///
/// It does not panic, as it runs while the panic unwinds: the set's
/// `driver_panicked` only marks and wakes, and the records take their
/// lock whatever a holder that panicked left of it.
fn set_panicked<T, P>(streams: &mut StreamsOf<T, P>, handle: &RetainedHandleStateOf<T, P>)
where
    T: Choices,
    P: ConnectionErrorsOf + StreamResetsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, P>: StreamSet<CloseCauseOf<T, P>, SendTypes<T, P>, StreamResetsOfParts<P>>,
{
    // invariant: the nodes are dropped as they are after a panic, each
    // node's components before its children (nitori's `Node` has its
    // `data` before its `children`), so the connection node's handle state
    // put the records out of the tree, with a reason, before the
    // established layer's set is dropped; the fallback is the reason it
    // would have put
    let reason = handle
        .closed()
        .unwrap_or(CloseReason::Aborted(AbortCause::Panicked));
    streams.driver_panicked(LayerEnd::ConnectionClosed(reason));
}

#[nitori_driver::export_needs(export)]
impl<T, P, O, L, Peer: 'static, Intent: 'static> Component<O, L, kind::Established<T, P>>
    for DriverStreamSet<StreamsOf<T, P>, Peer, Intent, RetainedHandleStateOf<T, P>>
where
    T: Choices,
    P: LogicalPathKeys + ConnectionErrorsOf + StreamResetsOf + 'static,
    O: DriverPart<L>,
    L: PartList<L>,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    SendTypes<T, P>: HostSendStrategyTypes,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, Intent> + 'static,
    StreamsOf<T, P>: 'static
        + StreamSet<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Mut<Self>,
                Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
                Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
            ],
            At<HandshakeConfirmation, Fire<SendIntentsChanged>>,
        ],
    >;

    /// The set is told the layer ended, and the reactions to the changed
    /// send intents run if the publisher changed; from then on, dropping
    /// the set tells it nothing.
    fn end<I: Pos>(needs: View<'_, Self::Needs, I>, cause: EndCause<'_, EstablishedEnd>) {
        let (changed, notify) = needs.next(|list_pat![state, record, publisher]| {
            let Some(end) = record.established_end(cause) else {
                state.after_panic = None;
                return false;
            };
            state
                .streams
                .layer_ended::<Intent, _>(publisher.publisher_mut(), end);
            state.after_panic = None;
            publisher.take_changed().is_some()
        });
        if changed {
            notify.next(|mut firing| firing.fire(()));
        }
    }
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct DriverStreamSet;
}

impl<S, Peer, Intent, R> Numbered for DriverStreamSet<S, Peer, Intent, R> {
    type Number = <number::DriverStreamSet as Numbered>::Number;
}

impl<S, Peer, Intent, R> DriverStreamSet<S, Peer, Intent, R> {
    /// Borrow the stream set of this layer.
    pub fn streams_mut(&mut self) -> &mut S {
        &mut self.streams
    }
}

type Intake<T, P> = <StreamSetFamilyOf<T> as ComponentPublishing<
    SendTypes<T, P>,
    StreamIntent<SendParametersOf<T>>,
>>::Intake;

#[nitori_driver::export_needs(export)]
impl<T, P, O, L, Peer: 'static, Intent: 'static> Build<O, L, kind::Established<T, P>>
    for DriverStreamSet<StreamsOf<T, P>, Peer, Intent, RetainedHandleStateOf<T, P>>
where
    T: Choices,
    P: LogicalPathKeys
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + StreamResetsOf
        + 'static,
    O: DriverPart<L>,
    L: PartList<L> + DriverComposition,
    L::Composition: CompositionContributions<ReadersOf<P>>,
    ContributionsOf<L::Composition, ReadersOf<P>>:
        for<'s> EachByPart<PeerResetReaderLoan, ReadingOf<'s, P>>,
    TransportParameterSlots<P>: FlowControlParameterSlots<Peer> + 'static,
    StreamSetFamilyOf<T>:
        ComponentIntake<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>, Intent>,
    SendTypes<T, P>: HostSendStrategyTypes,
    SendStrategyOf<T, P>: 'static,
    EventsOf<T, P>: 'static,
    StreamsOf<T, P>: 'static
        + StreamSet<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            Config = StreamSetConfigOf<T>,
            SendParameters = SendParametersOf<T>,
            Events = SharedEventsOf<T, P>,
            Intake = Intake<T, P>,
        >,
{
    type BuildNeeds = ::nitori_driver::nitori_hetero::List![
        Ref<LocalTransportParameters<Part>>,
        Ref<PeerTransportParameters<TransportParameterSlots<P>>>,
        Ref<StreamSetConfig<StreamSetConfigOf<T>>>,
        Ref<ConnectionEventSink<EventsOf<T, P>>>,
        Mut<SendStrategyCore<SendStrategyOf<T, P>>>,
        Mut<ConnectionHandleStateOf<T, P>>,
    ];

    fn build<I: Pos>(
        _: &mut (),
        _: &O::Args,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![local, peer, config, events, core, handle]: View<
            '_,
            Self::BuildNeeds,
            I,
        >,
    ) -> Self {
        build_stream_set::<T, P, Peer, Intent>(
            local,
            peer,
            config,
            events,
            core,
            handle.retain_after_end(),
            read_peer_reset_support::<L::Composition, _, _>,
        )
    }
}

/// Constructs the established stream set from its parent's declared inputs,
/// with the connection handle's records outside the tree `handle`, which
/// tell it its end if it is dropped with the tree after a panic.
#[doc(hidden)]
#[allow(
    clippy::too_many_arguments,
    reason = "the parent's inputs, each lent apart"
)]
pub fn build_stream_set<T, P, Peer, Intent>(
    local: &LocalTransportParameters<Part>,
    peer: &PeerTransportParameters<TransportParameterSlots<P>>,
    config: &StreamSetConfig<StreamSetConfigOf<T>>,
    events: &ConnectionEventSink<EventsOf<T, P>>,
    core: &mut SendStrategyCore<SendStrategyOf<T, P>>,
    handle: RetainedHandleStateOf<T, P>,
    read_peer: impl FnOnce(
        &TransportParameterSlots<P>,
    ) -> <StreamResetsOfParts<P> as StreamResets>::PeerSupport,
) -> DriverStreamSet<StreamsOf<T, P>, Peer, Intent, RetainedHandleStateOf<T, P>>
where
    T: Choices,
    P: LogicalPathKeys
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + StreamResetsOf
        + 'static,
    TransportParameterSlots<P>: FlowControlParameterSlots<Peer> + 'static,
    StreamSetFamilyOf<T>:
        ComponentIntake<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>, Intent>,
    SendTypes<T, P>: HostSendStrategyTypes,
    SendStrategyOf<T, P>: 'static,
    EventsOf<T, P>: 'static,
    StreamsOf<T, P>: 'static
        + StreamSet<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            Config = StreamSetConfigOf<T>,
            SendParameters = SendParametersOf<T>,
            Events = SharedEventsOf<T, P>,
            Intake = Intake<T, P>,
        >,
{
    let granted_to_peer = match local {
        LocalTransportParameters::Sent(sent) => sent,
        LocalTransportParameters::Configured(configured) => configured,
    }
    .flow_control_parameters();
    // A client's early layer uses the remembered parameters.
    let peer = peer.slots();
    let granted_by_peer = peer
        .map(FlowControlParameterSlots::flow_control_parameters)
        .unwrap_or_default();
    let peer_reset_support = peer.map(read_peer).unwrap_or_default();
    let intake = if let Some(strategy) = core.strategy_mut() {
        StreamSetFamilyOf::<T>::intake(strategy)
    } else {
        StreamSetFamilyOf::<T>::intake(&mut SendStrategyOf::<T, P>::default())
    };
    let facts = StreamSetFacts {
        role: <T::Side as CommonSide>::ROLE,
        granted_to_peer,
        granted_by_peer,
        peer_reset_support,
    };
    DriverStreamSet {
        streams: StreamsOf::<T, P>::new(facts, config.0.clone(), events.events().shared(), intake),
        after_panic: Some(SetAfterPanic {
            handle,
            notify: set_panicked::<T, P>,
        }),
        positions: PhantomData,
    }
}
