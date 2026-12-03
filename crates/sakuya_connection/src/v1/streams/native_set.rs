//! The established layer's stream set in the driver.

use core::marker::PhantomData;

use nitori_driver::{
    capability::{CompositionContributions, ContributionsOf, EachByPart},
    component::{ArgsOf, Build, Component, EndCause, Part as DriverPart, PartList},
    id::Numbered,
    need::{Mut, Need, Pos, Ref, View},
};
use sakuya_stream_sets::resets::{StreamResets, StreamResetsOf, StreamResetsOfParts};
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
        close::CloseReasonRecord,
        common_choices::CommonSide,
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

mod end;
mod loans;
#[doc(hidden)]
pub use crate::v1::send_planning::core_driver::WakeLinkPlanners;

pub mod peer_reset_support;
mod position;
mod receive;
mod refresh;
mod send;

use peer_reset_support::{PeerResetReaderLoan, ReadersOf, ReadingOf, read_peer_reset_support};
pub(in crate::v1) use position::AckDelayExponentOffset;
pub use position::StreamSetPositions;
pub use receive::receive_stream_reset_fields;
pub use refresh::RefreshStreamSetFromPeer;
pub(in crate::v1) use send::supply_stream_frame;

/// The established layer's stream set, with positions for peer limits and send intents.
pub struct DriverStreamSet<S, Peer, Intent> {
    streams: S,
    positions: PhantomData<fn() -> (Peer, Intent)>,
}

/// The flow-control and intent positions of the established layer's stream set
/// follow from its protocol parts.
pub type DriverStreamSetOf<T, P> = DriverStreamSet<
    StreamsOf<T, P>,
    <P as StreamSetPositions>::Peer,
    <P as StreamSetPositions>::Intent,
>;

/// The stream set's local end loan and the existing Established notification.
#[doc(hidden)]
pub trait EndStreamSetPlans<T, P, S>
where
    T: Choices,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
{
    /// Borrows the ending layer and its subsequent notification in short steps.
    type Needs: Need;

    /// Lend the stream set and the connection fields it changes on end.
    fn with_fields<I: Pos, R>(
        needs: &mut View<'_, Self::Needs, I>,
        run: impl FnOnce(
            &mut S,
            &CloseReasonRecord<CloseCauseOf<T, P>>,
            &mut SendStrategyPublisher<PublisherOf<T, P>>,
        ) -> R,
    ) -> R;

    /// Publish a send-intent change from the ending Established layer.
    fn notify<I: Pos>(needs: &mut View<'_, Self::Needs, I>);
}

impl<T, P, O, L, Peer: 'static, Intent: 'static> Component<O, L, kind::Established<T, P>>
    for DriverStreamSet<StreamsOf<T, P>, Peer, Intent>
where
    T: Choices,
    P: LogicalPathKeys + ConnectionErrorsOf + StreamResetsOf + 'static,
    O: DriverPart<L>,
    L: PartList<L> + DriverComposition,
    L::Composition: EndStreamSetPlans<T, P, Self>,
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
    type Needs = <L::Composition as EndStreamSetPlans<T, P, Self>>::Needs;

    fn end<I: Pos>(mut needs: View<'_, Self::Needs, I>, cause: EndCause<'_, EstablishedEnd>) {
        let changed =
            L::Composition::with_fields::<I, _>(&mut needs, |state, record, publisher| {
                let Some(end) = record.established_end(cause) else {
                    return false;
                };
                state
                    .streams
                    .layer_ended::<Intent, _>(publisher.publisher_mut(), end);
                publisher.take_changed().is_some()
            });
        if changed {
            L::Composition::notify::<I>(&mut needs);
        }
    }
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct DriverStreamSet;
}

impl<S, Peer, Intent> Numbered for DriverStreamSet<S, Peer, Intent> {
    type Number = <number::DriverStreamSet as Numbered>::Number;
}

impl<S, Peer, Intent> DriverStreamSet<S, Peer, Intent> {
    /// Borrow the stream set of this layer.
    pub fn streams_mut(&mut self) -> &mut S {
        &mut self.streams
    }
}

type Intake<T, P> = <StreamSetFamilyOf<T> as ComponentPublishing<
    SendTypes<T, P>,
    StreamIntent<SendParametersOf<T>>,
>>::Intake;

impl<T, P, O, L, Peer: 'static, Intent: 'static> Build<O, L, kind::Established<T, P>>
    for DriverStreamSet<StreamsOf<T, P>, Peer, Intent>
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
    ];

    fn build<I: Pos>(
        _: &mut (),
        _: &O::Args,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![local, peer, config, events, core]: View<
            '_,
            Self::BuildNeeds,
            I,
        >,
    ) -> Self {
        build_stream_set::<T, P, Peer, Intent>(local, peer, config, events, core, |slots| {
            read_peer_reset_support::<L::Composition, _, _>(slots)
        })
    }
}

/// Constructs the established stream set from its parent's declared inputs.
#[doc(hidden)]
pub fn build_stream_set<T, P, Peer, Intent>(
    local: &LocalTransportParameters<Part>,
    peer: &PeerTransportParameters<TransportParameterSlots<P>>,
    config: &StreamSetConfig<StreamSetConfigOf<T>>,
    events: &ConnectionEventSink<EventsOf<T, P>>,
    core: &mut SendStrategyCore<SendStrategyOf<T, P>>,
    read_peer: impl FnOnce(
        &TransportParameterSlots<P>,
    ) -> <StreamResetsOfParts<P> as StreamResets>::PeerSupport,
) -> DriverStreamSet<StreamsOf<T, P>, Peer, Intent>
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
        positions: PhantomData,
    }
}
