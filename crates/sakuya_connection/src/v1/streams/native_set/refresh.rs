//! Install the v1 stream set and refresh it when the peer's parameters settle.

use core::marker::PhantomData;

use nitori_driver::{
    capability::{CompositionContributions, ContributionsOf, EachByPart},
    need::{EmptyPos, Members, Mut, Pos, Ref, SequentialNeeds, Under, View},
    nitori_hetero::{List, list_pat},
    react::Reaction,
};
use sakuya_stream_sets::resets::{StreamResetsOf, StreamResetsOfParts};
use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};

use crate::{
    error::ConnectionErrorsOf,
    share::LogicalPathKeys,
    v1::{
        Choices, CloseCauseOf, SendParametersOf, StreamSetFamilyOf,
        component_events::{PeerTransportParametersKnown, SendIntentsChanged},
        confirmation::HandshakeConfirmation,
        parameters::PeerTransportParameters,
        send::SendTypes,
        send_planning::{
            ComponentPublishing, DriverLinkPathPlannerOf, HostSendStrategyTypes, PublisherOf,
            SendStrategyPublisher, StrategyPublisherFor, core_driver::WakeLinkPlanners,
        },
        streams::{FlowControlParameterSlots, StreamSet, StreamsOf, send::StreamIntent},
    },
};

use super::{
    DriverStreamSetOf, StreamSetPositions,
    peer_reset_support::{PeerResetReaderLoan, ReadersOf, ReadingOf, read_peer_reset_support},
};

type StreamRefreshComposition<T, P, Q> = fn() -> (T, P, Q);

/// Once the peer's parameters are known, give the established layer's
/// stream set, if present, the peer's flow control limits and what it allows the resets,
/// and hand on what that changed in the send intents.
pub struct RefreshStreamSetFromPeer<T, P, Q>(PhantomData<StreamRefreshComposition<T, P, Q>>);

impl<T, P, Q> Reaction<PeerTransportParametersKnown> for RefreshStreamSetFromPeer<T, P, Q>
where
    T: Choices,
    P: LogicalPathKeys
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + StreamResetsOf
        + StreamSetPositions
        + 'static,
    Q: CompositionContributions<ReadersOf<P>> + 'static,
    ContributionsOf<Q, ReadersOf<P>>: for<'s> EachByPart<PeerResetReaderLoan, ReadingOf<'s, P>>,
    TransportParameterSlots<P>: FlowControlParameterSlots<P::Peer> + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DriverLinkPathPlannerOf<T, P>: 'static,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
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
                Ref<PeerTransportParameters<TransportParameterSlots<P>>>,
                Under<HandshakeConfirmation, Mut<DriverStreamSetOf<T, P>>>,
                Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
            ],
            Under<HandshakeConfirmation, Mut<DriverLinkPathPlannerOf<T, P>>>,
        ],
    >;

    fn run<I: Pos>(needs: View<'_, Self::Needs, I>, _: ()) {
        let (changed, notify) = needs.next(|list_pat![parameters, mut layers, publisher]| {
            let Some(slots) = parameters.known() else {
                return false;
            };
            let granted = slots.flow_control_parameters();
            let support = read_peer_reset_support::<Q, _, _>(slots);
            if let Some((_, set)) = layers.iter_mut().next() {
                set.streams_mut()
                    .peer_transport_parameters_known::<P::Intent, _>(
                        publisher.publisher_mut(),
                        granted,
                        support,
                    );
            }
            publisher.take_changed().is_some()
        });
        if changed {
            notify.next(|mut planners| {
                <WakeLinkPlanners<T, P> as Reaction<SendIntentsChanged>>::run::<EmptyPos>(
                    planners
                        .iter_mut()
                        .map(|(_, planner)| &mut **planner)
                        .collect(),
                    (),
                );
            });
        }
    }
}
