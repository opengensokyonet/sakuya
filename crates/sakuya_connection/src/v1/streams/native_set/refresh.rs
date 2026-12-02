//! Install the v1 stream set and refresh it when the peer's parameters settle.

use core::marker::PhantomData;

use nitori_driver::{
    capability::{CompositionContributions, ContributionsOf, EachByPart},
    need::{Need, Pos, View},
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
        component_events::PeerTransportParametersKnown,
        parameters::PeerTransportParameters,
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendStrategyPublisher,
            StrategyPublisherFor,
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

/// The parameter, optional established stream set and publisher phase of the root reaction.
#[doc(hidden)]
pub trait RefreshStreamSetPlans<Slots, S, Pub> {
    type Needs: Need;
    fn with_fields<I: Pos, R>(
        loan: &mut View<'_, Self::Needs, I>,
        f: impl FnOnce(
            &PeerTransportParameters<Slots>,
            Option<&mut S>,
            &mut SendStrategyPublisher<Pub>,
        ) -> R,
    ) -> R;
    fn send_intents_changed<I: Pos>(loan: &mut View<'_, Self::Needs, I>);
}

impl<T, P, Q> Reaction<PeerTransportParametersKnown> for RefreshStreamSetFromPeer<T, P, Q>
where
    T: Choices,
    P: LogicalPathKeys
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + StreamResetsOf
        + StreamSetPositions
        + 'static,
    Q: CompositionContributions<ReadersOf<P>>
        + RefreshStreamSetPlans<
            TransportParameterSlots<P>,
            DriverStreamSetOf<T, P>,
            PublisherOf<T, P>,
        > + 'static,
    ContributionsOf<Q, ReadersOf<P>>: for<'s> EachByPart<PeerResetReaderLoan, ReadingOf<'s, P>>,
    TransportParameterSlots<P>: FlowControlParameterSlots<P::Peer> + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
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
    type Needs = Q::Needs;

    fn run<I: Pos>(mut needs: View<'_, Self::Needs, I>, _: ()) {
        let changed = Q::with_fields::<I, _>(&mut needs, |parameters, set, publisher| {
            let Some(slots) = parameters.known() else {
                return false;
            };
            let granted = slots.flow_control_parameters();
            let support = read_peer_reset_support::<Q, _, _>(slots);
            if let Some(set) = set {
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
            Q::send_intents_changed::<I>(&mut needs);
        }
    }
}
