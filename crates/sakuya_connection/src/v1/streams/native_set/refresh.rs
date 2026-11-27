//! Install the v1 stream set and refresh it when the peer's parameters settle.

use core::marker::PhantomData;

use frunk_core::{HList, hlist_pat};
use nitori_driver::{
    capability::{Contributed, ContributionNeeds, EachPart},
    need::{Cap, Members, Mut, Plus, Pos, Ref, Under, View},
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
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendStrategyPublisher,
            StrategyPublisherFor,
        },
        streams::{FlowControlParameterSlots, StreamSet, StreamsOf, send::StreamIntent},
    },
};

use super::{
    DriverStreamSetOf, StreamSetPositions,
    peer_reset_support::{ReadersOf, ReadingOf, read_peer_reset_support},
};

/// Once the peer's parameters are known, give every established layer's
/// stream set the peer's flow control limits and what it allows the resets,
/// and hand on what that changed in the send intents.
#[allow(clippy::type_complexity)]
pub struct RefreshStreamSetFromPeer<T, P, Q>(PhantomData<fn() -> (T, P, Q)>);

type Refresh<T, P, Q> = HList![
    Ref<PeerTransportParameters<TransportParameterSlots<P>>>,
    Contributed<ReadersOf<P>, Q>,
    Under<HandshakeConfirmation, Mut<DriverStreamSetOf<T, P>>>,
    Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
];

impl<T, P, Q> Reaction<PeerTransportParametersKnown> for RefreshStreamSetFromPeer<T, P, Q>
where
    T: Choices,
    P: LogicalPathKeys
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + StreamResetsOf
        + StreamSetPositions
        + 'static,
    Q: ContributionNeeds<ReadersOf<P>>,
    Q: for<'s> EachPart<ReadersOf<P>, ReadingOf<'s, P>>,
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
    type Needs = Plus<HList![Refresh<T, P, Q>, Cap<SendIntentsChanged>]>;

    fn run<I: Pos>(mut needs: View<'_, Self::Needs, I>, _: ()) {
        let changed = {
            let hlist_pat![parameters, readers, mut sets, publisher] =
                needs.take::<Refresh<T, P, Q>, _>();
            let Some(slots) = parameters.known() else {
                return;
            };
            let granted = slots.flow_control_parameters();
            let support = read_peer_reset_support(readers, slots);
            for (_, set) in sets.iter_mut() {
                set.streams_mut()
                    .peer_transport_parameters_known::<P::Intent, _>(
                        publisher.publisher_mut(),
                        granted,
                        support,
                    );
            }
            publisher.take_changed().is_some()
        };
        if changed {
            needs.take::<Cap<SendIntentsChanged>, _>().fire(());
        }
    }
}
