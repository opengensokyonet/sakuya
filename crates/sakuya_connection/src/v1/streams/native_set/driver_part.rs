//! Install the v1 stream set and refresh it when the peer's parameters settle.

use core::marker::PhantomData;

use frunk_core::{HList, hlist::HNil, hlist_pat};
use nitori_driver::{
    capability::{Contributed, EachPiece, PieceList, PiecesOf},
    component::Part,
    id::Numbered,
    need::{Cap, Members, Mut, Plus, Pos, Ref, Under, View},
    react::{Reaction, ReactsTo},
    structure::Share,
};
use sakuya_stream_sets::resets::{StreamResetsOf, StreamResetsOfParts};
use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};

use crate::{
    error::ConnectionErrorsOf,
    kind,
    part::DriverComposition,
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
    DriverStreamSet,
    peer_reset_support::{ReadersOf, ReadingOf, read_peer_reset_support},
};

/// The v1 driver part that installs the stream set of an established layer.
#[allow(clippy::type_complexity)]
pub struct StreamSetDriverPart<T, P, Peer, Intent>(PhantomData<fn() -> (T, P, Peer, Intent)>);

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct StreamSetDriverPart;
}

impl<T, P, Peer, Intent> Numbered for StreamSetDriverPart<T, P, Peer, Intent> {
    type Number = <number::StreamSetDriverPart as Numbered>::Number;
}

type Set<T, P, Peer, Intent> = DriverStreamSet<StreamsOf<T, P>, Peer, Intent>;

impl<T, P, L, Peer, Intent> Part<L> for StreamSetDriverPart<T, P, Peer, Intent>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamResetsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    L: DriverComposition,
{
    type Args = ();
    type Shares = HList![
        Share<
            kind::Connection<T, P>,
            HNil,
            HNil,
            HList![ReactsTo<PeerTransportParametersKnown, RefreshStreamSetFromPeer<T, P, Peer, Intent, L::Composition>>],
        >,
        Share<kind::Established<T, P>, HList![Set<T, P, Peer, Intent>]>,
    ];
}

/// Once the peer's parameters are known, give every established layer's
/// stream set the peer's flow control limits and what it allows the resets,
/// and hand on what that changed in the send intents.
#[allow(clippy::type_complexity)]
pub struct RefreshStreamSetFromPeer<T, P, Peer, Intent, Q>(
    PhantomData<fn() -> (T, P, Peer, Intent, Q)>,
);

type Refresh<T, P, Peer, Intent, Q> = HList![
    Ref<PeerTransportParameters<TransportParameterSlots<P>>>,
    Contributed<ReadersOf<P>, Q>,
    Under<HandshakeConfirmation, Mut<Set<T, P, Peer, Intent>>>,
    Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
];

impl<T, P, Peer: 'static, Intent: 'static, Q> Reaction<PeerTransportParametersKnown>
    for RefreshStreamSetFromPeer<T, P, Peer, Intent, Q>
where
    T: Choices,
    P: LogicalPathKeys
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + StreamResetsOf
        + 'static,
    Q: PieceList<ReadersOf<P>>,
    for<'a, 's> PiecesOf<'a, Q, ReadersOf<P>>: EachPiece<ReadersOf<P>, ReadingOf<'s, P>>,
    TransportParameterSlots<P>: FlowControlParameterSlots<Peer> + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, Intent> + 'static,
    StreamsOf<T, P>: 'static
        + StreamSet<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    type Needs = Plus<HList![Refresh<T, P, Peer, Intent, Q>, Cap<SendIntentsChanged>]>;

    fn run<I: Pos>(mut needs: View<'_, Self::Needs, I>, _: ()) {
        let changed = {
            let hlist_pat![parameters, readers, mut sets, publisher] =
                needs.take::<Refresh<T, P, Peer, Intent, Q>, _>();
            let Some(slots) = parameters.known() else {
                return;
            };
            let granted = slots.flow_control_parameters();
            let support = read_peer_reset_support(readers, slots);
            for (_, set) in sets.iter_mut() {
                set.streams_mut()
                    .peer_transport_parameters_known::<Intent, _>(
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
