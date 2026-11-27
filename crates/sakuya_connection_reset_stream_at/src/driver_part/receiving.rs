//! Receive RESET_STREAM_AT through the established layer's stream set.

use core::marker::PhantomData;

use frunk_core::{HList, coproduct::CoprodInjector, hlist::Selector};
use nitori_driver::{
    capability::{Contribute, DispatchRun},
    need::{Plus, Pos, Ref, View},
};
use sakuya_connection::{
    clock::InstantOf,
    dispatch::{DispatchFacts, FrameReceivers},
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    part::{FirstParameterPosition, PartPosition},
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    v1::{
        Choices, CloseCauseOf, SendParametersOf, StreamSetFamilyOf,
        parameters::LocalTransportParameters,
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, StrategyPublisherFor,
        },
        streams::{
            StreamSet, StreamsOf,
            native_set::{ReceiveStreamFrameNeeds, StreamSetPositions, receive_stream_reset},
            send::StreamIntent,
        },
    },
};
use sakuya_stream_sets::resets::{StreamResets, StreamResetsOf, StreamResetsOfParts};
use sakuya_wire::parts::PartsError;
use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};
use snafu::ResultExt as _;

use crate::{
    NoEstablishedLayerSnafu, Part, ResetStreamAt, ResetStreamAtConnectionErrorOf,
    ResetStreamAtFrame, StreamSetSnafu, check_announced,
};

/// The reliable reset extension's receiver.
pub struct ReceiveResetStreamAt<T, P>(PhantomData<fn() -> (T, P)>);

type Announced = Ref<LocalTransportParameters<Part>>;

impl<T, P> Contribute<FrameReceivers> for ReceiveResetStreamAt<T, P>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: 'static,
    StreamsOf<T, P>: 'static,
{
    type Needs = Plus<HList![Announced, ReceiveStreamFrameNeeds<T, P>]>;
}

impl<T, P>
    DispatchRun<
        FrameReceivers,
        ResetStreamAtFrame,
        (
            &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
            bool,
        ),
        Result<(), ConnectionErrorOf<P>>,
    > for ReceiveResetStreamAt<T, P>
where
    T: Choices,
    P: LogicalPathKeys
        + ParametersOf<TransportParameterSpace>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions
        + FirstParameterPosition<Part>
        + PartPosition<Part>,
    TransportParameterSlots<P>:
        Selector<Option<ResetStreamAt>, <P as FirstParameterPosition<Part>>::Index>,
    P::ConnectionErrors:
        CoprodInjector<ResetStreamAtConnectionErrorOf<P>, <P as PartPosition<Part>>::Index>,
    StreamResetsOfParts<P>: StreamResets<ResetFrame = ResetStreamAtFrame>,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    StreamsOf<T, P>: StreamSet<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        > + 'static,
{
    fn dispatch_run<I: Pos>(
        mut needs: View<'_, Self::Needs, I>,
        frame: ResetStreamAtFrame,
        (_, closing): (
            &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
            bool,
        ),
    ) -> Result<(), ConnectionErrorOf<P>> {
        check_announced(needs.take::<Announced, _>())
            .map_err(P::ConnectionErrors::inject)
            .map_err(PartsError)?;
        match receive_stream_reset::<T, P, _>(
            needs.take::<ReceiveStreamFrameNeeds<T, P>, _>(),
            frame,
        ) {
            Some(received) => received.context(StreamSetSnafu),
            None if closing => Ok(()),
            None => NoEstablishedLayerSnafu.fail(),
        }
        .map_err(P::ConnectionErrors::inject)
        .map_err(PartsError)
    }
}
