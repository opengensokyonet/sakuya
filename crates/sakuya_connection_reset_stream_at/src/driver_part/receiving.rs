//! Receive RESET_STREAM_AT through the established layer's stream set.

use core::marker::PhantomData;

use nitori_driver::{
    capability::{Contribute, DispatchRun},
    need::{At, Fire, Members, Mut, Pos, Ref, SequentialNeeds, Under, View},
    nitori_hetero::{List, list_pat},
};
use sakuya_connection::{
    clock::InstantOf,
    dispatch::{DispatchFacts, FrameReceivers},
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    part::{FirstParameterPosition, PartPosition},
    protocol::{StreamResetsOf, StreamResetsOfParts},
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    v1::{
        Choices, CloseCauseOf, SendParametersOf, StreamSetFamilyOf,
        component_events::SendIntentsChanged,
        confirmation::HandshakeConfirmation,
        parameters::LocalTransportParameters,
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendStrategyPublisher,
            StrategyPublisherFor,
        },
        streams::{
            StreamSet, StreamsOf,
            native_set::{DriverStreamSetOf, StreamSetPositions, receive_stream_reset_fields},
            send::StreamIntent,
        },
    },
};
use sakuya_stream_sets::resets::StreamResets;
use sakuya_wire::parts::{Alternative, Lookup, PartsError};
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

#[nitori_driver::export_needs(export)]
impl<T, P> Contribute<FrameReceivers> for ReceiveResetStreamAt<T, P>
where
    T: Choices,
    P: LogicalPathKeys + ConnectionErrorsOf + StreamSetPositions + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
{
    type Needs = SequentialNeeds<
        List![
            Ref<LocalTransportParameters<sakuya_connection_reset_stream_at::Part>>,
            List![
                Under<HandshakeConfirmation, Mut<DriverStreamSetOf<T, P>>>,
                Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
            ],
            At<HandshakeConfirmation, Fire<SendIntentsChanged>>,
        ],
    >;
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
        + PartPosition<Part>
        + 'static,
    TransportParameterSlots<P>:
        Lookup<Option<ResetStreamAt>, <P as FirstParameterPosition<Part>>::Index>,
    P::ConnectionErrors:
        Alternative<ResetStreamAtConnectionErrorOf<P>, <P as PartPosition<Part>>::Index>,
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
        needs: View<'_, Self::Needs, I>,
        frame: ResetStreamAtFrame,
        (_, closing): (
            &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
            bool,
        ),
    ) -> Result<(), ConnectionErrorOf<P>> {
        let (announced, sequence) = needs.next(check_announced);
        announced
            .map_err(P::ConnectionErrors::inject)
            .map_err(PartsError)?;
        let (received, notify) = sequence.next(|list_pat![mut streams, publisher]| {
            streams.iter_mut().next().map(|(_, stream_set)| {
                receive_stream_reset_fields::<T, P>(stream_set, publisher, frame)
            })
        });
        let Some((received, changed)) = received else {
            return if closing {
                Ok(())
            } else {
                NoEstablishedLayerSnafu
                    .fail()
                    .map_err(P::ConnectionErrors::inject)
                    .map_err(PartsError)
            };
        };
        let result = received
            .context(StreamSetSnafu)
            .map_err(P::ConnectionErrors::inject)
            .map_err(PartsError);
        if changed {
            notify.next(|mut firing| firing.fire(()));
        }
        result
    }
}
