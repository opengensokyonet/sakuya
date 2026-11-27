//! Version 1's contribution to frame receiving.

use core::marker::PhantomData;

use bytes::Bytes;
use frunk_core::{HList, hlist_pat};
use nitori_driver::{
    capability::{Contribute, ContributionNeeds, DispatchRun, DispatchSum},
    need::{Cap, Members, Mut, Plus, Pos, View},
};
use sakuya_recovery_v1::{factory::LendCongestion, packet_number_space::PacketNumberSpaceKind};
use sakuya_stream_sets::resets::{StreamResetsOf, StreamResetsOfParts};
use sakuya_wire::parts::{CoprodInjector, PartsError, Selector};
use sakuya_wire_v1::{
    frame::FrameRun,
    parameters::ParametersOf,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace, integer::AckDelayExponent,
    },
};
use snafu::ResultExt as _;

use crate::{
    clock::InstantOf,
    connection_id::NewConnectionId,
    dispatch::{DispatchFacts, FrameReceivers},
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    feedback::{FeedbackRunOf, FeedbackSummariesOf, FeedbackSummaryOf, FrameFeedback},
    part::{FirstParameterPosition, position::PartPosition},
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, EventsOf, Part, SendParametersOf, Side, StreamSetFamilyOf,
        ack::driver::{ReceiveAck, receive_ack},
        component_events::SendIntentsChanged,
        connection_ids::receive_driver::{
            ReceiveNewId, ReceiveRetireId, receive_new_id, receive_retire_id,
        },
        error::{self, V1ConnectionErrorOf},
        recovery::{CongestionPartOf, OthersOf, RecoveryFactoryOf},
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, StrategyPublisherFor,
        },
        streams::{
            StreamSet, StreamsOf,
            native_set::{
                AckDelayExponentSlot, ReceiveStreamFrameNeeds, StreamFrameTarget,
                StreamSetPositions,
            },
            send::StreamIntent,
        },
    },
};

use super::{
    core_driver::{
        ReceiveCrypto, ReceiveHandshakeDone, ReceivePeerClose, receive_crypto,
        receive_handshake_done, receive_new_token, receive_peer_close,
    },
    frame_type_value,
    path_driver::{
        ReceivePathChallenge, ReceivePathResponse, receive_path_challenge, receive_path_response,
    },
};

/// The v1 receiver for one frame at a time on a logical path.
#[allow(clippy::type_complexity)]
pub struct ReceiveV1Frames<T, P, Q, S, Ls>(PhantomData<fn() -> (T, P, Q, S, Ls)>);

type Own<T> = Mut<<<T as super::super::common_choices::V1Choices>::Side as Side>::Own>;

impl<T, P, Q, S, Ls> Contribute<FrameReceivers> for ReceiveV1Frames<T, P, Q, S, Ls>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + FeedbackSummariesOf
        + ParametersOf<TransportParameterSpace>
        + StreamResetsOf
        + StreamSetPositions
        + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    EventsOf<T, P>: 'static,
    Q: ContributionNeeds<FrameFeedback>,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: 'static,
    StreamsOf<T, P>: 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Needs = Plus<
        HList![
            ReceiveAck<T, P, Q>,
            ReceiveCrypto<T, P>,
            ReceiveHandshakeDone<T, P>,
            ReceivePeerClose<T, P>,
            Own<T>,
            ReceiveNewId<T>,
            ReceiveRetireId<T, P>,
            ReceivePathChallenge<T, P>,
            ReceivePathResponse<T, P>,
            ReceiveStreamFrameNeeds<T, P>,
        ],
    >;
}

impl<T, P, Q, S, Ls>
    DispatchRun<
        FrameReceivers,
        FrameRun<Bytes>,
        (
            &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
            bool,
        ),
        Result<(), ConnectionErrorOf<P>>,
    > for ReceiveV1Frames<T, P, Q, S, Ls>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + FeedbackSummariesOf
        + ParametersOf<TransportParameterSpace>
        + StreamResetsOf
        + StreamSetPositions
        + PartPosition<Part>
        + FirstParameterPosition<Part>
        + 'static,
    P::ConnectionErrors: CoprodInjector<V1ConnectionErrorOf<P>, <P as PartPosition<Part>>::Index>,
    TransportParameterSlots<P>:
        Selector<Option<AckDelayExponent>, AckDelayExponentSlot<P>> + 'static,
    FeedbackSummaryOf<T, P>: crate::feedback::FeedbackRun + 'static,
    EventsOf<T, P>: 'static,
    Q: for<'s> DispatchSum<
            FrameFeedback,
            FeedbackRunOf<'s, FeedbackSummaryOf<T, P>>,
            (InstantOf<T>, PacketNumberSpaceKind),
            (),
        >,
    RecoveryFactoryOf<T, P>: for<'s> LendCongestion<
            InstantOf<T>,
            OthersOf<'s, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
            LossState = Ls,
        >,
    S: 'static,
    Ls: Clone + 'static,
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
        frame: FrameRun<Bytes>,
        (packet, closing): (
            &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
            bool,
        ),
    ) -> Result<(), ConnectionErrorOf<P>> {
        macro_rules! receive_stream {
            ($frame:ident, $method:ident $(, $level:expr)?) => {{
                let frame_type = frame_type_value($frame.type_value());
                let mut stream = needs.take::<ReceiveStreamFrameNeeds<T, P>, _>();
                let (received, changed) = {
                    let hlist_pat![mut sets, publish] = stream.take::<StreamFrameTarget<T, P>, _>();
                    let Some((_, set)) = sets.iter_mut().next() else {
                        return if closing {
                            Ok(())
                        } else {
                            error::NoEstablishedLayerSnafu { frame_type }.fail().map_err(P::ConnectionErrors::inject).map_err(PartsError)
                        };
                    };
                    let received = set.streams_mut().$method::<P::Intent, _>(
                        publish.publisher_mut(), $($level,)? $frame,
                    );
                    (received, publish.take_changed().is_some())
                };
                if changed {
                    stream.take::<Cap<SendIntentsChanged>, _>().fire(());
                }
                received.context(error::StreamSetSnafu { frame_type })
            }};
        }
        let received = match frame {
            FrameRun::Padding(_) | FrameRun::Ping(_) => Ok(()),
            FrameRun::Ack(frame) => receive_ack::<T, P, Q, S, Ls, AckDelayExponentSlot<P>, _>(
                needs.take::<ReceiveAck<T, P, Q>, _>(),
                &frame,
                packet,
            )
            .context(error::AckSnafu),
            FrameRun::Crypto(frame) => {
                receive_crypto::<T, P, _>(needs.take::<ReceiveCrypto<T, P>, _>(), frame, packet)
            }
            FrameRun::HandshakeDone(_) => {
                receive_handshake_done::<T, P, _>(
                    needs.take::<ReceiveHandshakeDone<T, P>, _>(),
                    packet.at(),
                );
                Ok(())
            }
            FrameRun::ConnectionClose(frame) => {
                receive_peer_close::<T, P, _>(needs.take::<ReceivePeerClose<T, P>, _>(), frame);
                Ok(())
            }
            FrameRun::NewToken(frame) => {
                receive_new_token::<T>(needs.take::<Own<T>, _>(), frame);
                Ok(())
            }
            FrameRun::NewConnectionId(frame) => receive_new_id::<T, _>(
                needs.take::<ReceiveNewId<T>, _>(),
                NewConnectionId::from(&frame),
            )
            .context(error::NewConnectionIdSnafu),
            FrameRun::RetireConnectionId(frame) => receive_retire_id::<T, P, _>(
                needs.take::<ReceiveRetireId<T, P>, _>(),
                frame.sequence_number().get().get(),
                packet,
            )
            .context(error::RetireConnectionIdSnafu),
            FrameRun::PathChallenge(frame) => {
                receive_path_challenge::<T, P, _>(
                    needs.take::<ReceivePathChallenge<T, P>, _>(),
                    frame.data(),
                    packet,
                );
                Ok(())
            }
            FrameRun::PathResponse(frame) => {
                receive_path_response::<T, P, _>(
                    needs.take::<ReceivePathResponse<T, P>, _>(),
                    frame.data(),
                    packet,
                );
                Ok(())
            }
            FrameRun::Stream(frame) => receive_stream!(frame, on_stream_frame, packet.level()),
            FrameRun::ResetStream(frame) => receive_stream!(frame, on_reset_stream),
            FrameRun::StopSending(frame) => receive_stream!(frame, on_stop_sending),
            FrameRun::MaxData(frame) => receive_stream!(frame, on_max_data),
            FrameRun::MaxStreamData(frame) => receive_stream!(frame, on_max_stream_data),
            FrameRun::MaxStreams(frame) => receive_stream!(frame, on_max_streams),
            FrameRun::DataBlocked(frame) => receive_stream!(frame, on_data_blocked),
            FrameRun::StreamDataBlocked(frame) => receive_stream!(frame, on_stream_data_blocked),
            FrameRun::StreamsBlocked(frame) => receive_stream!(frame, on_streams_blocked),
        };
        received
            .map_err(P::ConnectionErrors::inject)
            .map_err(PartsError)
    }
}
