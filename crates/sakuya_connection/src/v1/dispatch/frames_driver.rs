//! Version 1's contribution to frame receiving.

use nitori_hetero::sum::Alternative;
use sakuya_stream_sets::resets::{StreamResetsOf, StreamResetsOfParts};
use sakuya_wire_v1::frame::{
    FrameRun, ack::AckFrame, connection_close::ConnectionCloseFrame, crypto::CryptoFrame,
    new_token::NewTokenFrame, path_challenge::PathChallengeFrame, path_response::PathResponseFrame,
};
use snafu::ResultExt as _;

use crate::{
    clock::InstantOf,
    connection_id::{
        NewConnectionId, local::RetiredByPeerViolationError,
        violation::NewConnectionIdViolationError,
    },
    dispatch::DispatchFacts,
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    part::PartPosition,
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    v1::{
        Choices, CloseCauseOf, Part, SendParametersOf, StreamSetFamilyOf,
        ack::AckError,
        error::{self, V1ConnectionErrorOf},
        receive::v1_error,
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendStrategyPublisher,
            StrategyPublisherFor,
        },
        streams::{
            StreamSet, StreamsOf,
            native_set::{DriverStreamSetOf, StreamSetPositions},
            send::StreamIntent,
        },
    },
};

use super::frame_type_value;

mod declared;
#[doc(hidden)]
pub use declared::ReceiveAck;
#[doc(hidden)]
#[nitori_driver::reexport_declarations(Contribute)]
pub use declared::ReceiveFrames;
#[doc(hidden)]
#[nitori_driver::reexport_declarations(Capability)]
pub use declared::{ReceiveCryptoFrame, ReceiveValidationFrame};

type Facts<T, P> = DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>;

/// Short loans selected by the decoded v1 frame.
trait V1FramePhases<T, P>
where
    T: Choices,
    P: LogicalPathKeys + ConnectionErrorsOf + StreamResetsOf + StreamSetPositions + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
{
    fn ack(&mut self, frame: &AckFrame, packet: &Facts<T, P>) -> Result<(), AckError>;
    fn crypto(
        &mut self,
        frame: CryptoFrame<&[u8]>,
        packet: &Facts<T, P>,
    ) -> Result<(), V1ConnectionErrorOf<P>>;
    fn handshake_done(&mut self, at: InstantOf<T>);
    fn peer_close(&mut self, frame: ConnectionCloseFrame<&[u8]>);
    fn new_token(&mut self, frame: NewTokenFrame<&[u8]>);
    fn new_id(&mut self, issued: NewConnectionId) -> Result<(), NewConnectionIdViolationError>;
    fn retire_id(
        &mut self,
        sequence: u64,
        packet: &Facts<T, P>,
    ) -> Result<(), RetiredByPeerViolationError>;
    fn path_challenge(&mut self, frame: PathChallengeFrame, packet: &Facts<T, P>);
    fn path_response(&mut self, frame: PathResponseFrame, packet: &Facts<T, P>);
    fn streams<R>(
        &mut self,
        f: impl FnOnce(&mut DriverStreamSetOf<T, P>, &mut SendStrategyPublisher<PublisherOf<T, P>>) -> R,
    ) -> Option<R>;
    fn send_intents_changed(&mut self);
}

fn dispatch_frame<T, P>(
    needs: &mut impl V1FramePhases<T, P>,
    frame: FrameRun<&[u8]>,
    packet: &Facts<T, P>,
    closing: bool,
) -> Result<(), ConnectionErrorOf<P>>
where
    T: Choices,
    P: LogicalPathKeys
        + StreamResetsOf
        + StreamSetPositions
        + ConnectionErrorsOf
        + PartPosition<Part>
        + 'static,
    P::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, <P as PartPosition<Part>>::Index>,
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
    macro_rules! receive_stream {
        ($frame:ident, $method:ident $(, $level:expr)?) => {{
            let frame_type = frame_type_value($frame.type_value());
            let received = needs.streams(|set, publish| {
                let received = set.streams_mut().$method::<P::Intent, _>(
                    publish.publisher_mut(), $($level,)? $frame,
                );
                (received, publish.take_changed().is_some())
            });
            let Some((received, changed)) = received else {
                return if closing {
                    Ok(())
                } else {
                    error::NoEstablishedLayerSnafu { frame_type }
                        .fail()
                        .map_err(v1_error::<P, <P as PartPosition<Part>>::Index>)
                };
            };
            if changed {
                needs.send_intents_changed();
            }
            received.context(error::StreamSetSnafu { frame_type })
        }};
    }
    let received = match frame {
        FrameRun::Padding(_) | FrameRun::Ping(_) => Ok(()),
        FrameRun::Ack(frame) => needs.ack(&frame, packet).context(error::AckSnafu),
        FrameRun::Crypto(frame) => needs.crypto(frame, packet),
        FrameRun::HandshakeDone(_) => {
            needs.handshake_done(packet.at());
            Ok(())
        }
        FrameRun::ConnectionClose(frame) => {
            needs.peer_close(frame);
            Ok(())
        }
        FrameRun::NewToken(frame) => {
            needs.new_token(frame);
            Ok(())
        }
        FrameRun::NewConnectionId(frame) => needs
            .new_id(NewConnectionId::from(&frame))
            .context(error::NewConnectionIdSnafu),
        FrameRun::RetireConnectionId(frame) => needs
            .retire_id(frame.sequence_number().get().get(), packet)
            .context(error::RetireConnectionIdSnafu),
        FrameRun::PathChallenge(frame) => {
            needs.path_challenge(frame, packet);
            Ok(())
        }
        FrameRun::PathResponse(frame) => {
            needs.path_response(frame, packet);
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
    received.map_err(v1_error::<P, <P as PartPosition<Part>>::Index>)
}
