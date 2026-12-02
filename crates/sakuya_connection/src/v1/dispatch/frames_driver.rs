//! Version 1's contribution to frame receiving.

use core::marker::PhantomData;

use bytes::Bytes;
use nitori_driver::{
    call::Composition,
    capability::{Contribute, DispatchRun},
    driver::{ScopedNeed, ScopedOperation},
    need::{Pos, View},
};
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
    dispatch::{DispatchFacts, FrameReceivers},
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    kind::LogicalPath,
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

type Facts<T, P> = DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>;

/// Short loans selected by the decoded v1 frame.
#[doc(hidden)]
pub trait V1FramePhases<T, P>
where
    T: Choices,
    P: LogicalPathKeys + ConnectionErrorsOf + StreamResetsOf + StreamSetPositions + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
{
    fn ack(&mut self, frame: &AckFrame, packet: &Facts<T, P>) -> Result<(), AckError>;
    fn crypto(
        &mut self,
        frame: CryptoFrame<Bytes>,
        packet: &Facts<T, P>,
    ) -> Result<(), V1ConnectionErrorOf<P>>;
    fn handshake_done(&mut self, at: InstantOf<T>);
    fn peer_close(&mut self, frame: ConnectionCloseFrame<Bytes>);
    fn new_token(&mut self, frame: NewTokenFrame<Bytes>);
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

/// The v1 frame branch selected by a composition.
#[doc(hidden)]
pub trait V1FramePlans<T, P>: Composition
where
    T: Choices,
    P: LogicalPathKeys + ConnectionErrorsOf + StreamResetsOf + StreamSetPositions + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
{
    type Plan: for<'a> ScopedOperation<Self, LogicalPath<T, P>, View<'a>: V1FramePhases<T, P>>
        + 'static;
}

/// The v1 receiver for one frame at a time on a logical path.
#[allow(clippy::type_complexity)]
pub struct ReceiveV1Frames<T, P, Q>(PhantomData<fn() -> (T, P, Q)>);

/// The selected logical path's explicit frame-processing phases.
#[doc(hidden)]
pub type V1FrameNeeds<T, P, Q> = ScopedNeed<Q, LogicalPath<T, P>, <Q as V1FramePlans<T, P>>::Plan>;

impl<T, P, Q> Contribute<FrameReceivers> for ReceiveV1Frames<T, P, Q>
where
    T: Choices,
    P: LogicalPathKeys + ConnectionErrorsOf + StreamResetsOf + StreamSetPositions + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    Q: V1FramePlans<T, P>,
{
    type Needs = V1FrameNeeds<T, P, Q>;
}

impl<T, P, Q>
    DispatchRun<
        FrameReceivers,
        FrameRun<Bytes>,
        (&Facts<T, P>, bool),
        Result<(), ConnectionErrorOf<P>>,
    > for ReceiveV1Frames<T, P, Q>
where
    T: Choices,
    P: LogicalPathKeys
        + StreamResetsOf
        + StreamSetPositions
        + ConnectionErrorsOf
        + PartPosition<Part>
        + 'static,
    P::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, <P as PartPosition<Part>>::Index>,
    Q: V1FramePlans<T, P>,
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
        (packet, closing): (&Facts<T, P>, bool),
    ) -> Result<(), ConnectionErrorOf<P>> {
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
}

/// Declares the v1 branches that borrow the connection or its optional established layer.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_frame_operations {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty;
            ack [$ack:ty], crypto [$crypto:ty], ids [$ids:ty],
            challenge [$challenge:ty], response [$response:ty], stream_notice [$stream_notice:ty])
    ) => {
        $($callback)+! {
            $($state)* => [
                scoped [ConfirmV1FrameHandshake] [bool]
                    on [$crate::kind::LogicalPath<$choices, $parts>] {
                        |root, _at, context| {
                            use ::nitori_driver::{driver::ScopedOperation, structure::KeyAddress};
                            type Root = $crate::kind::Connection<$choices, $parts>;
                            <ConfirmHandshake as ScopedOperation<$q, Root>>::lend(
                                root, &KeyAddress::here(), context, |mut confirmation| {
                                    let changed = confirmation.mark(|state| state.confirm().is_some()).unwrap_or(false);
                                    if changed {
                                        confirmation.notify(|mut firing| firing.fire(()))
                                            .flatten().expect("the root confirmation reactions have loans");
                                    }
                                    changed
                                },
                            )
                        }
                    }
                scoped [ReportV1FrameHandshake] [&'a mut $crate::v1::events::ConnectionEventSink<
                    $crate::v1::EventsOf<$choices, $parts>,
                >] on [$crate::kind::LogicalPath<$choices, $parts>] {
                    |root, _at, _context| { let root = root.into_parts(); Some(&mut root.data.events) }
                }
                scoped [StoreV1FrameToken] [&'a mut <<$choices as $crate::v1::common_choices::V1Choices>::Side as $crate::v1::Side>::Own]
                    on [$crate::kind::LogicalPath<$choices, $parts>] {
                        |root, _at, _context| { let root = root.into_parts(); Some(&mut root.data.side_state) }
                    }
                scoped [BorrowV1FrameStreams] [$crate::v1::dispatch::frames_driver::V1StreamFrameLoan<'a, $choices, $parts>]
                    on [$crate::kind::LogicalPath<$choices, $parts>] {
                        |root, _at, _context| {
                            let root = root.into_parts();
                            use ::nitori_driver::nitori_hetero::list_pat;
                            let list_pat![established, _, _] = root.children.into_mut();
                            let layer = established.as_mut()?;
                            Some($crate::v1::dispatch::frames_driver::V1StreamFrameLoan {
                                set: &mut layer.data.stream_set,
                                publisher: &mut root.data.send_strategy_publisher,
                            })
                        }
                    }
                scoped [NotifyV1FrameStreamChange] [()] on [$crate::kind::LogicalPath<$choices, $parts>] {
                    |root, _at, context| {
                        use ::nitori_driver::{driver::ScopedOperation, structure::KeyAddress};
                        type Root = $crate::kind::Connection<$choices, $parts>;
                        <$stream_notice as ScopedOperation<$q, Root>>::lend(
                            root, &KeyAddress::here(), context, |mut firing| firing.fire(()),
                        ).flatten()
                    }
                }
                scoped [RunV1Frame] [V1FrameLoan<'a>] on [$crate::kind::LogicalPath<$choices, $parts>] {
                    phases {
                        acknowledge => [$ack],
                        receive_crypto => [$crypto],
                        confirm => [ConfirmV1FrameHandshake],
                        confirm_report => [ReportV1FrameHandshake],
                        token => [StoreV1FrameToken],
                        ids => [$ids],
                        challenge => [$challenge],
                        response => [$response],
                        stream_fields => [BorrowV1FrameStreams],
                        notify_streams => [NotifyV1FrameStreamChange],
                    }
                }
            ]
        }
    };
}

/// An established stream set and its disjoint root publisher.
#[doc(hidden)]
pub struct V1StreamFrameLoan<'a, T, P>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
{
    pub set: &'a mut DriverStreamSetOf<T, P>,
    pub publisher: &'a mut SendStrategyPublisher<PublisherOf<T, P>>,
}

/// Binds the decoded v1 alternatives to their independent loans.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_frame_operations {
    (
        $q:ty, $choices:ty, $parts:ty;
        ack $ack:path, challenge $challenge:path, response $response:path
    ) => {
        impl $crate::v1::dispatch::frames_driver::V1FramePlans<$choices, $parts> for $q {
            type Plan = RunV1Frame;
        }

        impl $crate::v1::dispatch::frames_driver::V1FramePhases<$choices, $parts>
            for V1FrameLoan<'_>
        {
            fn ack(
                &mut self,
                frame: &::sakuya_wire_v1::frame::ack::AckFrame,
                packet: &$crate::dispatch::DispatchFacts<
                    $crate::clock::InstantOf<$choices>,
                    $crate::share::LinkPathIdentifierOf<$choices, $parts>,
                >,
            ) -> Result<(), $crate::v1::ack::AckError> {
                self.acknowledge(|loan| $ack(loan, frame, packet))
                    .expect("ACK processing has a logical path")
            }

            fn crypto(
                &mut self,
                frame: ::sakuya_wire_v1::frame::crypto::CryptoFrame<::bytes::Bytes>,
                packet: &$crate::dispatch::DispatchFacts<
                    $crate::clock::InstantOf<$choices>,
                    $crate::share::LinkPathIdentifierOf<$choices, $parts>,
                >,
            ) -> Result<(), $crate::v1::error::V1ConnectionErrorOf<$parts>> {
                self.receive_crypto(|mut loan| {
                    $crate::v1::dispatch::core_driver::receive_crypto::<$choices, $parts>(
                        &mut loan, frame, packet,
                    )
                })
                .expect("CRYPTO processing has a logical path")
            }

            fn handshake_done(&mut self, at: $crate::clock::InstantOf<$choices>) {
                use $crate::v1::events::{ConnectionEvents, ConnectionState};
                if self.confirm(|changed| changed).unwrap_or(false) {
                    self.confirm_report(|sink| {
                        if let Some(events) = sink.active::<$crate::clock::InstantOf<$choices>>() {
                            events.connection_state(at, ConnectionState::HandshakeConfirmed);
                        }
                    });
                }
            }

            fn peer_close(
                &mut self,
                frame: ::sakuya_wire_v1::frame::connection_close::ConnectionCloseFrame<
                    ::bytes::Bytes,
                >,
            ) {
                use ::nitori_driver::{driver::ScopedOperation, structure::KeyAddress};
                type Root = $crate::kind::Connection<$choices, $parts>;
                <ClosingBatch as ScopedOperation<$q, Root>>::lend(
                    self.root.reborrow(),
                    &KeyAddress::here(),
                    self.context,
                    |mut loan| {
                        $crate::v1::dispatch::core_driver::receive_peer_close::<$choices, $parts>(
                            &mut loan, frame,
                        );
                    },
                )
                .expect("a received peer close has a connection");
            }

            fn new_token(
                &mut self,
                frame: ::sakuya_wire_v1::frame::new_token::NewTokenFrame<::bytes::Bytes>,
            ) {
                self.token(|own| {
                    $crate::v1::dispatch::core_driver::receive_new_token::<$choices>(own, frame)
                });
            }

            fn new_id(
                &mut self,
                issued: $crate::connection_id::NewConnectionId,
            ) -> Result<(), $crate::connection_id::violation::NewConnectionIdViolationError> {
                self.ids(|mut loan| loan.receive_new_id(issued))
                    .expect("the destination IDs have a logical path")
            }

            fn retire_id(
                &mut self,
                sequence: u64,
                packet: &$crate::dispatch::DispatchFacts<
                    $crate::clock::InstantOf<$choices>,
                    $crate::share::LinkPathIdentifierOf<$choices, $parts>,
                >,
            ) -> Result<(), $crate::connection_id::local::RetiredByPeerViolationError> {
                self.ids(|mut loan| loan.receive_retire_id(sequence, packet))
                    .expect("the local IDs have a logical path")
            }

            fn path_challenge(
                &mut self,
                frame: ::sakuya_wire_v1::frame::path_challenge::PathChallengeFrame,
                packet: &$crate::dispatch::DispatchFacts<
                    $crate::clock::InstantOf<$choices>,
                    $crate::share::LinkPathIdentifierOf<$choices, $parts>,
                >,
            ) {
                self.challenge(|loan| $challenge(loan, frame.data(), packet));
            }

            fn path_response(
                &mut self,
                frame: ::sakuya_wire_v1::frame::path_response::PathResponseFrame,
                packet: &$crate::dispatch::DispatchFacts<
                    $crate::clock::InstantOf<$choices>,
                    $crate::share::LinkPathIdentifierOf<$choices, $parts>,
                >,
            ) {
                self.response(|loan| $response(loan, frame.data(), packet));
            }

            fn streams<R>(
                &mut self,
                f: impl FnOnce(
                    &mut $crate::v1::streams::native_set::DriverStreamSetOf<$choices, $parts>,
                    &mut $crate::v1::send_planning::SendStrategyPublisher<
                        $crate::v1::send_planning::PublisherOf<$choices, $parts>,
                    >,
                ) -> R,
            ) -> Option<R> {
                self.stream_fields(|loan| f(loan.set, loan.publisher))
            }

            fn send_intents_changed(&mut self) {
                self.notify_streams(|()| ())
                    .expect("the stream publisher has root reactions");
            }
        }
    };
}
