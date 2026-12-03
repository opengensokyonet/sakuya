//! Dispatch the v1 alternatives from their own short loans.

use bytes::Bytes;
use core::marker::PhantomData;
use nitori_driver::{
    capability::{Capability, Contribute, DispatchRun},
    need::{At, Cap, Fire, Members, Mut, Pos, Ref, SequentialNeeds, Under, View},
    nitori_hetero::{List, list_pat},
};
use nitori_hetero::sum::Alternative;
use sakuya_recovery_v1::factory::LendCongestion;
use sakuya_stream_sets::resets::{StreamResetsOf, StreamResetsOfParts};
use sakuya_wire_v1::frame::{
    FrameRun, ack::AckFrame, connection_close::ConnectionCloseFrame, crypto::CryptoFrame,
    new_token::NewTokenFrame, path_challenge::PathChallengeFrame, path_response::PathResponseFrame,
};

use crate::{
    clock::InstantOf,
    connection_id::{
        NewConnectionId, local::RetiredByPeerViolationError,
        violation::NewConnectionIdViolationError,
    },
    dispatch::FrameReceivers,
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    part::PartPosition,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, EventsOf, Part, SendParametersOf, Side, StreamSetFamilyOf,
        ack::AckError,
        close::roles_driver::CloseConnection,
        component_events::{
            DestinationConnectionIdsChanged, HandshakeConfirmed, LocalConnectionIdsChanged,
            SendIntentsChanged,
        },
        confirmation::HandshakeConfirmation,
        connection_ids::{
            ConnectionIdsOf, LocalConnectionIdIssuer,
            receive_driver::{LocalIdFields, receive_new_id, retirement_pto},
            timer::ConnectionIdDeadlinesChanged,
        },
        dispatch::core_driver::{receive_crypto, receive_new_token, receive_peer_close},
        error::V1ConnectionErrorOf,
        events::{ConnectionEventSink, ConnectionEvents, ConnectionState},
        idle::IdleTimeout,
        pto::driver::RecoveryThresholds,
        recovery::{
            CongestionPartOf, OthersOf, RecoveryFactoryOf, RttOf, driver::RecoveryRtt,
            timeout_driver::RecoveryPeerLimits,
        },
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendStrategyPublisher,
            StrategyPublisherFor,
        },
        state_choices::StateMakerChoices,
        streams::{
            StreamSet, StreamsOf,
            native_set::{DriverStreamSetOf, StreamSetPositions},
            send::StreamIntent,
        },
    },
};

use super::super::{Facts, V1FramePhases, dispatch_frame};
use super::{ReceiveCryptoFrame, ReceiveValidationFrame};

/// Apply a frame using its own acknowledgement capability.
#[doc(hidden)]
pub trait ReceiveAck<T: Choices, P: LogicalPathKeys>: Capability {
    /// Process a decoded ACK using the capability's loans.
    fn receive<I: Pos>(
        loan: Self::Object<'_, I>,
        frame: &AckFrame,
        facts: &Facts<T, P>,
    ) -> Result<(), AckError>;
}

/// The v1 frame contribution, with the composition's ACK branch.
#[doc(hidden)]
#[allow(
    clippy::type_complexity,
    reason = "the marker names the components and choices of the declared loan"
)]
pub struct ReceiveFrames<T, P, Own, Ack>(PhantomData<fn() -> (T, P, Own, Ack)>);

#[nitori_driver::export_needs(export)]
impl<T, P, Own, Ack> Contribute<FrameReceivers> for ReceiveFrames<T, P, Own, Ack>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions
        + 'static,
    Own: 'static,
    Ack: ReceiveAck<T, P>,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    EventsOf<T, P>: 'static,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Needs = SequentialNeeds<
        List![
            Cap<Ack>,
            Cap<ReceiveCryptoFrame<T, P>>,
            Mut<HandshakeConfirmation>,
            At<HandshakeConfirmation, Fire<HandshakeConfirmed>>,
            Mut<ConnectionEventSink<EventsOf<T, P>>>,
            Cap<CloseConnection<T, P>>,
            Mut<Own>,
            List![
                Ref<RecoveryThresholds>,
                Ref<RecoveryPeerLimits>,
                Ref<IdleTimeout<InstantOf<T>>>,
                Under<HandshakeConfirmation, Ref<RecoveryRtt<RttOf<T, P>>>>,
            ],
            List![
                Mut<ConnectionIdsOf<T>>,
                Mut<LocalConnectionIdIssuer<<T as StateMakerChoices>::ConnectionIdIssuer>>,
            ],
            Fire<ConnectionIdDeadlinesChanged>,
            Fire<DestinationConnectionIdsChanged>,
            Fire<LocalConnectionIdsChanged>,
            Cap<ReceiveValidationFrame<T, P>>,
            List![
                Under<HandshakeConfirmation, Mut<DriverStreamSetOf<T, P>>>,
                Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
            ],
            At<HandshakeConfirmation, Fire<SendIntentsChanged>>,
        ],
    >;
}

impl<T, P, Ack>
    DispatchRun<
        FrameReceivers,
        FrameRun<Bytes>,
        (&Facts<T, P>, bool),
        Result<(), ConnectionErrorOf<P>>,
    > for ReceiveFrames<T, P, <T::Side as Side>::Own, Ack>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + StreamResetsOf
        + StreamSetPositions
        + ConnectionErrorsOf
        + PartPosition<Part>
        + 'static,
    P::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, <P as PartPosition<Part>>::Index>,
    <T::Side as Side>::Own: 'static,
    Ack: ReceiveAck<T, P>,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    EventsOf<T, P>: 'static,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    StreamsOf<T, P>: StreamSet<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        > + 'static,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
{
    fn dispatch_run<I: Pos>(
        steps: View<'_, Self::Needs, I>,
        frame: FrameRun<Bytes>,
        (facts, closing): (&Facts<T, P>, bool),
    ) -> Result<(), ConnectionErrorOf<P>> {
        dispatch_frame::<T, P>(
            &mut FrameLoan::<T, P, Ack, I> { steps },
            frame,
            facts,
            closing,
        )
    }
}

#[allow(
    clippy::type_complexity,
    reason = "the loan keeps its declared branch position"
)]
struct FrameLoan<'a, T, P, Ack, I: Pos>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions
        + 'static,
    <T::Side as Side>::Own: 'static,
    Ack: ReceiveAck<T, P>,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    EventsOf<T, P>: 'static,
    RecoveryFactoryOf<T, P>:
        for<'b> LendCongestion<InstantOf<T>, OthersOf<'b, T, P>, Part = CongestionPartOf<T, P>>,
{
    steps: View<
        'a,
        <ReceiveFrames<T, P, <T::Side as Side>::Own, Ack> as Contribute<FrameReceivers>>::Needs,
        I,
    >,
}

impl<T, P, Ack, I> V1FramePhases<T, P> for FrameLoan<'_, T, P, Ack, I>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions
        + 'static,
    <T::Side as Side>::Own: 'static,
    Ack: ReceiveAck<T, P>,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    I: Pos,
    EventsOf<T, P>: 'static,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
{
    fn ack(&mut self, frame: &AckFrame, facts: &Facts<T, P>) -> Result<(), AckError> {
        self.steps
            .reborrow()
            .next(|ack| Ack::receive::<<<I::Inner as Pos>::Head as Pos>::Inner>(ack, frame, facts))
            .0
    }

    fn crypto(
        &mut self,
        frame: CryptoFrame<Bytes>,
        facts: &Facts<T, P>,
    ) -> Result<(), V1ConnectionErrorOf<P>> {
        self.steps
            .reborrow()
            .skip()
            .next(|mut crypto| receive_crypto::<T, P>(&mut crypto, frame, facts))
            .0
    }

    fn handshake_done(&mut self, at: InstantOf<T>) {
        let (confirmed, steps) = self
            .steps
            .reborrow()
            .skip()
            .skip()
            .next(|state| state.confirm().is_some());
        if confirmed {
            let (_, steps) = steps.next(|mut firing| firing.fire(()));
            steps.next(|sink| {
                if let Some(events) = sink.active::<InstantOf<T>>() {
                    events.connection_state(at, ConnectionState::HandshakeConfirmed);
                }
            });
        }
    }

    fn peer_close(&mut self, frame: ConnectionCloseFrame<Bytes>) {
        self.steps
            .reborrow()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .next(|mut closing| receive_peer_close::<T, P>(&mut closing, frame));
    }

    fn new_token(&mut self, frame: NewTokenFrame<Bytes>) {
        self.steps
            .reborrow()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .next(|own| receive_new_token::<T>(own, frame));
    }

    fn new_id(&mut self, issued: NewConnectionId) -> Result<(), NewConnectionIdViolationError> {
        let (changed, steps) = self
            .steps
            .reborrow()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .next(|list_pat![ids, _]| receive_new_id::<T>(ids, issued));
        let changed = changed?;
        let (_, steps) = steps.next(|mut deadlines| deadlines.fire(()));
        if changed {
            steps.next(|mut destination| destination.fire(()));
        }
        Ok(())
    }

    fn retire_id(
        &mut self,
        sequence: u64,
        packet: &Facts<T, P>,
    ) -> Result<(), RetiredByPeerViolationError> {
        let (pto, steps) = self
            .steps
            .reborrow()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .next(|list_pat![thresholds, peer, idle, rtts]| {
                use sakuya_recovery_v1::rtt::RttEstimator as _;
                retirement_pto(
                    thresholds,
                    peer,
                    idle,
                    rtts.iter().map(|(_, rtt)| rtt.0.estimate()),
                )
            });
        let (changed, steps) = steps.next(|list_pat![ids, issuer]| {
            LocalIdFields::<T> { ids, issuer }.receive_retire_id::<P>(sequence, packet, pto)
        });
        let changed = changed?;
        let (_, steps) = steps.next(|mut deadlines| deadlines.fire(()));
        if changed {
            steps.skip().next(|mut local| local.fire(()));
        }
        Ok(())
    }

    fn path_challenge(&mut self, frame: PathChallengeFrame, packet: &Facts<T, P>) {
        self.steps
            .reborrow()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .next(|validation| validation.challenge(frame.data(), packet));
    }

    fn path_response(&mut self, frame: PathResponseFrame, packet: &Facts<T, P>) {
        self.steps
            .reborrow()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .next(|validation| validation.response(frame.data(), packet));
    }

    fn streams<R>(
        &mut self,
        f: impl FnOnce(&mut DriverStreamSetOf<T, P>, &mut SendStrategyPublisher<PublisherOf<T, P>>) -> R,
    ) -> Option<R> {
        self.steps
            .reborrow()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .next(|list_pat![mut streams, publish]| {
                streams
                    .iter_mut()
                    .next()
                    .map(|(_, stream)| f(stream, publish))
            })
            .0
    }

    fn send_intents_changed(&mut self) {
        self.steps
            .reborrow()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .next(|mut firing| firing.fire(()));
    }
}
