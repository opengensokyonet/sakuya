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
        confirmation::{HandshakeConfirmation, confirm_handshake},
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

macro_rules! receive_frame_branches {
    (where [$($bounds:tt)+]; $($method:ident => [$($needs:tt)+];)+) => {
        #[nitori_driver::export_needs(export)]
        impl<T, P, Own, Ack> Contribute<FrameReceivers> for ReceiveFrames<T, P, Own, Ack>
        where
            $($bounds)+
        {
            type Needs = SequentialNeeds<List![$($($needs)+),+]>;
        }

        #[allow(
            clippy::type_complexity,
            reason = "the loan keeps its declared branch position"
        )]
        struct FrameLoan<'loan, T, P, Own, Ack, I: Pos>
        where
            $($bounds)+
        {
            steps: View<'loan, <ReceiveFrames<T, P, Own, Ack> as Contribute<FrameReceivers>>::Needs, I>,
        }

        crate::__v1_receive_branches! {
            @access [impl<T, P, Own, Ack, I: Pos> FrameLoan<'_, T, P, Own, Ack, I>
                where $($bounds)+
            ] [<I as Pos>::Inner] [];
            $($method => [$($needs)+];)+
        }
    };
}

receive_frame_branches! {
    where [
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
    ];
    acknowledgement => [Cap<Ack>];
    crypto_receiver => [Cap<ReceiveCryptoFrame<T, P>>];
    confirmation => [Mut<HandshakeConfirmation>];
    confirmation_changed => [At<HandshakeConfirmation, Fire<HandshakeConfirmed>>];
    connection_events => [Mut<ConnectionEventSink<EventsOf<T, P>>>];
    closing => [Cap<CloseConnection<T, P>>];
    side_state => [Mut<Own>];
    retirement_timing => [List![
        Ref<RecoveryThresholds>,
        Ref<RecoveryPeerLimits>,
        Ref<IdleTimeout<InstantOf<T>>>,
        Under<HandshakeConfirmation, Ref<RecoveryRtt<RttOf<T, P>>>>,
    ]];
    connection_ids => [List![
        Mut<ConnectionIdsOf<T>>,
        Mut<LocalConnectionIdIssuer<<T as StateMakerChoices>::ConnectionIdIssuer>>,
    ]];
    cid_deadlines_changed => [Fire<ConnectionIdDeadlinesChanged>];
    destination_ids_changed => [Fire<DestinationConnectionIdsChanged>];
    local_ids_changed => [Fire<LocalConnectionIdsChanged>];
    validation => [Cap<ReceiveValidationFrame<T, P>>];
    stream_publisher => [List![
        Under<HandshakeConfirmation, Mut<DriverStreamSetOf<T, P>>>,
        Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
    ]];
    send_intents_notice => [At<HandshakeConfirmation, Fire<SendIntentsChanged>>];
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
            &mut FrameLoan::<T, P, <T::Side as Side>::Own, Ack, I> { steps },
            frame,
            facts,
            closing,
        )
    }
}

impl<T, P, Ack, I> V1FramePhases<T, P> for FrameLoan<'_, T, P, <T::Side as Side>::Own, Ack, I>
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
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
{
    fn ack(&mut self, frame: &AckFrame, facts: &Facts<T, P>) -> Result<(), AckError> {
        self.acknowledgement(|ack| {
            Ack::receive::<<<I::Inner as Pos>::Head as Pos>::Inner>(ack, frame, facts)
        })
    }

    fn crypto(
        &mut self,
        frame: CryptoFrame<Bytes>,
        facts: &Facts<T, P>,
    ) -> Result<(), V1ConnectionErrorOf<P>> {
        self.crypto_receiver(|mut crypto| receive_crypto::<T, P>(&mut crypto, frame, facts))
    }

    fn handshake_done(&mut self, at: InstantOf<T>) {
        confirm_handshake(
            || {
                let changed = self.confirmation(|state| state.confirm().is_some());
                (changed, self)
            },
            |steps| {
                steps.confirmation_changed(|mut firing| firing.fire(()));
                steps.connection_events(|sink| {
                    if let Some(events) = sink.active::<InstantOf<T>>() {
                        events.connection_state(at, ConnectionState::HandshakeConfirmed);
                    }
                });
            },
        );
    }

    fn peer_close(&mut self, frame: ConnectionCloseFrame<Bytes>) {
        self.closing(|mut closing| receive_peer_close::<T, P>(&mut closing, frame));
    }

    fn new_token(&mut self, frame: NewTokenFrame<Bytes>) {
        self.side_state(|own| receive_new_token::<T>(own, frame));
    }

    fn new_id(&mut self, issued: NewConnectionId) -> Result<(), NewConnectionIdViolationError> {
        let changed = self.connection_ids(|list_pat![ids, _]| receive_new_id::<T>(ids, issued))?;
        self.cid_deadlines_changed(|mut deadlines| deadlines.fire(()));
        if changed {
            self.destination_ids_changed(|mut destination| destination.fire(()));
        }
        Ok(())
    }

    fn retire_id(
        &mut self,
        sequence: u64,
        packet: &Facts<T, P>,
    ) -> Result<(), RetiredByPeerViolationError> {
        let pto = self.retirement_timing(|list_pat![thresholds, peer, idle, rtts]| {
            use sakuya_recovery_v1::rtt::RttEstimator as _;
            retirement_pto(
                thresholds,
                peer,
                idle,
                rtts.iter().map(|(_, rtt)| rtt.0.estimate()),
            )
        });
        let changed = self.connection_ids(|list_pat![ids, issuer]| {
            LocalIdFields::<T> { ids, issuer }.receive_retire_id::<P>(sequence, packet, pto)
        })?;
        self.cid_deadlines_changed(|mut deadlines| deadlines.fire(()));
        if changed {
            self.local_ids_changed(|mut local| local.fire(()));
        }
        Ok(())
    }

    fn path_challenge(&mut self, frame: PathChallengeFrame, packet: &Facts<T, P>) {
        self.validation(|validation| validation.challenge(frame.data(), packet));
    }

    fn path_response(&mut self, frame: PathResponseFrame, packet: &Facts<T, P>) {
        self.validation(|validation| validation.response(frame.data(), packet));
    }

    fn streams<R>(
        &mut self,
        f: impl FnOnce(&mut DriverStreamSetOf<T, P>, &mut SendStrategyPublisher<PublisherOf<T, P>>) -> R,
    ) -> Option<R> {
        self.stream_publisher(|list_pat![mut streams, publish]| {
            streams
                .iter_mut()
                .next()
                .map(|(_, stream)| f(stream, publish))
        })
    }

    fn send_intents_changed(&mut self) {
        self.send_intents_notice(|mut firing| firing.fire(()));
    }
}
