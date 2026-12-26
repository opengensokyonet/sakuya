//! Dispatch the v1 alternatives from their own short loans.

use crate::protocol::{InitialKeysOf, ProtocolList, StreamResetsOf, VersionOf};
use crate::v1::connection_ids::PathLocalConnectionIdsOf;
use core::marker::PhantomData;
use nitori_driver::{
    capability::{Capability, Contribute, DispatchRun},
    need::{
        At, Cap, Defer, EachChild, Fire, Members, Mut, Pos, Ref, Requests, Scope, SequentialNeeds,
        Under, View,
    },
    nitori_hetero::{List, list_pat},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_hetero::sum::Alternative;
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_recovery_v1::factory::LendCongestion;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::{
        FrameRun, ack::AckFrame, connection_close::ConnectionCloseFrame, crypto::CryptoFrame,
        new_token::NewTokenFrame, path_challenge::PathChallengeFrame,
        path_response::PathResponseFrame,
    },
    header::LongHeaderVersion as _,
    role::Role,
};

use crate::{
    clock::InstantOf,
    connection_id::{
        NewConnectionId, local::RetiredByPeerViolationError,
        violation::NewConnectionIdViolationError,
    },
    dispatch::FrameReceivers,
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    kind::{self, ConnectionRequest, PathEntryKey, entry_key},
    part::BasePartIndex,
    share::{InitialLogicalPathKey, LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, EventsOf, SendParametersOf, Side, StreamSetFamilyOf,
        ack::AckError,
        close::roles_driver::CloseFromAnyNode,
        close_request::DatagramAcceptance,
        common_choices::CommonSide,
        component_events::{
            DestinationConnectionIdsChanged, HandshakeConfirmed, LocalConnectionIdsChanged,
            SendIntentsChanged,
        },
        confirmation::HandshakeNotice,
        connection_ids::{
            LocalConnectionIdIssuer, PathDestinationConnectionIdsOf,
            receive_driver::{receive_at_entry, retire_at_entry, retirement_pto},
            timer::ConnectionIdDeadlinesChanged,
        },
        dispatch::core_driver::{receive_crypto, receive_new_token, receive_peer_close},
        error::V1ConnectionErrorOf,
        events::{ConnectionEventSink, ConnectionEvents, ConnectionState},
        idle::IdleTimeout,
        keys::InitialKeySlot,
        packet_service::{Application, frame::ReceiveWith},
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
        spaces::driver::PacketNumbers,
        state_choices::StateMakerChoices,
        streams::{
            PlacementOf,
            access::{Access, InDriver},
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
    /// Report delivery once the link hands back packets covered by an earlier ACK.
    fn deliver_early<I: Pos>(loan: Self::Object<'_, I>);

    /// Process a decoded ACK using the capability's loans.
    fn receive<I: Pos>(
        loan: Self::Object<'_, I>,
        frame: &AckFrame,
        facts: &Facts<T, P>,
    ) -> Result<(), AckError>;
}

/// Borrow the acknowledged packet number space, preserving the facts
/// of the packet that returned the acknowledgment. Missing entries or
/// reservations without a sender have no journal to settle.
///
/// # Errors
///
/// Returns the target journal's ACK error without rewriting its ranges.
#[doc(hidden)]
pub fn receive_ack_on_path<T, P, Ack, I>(
    mut entries: Scope<'_, EachChild<PathEntryKey<P>, PacketNumbers, Cap<Ack>>, I>,
    target: &PathKey<P>,
    frame: &AckFrame,
    facts: &Facts<T, P>,
) -> Result<Option<()>, AckError>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    Ack: ReceiveAck<T, P>,
    I: Pos,
{
    let mut result = None;
    entries.with_key(entry_key::<P, _>(target), |mut paths| {
        paths.for_each_mut(|_, ack| {
            result = Some(Ack::receive::<<<I::Inner as Pos>::Inner as Pos>::Inner>(
                ack, frame, facts,
            ));
        });
    });
    result.transpose()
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
        P: ProtocolList
            + LogicalPathKeys
            + PartStarts<T, P>
            + ConnectionErrorsOf
            + StreamResetsOf
            + StreamSetPositions
            + 'static,
        VersionOf<P>: VersionProtection<<T as StateMakerChoices>::Crypto>,
        Own: 'static,
        Ack: ReceiveAck<T, P>,
        SendTypes<T, P>: HostSendStrategyTypes,
        StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
        EventsOf<T, P>: 'static,
        RecoveryFactoryOf<T, P>:
            for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
    ];
    acknowledgement => [EachChild<DatagramAcceptance, PathEntryKey<P>,
        EachChild<PathEntryKey<P>, PacketNumbers, Cap<Ack>>
    >];
    crypto_receiver => [Cap<ReceiveCryptoFrame<T, P>>];
    confirmation => [Under<DatagramAcceptance, Mut<HandshakeNotice>>];
    confirmation_changed => [At<DatagramAcceptance, Fire<HandshakeConfirmed>>];
    end_handshake => [Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>];
    connection_events => [Mut<ConnectionEventSink<EventsOf<T, P>>>];
    closing => [Cap<CloseFromAnyNode<T, P>>];
    side_state => [Mut<Own>];
    initial_keys => [Mut<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>];
    retirement_timing => [List![
        Ref<RecoveryThresholds>,
        Ref<RecoveryPeerLimits>,
        Under<DatagramAcceptance, Ref<IdleTimeout<InstantOf<T>>>>,
        Under<DatagramAcceptance, Ref<RecoveryRtt<RttOf<T, P>>>>,
    ]];
    destinations => [EachChild<DatagramAcceptance, PathEntryKey<P>, List![
        Under<PathEntryKey<P>, Mut<PathDestinationConnectionIdsOf<T>>>,
        Defer<ConnectionIdDeadlinesChanged>,
        Defer<DestinationConnectionIdsChanged>,
    ]>];
    issuers => [EachChild<DatagramAcceptance, PathEntryKey<P>, EachChild<
        PathEntryKey<P>,
        PathLocalConnectionIdsOf<T>,
        SequentialNeeds<List![
            List![
                Mut<PathLocalConnectionIdsOf<T>>,
                Under<DatagramAcceptance, Mut<LocalConnectionIdIssuer<<T as StateMakerChoices>::ConnectionIdIssuer>>>,
                Defer<ConnectionIdDeadlinesChanged>,
            ],
            Fire<LocalConnectionIdsChanged>,
        ]>,
    >>];
    validation => [Cap<ReceiveValidationFrame<T, P>>];
    stream_publisher => [List![
        Under<DatagramAcceptance, Mut<DriverStreamSetOf<T, P>>>,
        Under<DatagramAcceptance, Mut<SendStrategyPublisher<PublisherOf<T, P>>>>,
    ]];
    send_intents_notice => [At<DatagramAcceptance, Fire<SendIntentsChanged>>];
}

impl<'f, T, P, Ack>
    DispatchRun<
        FrameReceivers,
        FrameRun<&'f [u8]>,
        (&Facts<T, P>, bool),
        Result<(), ConnectionErrorOf<P>>,
    > for ReceiveFrames<T, P, <T::Side as Side>::Own, Ack>
where
    T: Choices<Clock: 'static>,
    P: ProtocolList
        + LogicalPathKeys
        + PartStarts<T, P>
        + StreamResetsOf
        + StreamSetPositions
        + ConnectionErrorsOf
        + 'static,
    VersionOf<P>: VersionProtection<<T as StateMakerChoices>::Crypto>,
    P::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, BasePartIndex>,
    <T::Side as Side>::Own: 'static,
    Ack: ReceiveAck<T, P>,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    EventsOf<T, P>: 'static,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    InDriver: Access<T, P, PlacementOf<T>>,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
{
    fn dispatch_run<I: Pos>(
        steps: View<'_, Self::Needs, I>,
        frame: FrameRun<&'f [u8]>,
        (facts, closing): (&Facts<T, P>, bool),
    ) -> Result<(), ConnectionErrorOf<P>> {
        dispatch_frame::<T, P, _>(
            &mut FrameLoan::<T, P, <T::Side as Side>::Own, Ack, I> { steps },
            &mut InDriver,
            frame,
            facts,
            closing,
        )
    }
}

impl<'f, T, P, Ack, A, D>
    ReceiveWith<
        Application<A, D>,
        FrameRun<&'f [u8]>,
        (&Facts<T, P>, bool),
        Result<(), ConnectionErrorOf<P>>,
    > for ReceiveFrames<T, P, <T::Side as Side>::Own, Ack>
where
    T: Choices<Clock: 'static>,
    P: ProtocolList
        + LogicalPathKeys
        + PartStarts<T, P>
        + StreamResetsOf
        + StreamSetPositions
        + ConnectionErrorsOf
        + 'static,
    VersionOf<P>: VersionProtection<<T as StateMakerChoices>::Crypto>,
    P::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, BasePartIndex>,
    <T::Side as Side>::Own: 'static,
    Ack: ReceiveAck<T, P>,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    EventsOf<T, P>: 'static,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    A: Access<T, P, PlacementOf<T>>,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
{
    fn receive_with<I: Pos>(
        steps: View<'_, Self::Needs, I>,
        application: &mut Application<A, D>,
        frame: FrameRun<&'f [u8]>,
        (facts, closing): (&Facts<T, P>, bool),
    ) -> Result<(), ConnectionErrorOf<P>> {
        dispatch_frame::<T, P, _>(
            &mut FrameLoan::<T, P, <T::Side as Side>::Own, Ack, I> { steps },
            application.streams_mut(),
            frame,
            facts,
            closing,
        )
    }
}

impl<T, P, Ack, I> V1FramePhases<T, P> for FrameLoan<'_, T, P, <T::Side as Side>::Own, Ack, I>
where
    T: Choices<Clock: 'static>,
    P: ProtocolList
        + LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions
        + 'static,
    VersionOf<P>: VersionProtection<<T as StateMakerChoices>::Crypto>,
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
        // RFC 10069 §2.3: plain acknowledgments name path zero even
        // if another path returned them. Ignore a retired path's ACK.
        self.acknowledgement(|entries| {
            receive_ack_on_path::<T, P, Ack, _>(entries, &P::initial_key(), frame, facts)
        })?;
        Ok(())
    }

    fn crypto(
        &mut self,
        frame: CryptoFrame<&[u8]>,
        facts: &Facts<T, P>,
    ) -> Result<(), V1ConnectionErrorOf<P>> {
        // The version is known from the frame even when the reader still
        // needs more bytes or the CRYPTO stream has a gap (RFC 9369 §4.1).
        if <T::Side as CommonSide>::ROLE == Role::Client
            && facts.level() == EncryptionLevel::Initial
        {
            self.initial_keys(|keys| keys.on_server_initial_crypto::<T::Crypto, VersionOf<P>>());
        }
        self.crypto_receiver(|mut crypto| receive_crypto::<T, P>(&mut crypto, frame, facts))
    }

    fn handshake_done(&mut self, at: InstantOf<T>) {
        if !self.confirmation(|mut notices| {
            notices
                .iter_mut()
                .next()
                .is_some_and(|(_, notice)| notice.take())
        }) {
            return;
        }
        self.confirmation_changed(|mut firing| firing.fire(()));
        self.connection_events(|sink| {
            if let Some(events) = sink.active::<InstantOf<T>>() {
                events.connection_state(at, ConnectionState::HandshakeConfirmed);
            }
        });
        self.end_handshake(|requests| {
            requests.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::EndHandshake(crate::kind::CORE_REQUEST_SEAL),
            ));
        });
    }

    fn peer_close(&mut self, frame: ConnectionCloseFrame<&[u8]>) {
        self.closing(|mut closing| receive_peer_close::<T, P>(&mut closing, frame));
    }

    fn new_token(&mut self, frame: NewTokenFrame<&[u8]>) {
        let version = self.initial_keys(|keys| keys.active_version().version());
        self.side_state(|own| receive_new_token::<T>(own, frame, version));
    }

    fn new_id(&mut self, issued: NewConnectionId) -> Result<(), NewConnectionIdViolationError> {
        // RFC 10069 §4.4: a plain frame always names path zero. Once
        // that entry has been retired a late frame cannot recreate it.
        self.destinations(|entries| {
            receive_at_entry::<T, P, _>(entries, &P::initial_key(), issued)
        })?;
        Ok(())
    }

    fn retire_id(
        &mut self,
        sequence: u64,
        packet: &Facts<T, P>,
    ) -> Result<(), RetiredByPeerViolationError> {
        // Once path zero is abandoned its send side ends, and frames for its
        // IDs are ignored (RFC 10069 §4): no retirement reissues an ID. So
        // are those later in the packet that abandoned it, before its send
        // side ends. A connection without multipath always keeps it.
        let send_side_ended = self.destinations(|mut entries| {
            entries
                .with_key(
                    entry_key::<P, _>(&P::initial_key()),
                    |list_pat![sides, _, _]| {
                        sides
                            .iter()
                            .next()
                            .is_none_or(|(_, ids)| ids.ends_after_loan())
                    },
                )
                .unwrap_or(false)
        });
        if send_side_ended {
            return Ok(());
        }
        let Some(pto) = self.retirement_timing(|list_pat![thresholds, peer, idle, rtts]| {
            use sakuya_recovery_v1::rtt::RttEstimator as _;
            let (_, idle) = idle.iter().next()?;
            Some(retirement_pto(
                thresholds,
                peer,
                idle,
                rtts.iter().map(|(_, rtt)| rtt.0.estimate()),
            ))
        }) else {
            // Closing links dispatch only CONNECTION_CLOSE.
            return Ok(());
        };
        // RETIRE_CONNECTION_ID likewise applies only to path zero (§4.5).
        self.issuers(|entries| {
            retire_at_entry::<T, P, _>(entries, &P::initial_key(), sequence, packet, pto)
        })?;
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
        self.stream_publisher(|list_pat![mut streams, mut publishers]| {
            let (_, stream) = streams.iter_mut().next()?;
            let (_, publisher) = publishers.iter_mut().next()?;
            Some(f(stream, publisher))
        })
    }

    fn send_intents_changed(&mut self) {
        self.send_intents_notice(|mut firing| firing.fire(()));
    }
}
