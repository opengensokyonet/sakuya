//! Declare and consume a complete receive batch for the native v1 part.

use crate::{
    kind::PathEntryKey,
    part::BasePartIndex,
    v1::{
        close::LocalCloseCause,
        common_choices::CommonSide,
        error::{ConnectionError, V1ConnectionErrorOf},
        path_availability::{
            NoViablePathContext, NoViablePathDecision, PathLossReason,
            driver::{
                PathAvailabilityOf, RemainingPaths, observe_remaining, path_pto, wait_for_path,
            },
        },
        pto::driver::RecoveryThresholds,
        receive::v1_error,
        recovery::{PmtuOf, RttOf, driver::RecoveryRtt, pmtu_driver::RecoveryPmtu},
    },
};
use core::marker::PhantomData;
use nitori_hetero::sum::Alternative;
use sakuya_stream_v1::connection::CloseReason;
use std::sync::Arc;

use crate::protocol::{InitialKeysOf, OneRttKeyOf, ProtocolList, StreamResetsOf, VersionOf};
use nitori_driver::{
    capability::Capability,
    id::Numbered,
    need::{
        At, Cap, Clock, Defer, EachChild, EmptyPos, Fire, Members, Mut, OwnKey, Pos, Ref, Requests,
        SequentialNeeds, Under, View, WakerOf,
    },
    nitori_hetero::{List, list, list_pat},
    request::NodeRequest,
};
use nitori_driver_timer::TimerTable;
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_recovery_v1::{
    factory::LendCongestion, packet_number_space::PacketNumberSpaceKind,
    send_journals::SentPacketState,
};
use sakuya_wire::parts::Lookup;
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    transport_parameters::disable_active_migration::DisableActiveMigration,
};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    dispatch::FrameFieldsErrors,
    error::ConnectionErrorsOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf, SummaryFeedback},
    kind::{self, ConnectionPriority},
    role::{ActiveLinkPath, derive_link_path_role, driver::LinkPathExpiry},
    share::{InitialLogicalPathKey, LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, EventsOf, MakerChoices, Part, Side,
        advancing::cancel_driver::HandshakeCancellation,
        aead_usage::AeadUsage,
        amplification::AntiAmplification,
        close::CloseReasonRecord,
        close::roles_driver::{CloseDisposition as _, CloseFromAnyNode},
        close_packet::ClosePacket,
        close_request::DatagramAcceptance,
        component_events::{
            AckPendingChanged, AmplificationCreditChanged, ClosePacketChanged, CryptoOutputChanged,
            DestinationConnectionIdsChanged, KeysDiscarded, KeysInstalled, RetryReceived,
            level::Initial,
        },
        connection_ids::{
            InitialDestinationConnectionIds, LocalConnectionIdUsedByPeer,
            LocalHandshakeConnectionId, PathDestinationConnectionIdsOf, PeerHandshakeConnectionId,
            reset_token_driver::PathResetSignal,
        },
        crypto::send::CryptoSender,
        driver_declarations::{
            DisableActiveMigrationIndex, DispatchFeedbackCapability, DispatchFrameCapability,
            V1ReceiveMigration,
        },
        events::ConnectionEventSink,
        idle::{IdleTimeout, driver::IdleDeadlineChanged},
        input::{
            LogicalPathInput,
            driver::{
                PathInput, ReceivePathPhases, ReceiveRetryPhases, RetrySideState,
                ValidateUnprotected, count_closing_arrival, count_received_on_link, install_retry,
                receive_can_validate_link,
                receiving::{
                    CandidateRequestOutcome,
                    recovery::{ReceiveEarlyRetirement, ReceiveRetryRecovery},
                },
                report_retry, stop_receive_input, take_retry_records, validate_received_link,
            },
        },
        key_phase::KeyPhaseNumbers,
        keys::{
            HandshakeKeys, InitialKeySlot, OneRttKeys, OneRttProtection, PacketProtectionBackend,
            RetireEarlyKeys, timer::OneRttGenerationChanged,
        },
        link::{LinkClone, LinkFacts},
        migration::{
            MigrationPolicy,
            rules::{
                ConnectionMigrationOf, LinkPathMigrationOf, PathValidationClose,
                native::{
                    AdmitLinkPath, ApplyValidation as _, MigrationPath, RequestLinkPath,
                    apply_ordered_packet, apply_validation_at, request_link_path,
                },
            },
        },
        new_token::NewTokenIssuance,
        parameters::{LocalTransportParameters, PartSlots},
        path_validation::{PathValidationOf, PathValidationOutcome},
        recovery::{
            CongestionPartOf, OthersOf, RecoveryFactoryOf, timeout_driver::RecoveryPeerLimits,
        },
        send::PendingProbePings,
        send_planning::core_driver::SendKeysChanged,
        sending::LinkPathSendingLimits,
        spaces::{
            ack_driver::PathAckObligationsOf,
            driver::PacketNumbers,
            receive_journals_driver::{AckRangeLimit, PathReceiveJournals},
            send_journals_driver::PathSendJournalsOf,
        },
        state_choices::{CryptoSendBufferOf, MigrationPolicyOf, StateMakerChoices, StateSide},
    },
};

/// Reborrows every phase of a v1 receiving batch at a logical path.
#[doc(hidden)]
#[allow(
    clippy::type_complexity,
    reason = "the marker names the components and choices of the declared loan"
)]
pub struct V1ReceiveCapability<T, P, Own, Tokens, Early, Frames, Feedback>(
    PhantomData<fn() -> (T, P, Own, Tokens, Early, Frames, Feedback)>,
);

/// The lent short-loan state for one v1 receiving batch.
#[doc(hidden)]
#[allow(
    clippy::type_complexity,
    reason = "the loan retains the complete receive-batch phase sequence"
)]
pub struct DeclaredReceive<'t, I: Pos, T, P, Own, Tokens, Early, Frames, Feedback>
where
    T: Choices<Clock: 'static>,
    T::Side: Side<Own = Own>
        + StateSide<
            NewTokens = Tokens,
            OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>, VersionOf<P>> = Early,
        >,
    P: ProtocolList
        + LogicalPathKeys
        + PartStarts<T, P>
        + FrameFieldsErrors<P>
        + ConnectionErrorsOf
        + FeedbackSummariesOf
        + StreamResetsOf
        + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    FeedbackSummaryOf<T, P>: 'static,
    EventsOf<T, P>: 'static,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
    Own: 'static,
    Tokens: 'static,
    Early: RetireEarlyKeys<InstantOf<T>> + 'static,
    Frames: DispatchFrameCapability<T, P>,
    Feedback: DispatchFeedbackCapability<T, P>,
{
    // record_opened and apply_processed run in the same loan. Keep the
    // extra ordering fact here so PacketOutcome still reports the maximum
    // across all packets, including probes.
    pub(super) reordered_move: bool,
    steps: View<
        't,
        <V1ReceiveCapability<T, P, Own, Tokens, Early, Frames, Feedback> as Capability>::Needs,
        I,
    >,
}

crate::v1::input::driver::__v1_branch_tree! {
    cap [V1ReceiveCapability<T, P, Own, Tokens, Early, Frames, Feedback>] [T, P, Own, Tokens, Early, Frames, Feedback];
    loan [pub(super)] DeclaredReceive [T, P, Own, Tokens, Early, Frames, Feedback] {
        reordered_move: false,
    };
    where [
        T: Choices<Clock: 'static>,
        T::Side: Side<Own = Own>
            + StateSide<
                NewTokens = Tokens,
                OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>, VersionOf<P>> = Early,
            >,
        P: ProtocolList
            + LogicalPathKeys
            + PartStarts<T, P>
            + FrameFieldsErrors<P>
            + ConnectionErrorsOf
            + FeedbackSummariesOf
            + StreamResetsOf
            + 'static,
        VersionOf<P>: VersionProtection<T::Crypto>,
        OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
        FeedbackSummaryOf<T, P>: 'static,
        EventsOf<T, P>: 'static,
        RecoveryFactoryOf<T, P>:
            for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
        Own: 'static,
        Tokens: 'static,
        Early: RetireEarlyKeys<InstantOf<T>> + 'static,
        Frames: DispatchFrameCapability<T, P>,
        Feedback: DispatchFeedbackCapability<T, P>,
    ];
    branches {
        reset => [Ref<PathResetSignal<<T as StateMakerChoices>::ResetTokenRegistry>>];
        reset_roles => [SequentialNeeds<List![
            List![
                Under<DatagramAcceptance, Ref<HandshakeCancellation>>,
                Under<DatagramAcceptance, Ref<LinkPathSendingLimits>>,
            ],
            EachChild<DatagramAcceptance, PathEntryKey<P>, SequentialNeeds<List![
                Under<PathEntryKey<P>, Ref<ActiveLinkPath<LinkIdOf<T>>>>,
                EachChild<PathEntryKey<P>, PacketNumbers, EachChild<PacketNumbers, PendingProbePings, OwnKey<LinkIdOf<T>>>>,
            ]>>,
        ]>];
        roles => [List![
            Under<DatagramAcceptance, Ref<HandshakeCancellation>>,
            Under<DatagramAcceptance, Ref<LinkPathSendingLimits>>,
            Under<PathEntryKey<P>, Ref<ActiveLinkPath<LinkIdOf<T>>>>,
            Under<PacketNumbers, List![
                OwnKey<LinkIdOf<T>>,
                Ref<LinkPathExpiry<InstantOf<T>>>,
                Under<PendingProbePings, Ref<RecoveryRtt<RttOf<T, P>>>>,
            ]>,
        ]];
        queue => [Mut<LogicalPathInput<<T as ConnectionChoices>::Link, <T as MakerChoices>::Receiver, VersionOf<P>>>];
        poll_fields => [List![
            Mut<LogicalPathInput<<T as ConnectionChoices>::Link, <T as MakerChoices>::Receiver, VersionOf<P>>>,
            Ref<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
            Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>,
            Ref<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>, VersionOf<P>, OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>>>,
            Ref<Early>, Mut<ConnectionEventSink<EventsOf<T, P>>>,
        ]];
        claim_fields => [List![
            Mut<LogicalPathInput<<T as ConnectionChoices>::Link, <T as MakerChoices>::Receiver, VersionOf<P>>>,
            Ref<PeerHandshakeConnectionId>,
            Ref<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>, VersionOf<P>, OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>>>,
        ]];
        judge_fields => [List![
            Mut<LogicalPathInput<<T as ConnectionChoices>::Link, <T as MakerChoices>::Receiver, VersionOf<P>>>,
            Ref<PeerHandshakeConnectionId>,
            Ref<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>, VersionOf<P>, OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>>>,
            Under<DatagramAcceptance, Ref<HandshakeCancellation>>,
            Under<PacketNumbers, List![OwnKey<LinkIdOf<T>>, Ref<PendingProbePings>]>,
        ]];
        closing => [Cap<CloseFromAnyNode<T, P>>];
        read_reason => [Ref<CloseReasonRecord<CloseCauseOf<T, P>>>];
        events => [Mut<ConnectionEventSink<EventsOf<T, P>>>];
        now => [Clock<<T as ConnectionChoices>::Clock>];
        idle => [Under<DatagramAcceptance, Mut<IdleTimeout<InstantOf<T>>>>];
        bit_state=>[Ref<QuicBitState<P>>];
        path_key_read => [nitori_driver::need::At<PathEntryKey<P>, OwnKey<PathKey<P>>>];
        open_packet => [List![
            Ref<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
            Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>,
            Ref<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>, VersionOf<P>, OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>>>,
            Ref<Early>, Ref<PathReceiveJournals<InstantOf<T>>>,
            Ref<KeyPhaseNumbers>, Ref<PeerHandshakeConnectionId>, Mut<AeadUsage>,
        ]];
        journals => [SequentialNeeds<List![
            Ref<PathReceiveJournals<InstantOf<T>>>,
            Mut<KeyPhaseNumbers>,
            List![
                Mut<PathReceiveJournals<InstantOf<T>>>,
                Under<DatagramAcceptance, Ref<AckRangeLimit>>,
                Mut<PathAckObligationsOf<T>>,
                Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
                WakerOf<PathAckObligationsOf<T>>,
            ],
        ]>];
        retire_early => [Cap<ReceiveEarlyRetirement<T, P, Early>>];
        learn_peer => [List![
            Mut<PeerHandshakeConnectionId>, Under<PathEntryKey<P>, Mut<PathDestinationConnectionIdsOf<T>>>,
        ]];
        destinations_changed => [Defer<DestinationConnectionIdsChanged>];
        address_arrival => [EachChild<PacketNumbers, PendingProbePings, Mut<LinkPathMigrationOf<T>>>];
        current_address => [Under<PathEntryKey<P>, Mut<ConnectionMigrationOf<T>>>];
        old_address => [List![
            Under<PathEntryKey<P>, List![
                Mut<ConnectionMigrationOf<T>>,
                Ref<ActiveLinkPath<LinkIdOf<T>>>,
            ]>,
            Under<PacketNumbers, List![
                OwnKey<LinkIdOf<T>>, Ref<LinkPathMigrationOf<T>>,
            ]>,
        ]];
        receive_generation => [List![
            Mut<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>, VersionOf<P>, OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>>>,
            Ref<RecoveryPeerLimits>,
        ]];
        generation_changed => [At<DatagramAcceptance, Fire<OneRttGenerationChanged>>];
        generation_events => [List![Mut<AeadUsage>, Mut<ConnectionEventSink<EventsOf<T, P>>>]];
        frames => [Cap<Frames>];
        ack_changed => [Defer<AckPendingChanged>];
        idle_changed => [At<DatagramAcceptance, Defer<IdleDeadlineChanged>>];
        discard_initial => [List![
            Mut<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
            Under<DatagramAcceptance, Mut<CryptoSender<CryptoSendBufferOf<T>>>>,
            Mut<ConnectionEventSink<EventsOf<T, P>>>,
        ]];
        initial_discarded => [At<DatagramAcceptance, Fire<KeysDiscarded<Initial>>>];
        crypto_output_changed => [At<DatagramAcceptance, Fire<CryptoOutputChanged>>];
        link_account => [EachChild<
            DatagramAcceptance, LinkClone<<T as ConnectionChoices>::Link>,
            SequentialNeeds<List![
                List![Mut<AntiAmplification>, Ref<LinkFacts>],
                List![Mut<AntiAmplification>, Mut<LinkFacts>],
                Fire<AmplificationCreditChanged>,
            ]>,
        >];
        initial_keys => [Mut<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>];
        closing_datagram => [SequentialNeeds<List![
            List![
                Under<DatagramAcceptance, Ref<HandshakeCancellation>>,
                Under<DatagramAcceptance, Ref<LinkPathSendingLimits>>,
                Under<PathEntryKey<P>, Ref<ActiveLinkPath<LinkIdOf<T>>>>,
            ],
            EachChild<PacketNumbers, PendingProbePings,
                SequentialNeeds<List![
                    Mut<ClosePacket>,
                    Fire<ClosePacketChanged>,
                ]>,
            >,
        ]>];
        migration => [Cap<V1ReceiveMigration<T, P, Tokens>>];
        admission => [List![
            nitori_driver::need::At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
            Under<PathEntryKey<P>, List![
                Ref<PathDestinationConnectionIdsOf<T>>,
                Mut<ConnectionMigrationOf<T>>,
                Ref<ActiveLinkPath<LinkIdOf<T>>>,
            ]>,
            Under<DatagramAcceptance, Ref<LocalTransportParameters<Part>>>,
            Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
            Requests<NodeRequest<kind::Connection<T, P>, kind::LogicalPath<T, P>>>,
            Under<DatagramAcceptance, Ref<HandshakeCancellation>>,
            Under<DatagramAcceptance, Ref<LinkPathSendingLimits>>,
            Under<PacketNumbers, List![
                OwnKey<LinkIdOf<T>>,
                Ref<LinkPathExpiry<InstantOf<T>>>,
                Ref<LinkPathMigrationOf<T>>,
                Ref<LocalConnectionIdUsedByPeer>,
                Under<PendingProbePings, Ref<RecoveryRtt<RttOf<T, P>>>>,
            ]>,
            Under<DatagramAcceptance, List![OwnKey<LinkIdOf<T>>, Ref<LinkFacts>]>,
            Ref<LocalHandshakeConnectionId>,
        ]];
        validate_unprotected_fields => [List![
            Under<DatagramAcceptance, Ref<InitialDestinationConnectionIds>>, Ref<PeerHandshakeConnectionId>,
            Under<DatagramAcceptance, Ref<PacketProtectionBackend<<T as StateMakerChoices>::Crypto>>>,
            Ref<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
        ]];
        retry_journals => [List![nitori_driver::need::At<PathEntryKey<P>, OwnKey<PathKey<P>>>, Mut<PathSendJournalsOf<T, P>>]];
        retry_feedback => [Cap<Feedback>];
        retry_decision => [Mut<Own>];
        retry_install => [List![
            Under<DatagramAcceptance, Ref<PacketProtectionBackend<<T as StateMakerChoices>::Crypto>>>,
            Mut<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
            Under<DatagramAcceptance, Mut<InitialDestinationConnectionIds>>, Under<PathEntryKey<P>, Mut<PathDestinationConnectionIdsOf<T>>>,
        ]];
        retry_recovery => [Cap<ReceiveRetryRecovery<T, P>>];
        initial_installed => [At<DatagramAcceptance, Fire<KeysInstalled<Initial>>>];
        announce_retry => [At<DatagramAcceptance, Fire<RetryReceived>>];
        send_keys_changed => [At<DatagramAcceptance, Fire<SendKeysChanged>>];
        validation_paths => [SequentialNeeds<List![
            List![
                Under<DatagramAcceptance, Ref<HandshakeCancellation>>,
                Under<DatagramAcceptance, Ref<LinkPathSendingLimits>>,
            ],
            EachChild<DatagramAcceptance, PathEntryKey<P>, SequentialNeeds<List![
                Under<PathEntryKey<P>, Ref<ActiveLinkPath<LinkIdOf<T>>>>,
                EachChild<PathEntryKey<P>, PacketNumbers, EachChild<PacketNumbers, PendingProbePings,
                    List![
                        Ref<PathEntryKey<P>>, OwnKey<LinkIdOf<T>>, Ref<LinkPathExpiry<InstantOf<T>>>,
                        Under<PendingProbePings, Ref<PathValidationOf<T>>>,
                        Under<PendingProbePings, List![
                            Ref<RecoveryRtt<RttOf<T, P>>>, Ref<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
                        ]>,
                    ]
                >>,
                List![
                    Under<PathEntryKey<P>, Ref<ConnectionMigrationOf<T>>>,
                    Ref<RecoveryThresholds>,
                    Ref<RecoveryPeerLimits>,
                ],
            ]>>,
        ]>];
        minimum_failure => [List![
            Under<DatagramAcceptance, List![OwnKey<LinkIdOf<T>>, Ref<LinkClone<<T as ConnectionChoices>::Link>>]>,
            Ref<RecoveryThresholds>, Ref<RecoveryPeerLimits>,
            Under<DatagramAcceptance, List![
                Mut<PathAvailabilityOf<T, P>>, WakerOf<PathAvailabilityOf<T, P>>,
            ]>,
            Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
            Clock<<T as ConnectionChoices>::Clock>,
            Requests<NodeRequest<kind::Connection<T, P>, kind::LogicalPath<T, P>>>,
        ]];
    }
}

// The link scopes in this capability bind to LogicalPath's LinkPath
// store, whose key is LinkIdOf<T>.
pub(super) fn receive_link_key<T: 'static, K: 'static>(over: &T) -> &K {
    (over as &dyn core::any::Any)
        .downcast_ref()
        .expect("the link-path scope uses link identifiers")
}

impl<I: Pos, T, P, Own, Tokens, Early, Frames, Feedback> ReceiveRetryPhases<T, P>
    for DeclaredReceive<'_, I, T, P, Own, Tokens, Early, Frames, Feedback>
where
    T: Choices<Clock: 'static>,
    T::Side: Side<Own = Own>
        + StateSide<
            NewTokens = Tokens,
            OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>, VersionOf<P>> = Early,
        >,
    P: ProtocolList
        + LogicalPathKeys
        + PartStarts<T, P>
        + FrameFieldsErrors<P>
        + ConnectionErrorsOf
        + FeedbackSummariesOf
        + StreamResetsOf
        + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    FeedbackSummaryOf<T, P>: 'static,
    EventsOf<T, P>: crate::v1::events::PacketEvents<InstantOf<T>, P> + 'static,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
    Own: 'static,
    Tokens: 'static,
    Early: RetireEarlyKeys<InstantOf<T>> + 'static,
    Frames: DispatchFrameCapability<T, P>,
    Feedback: DispatchFeedbackCapability<T, P>,
{
    fn validate_unprotected<R>(
        &mut self,
        read: impl FnOnce(View<'_, ValidateUnprotected<T, P>, EmptyPos>) -> R,
    ) -> Option<R> {
        self.validate_unprotected_fields(|list_pat![ids, peer, backends, initial]| {
            let (_, ids) = ids.iter().next()?;
            let (_, backend) = backends.iter().next()?;
            Some(read(list![*ids, peer, *backend, initial]))
        })
    }

    fn return_retry_frames(
        &mut self,
        over: &LinkIdOf<T>,
        at: InstantOf<T>,
    ) -> Option<core::time::Duration> {
        let mut initial = None;
        for space in PacketNumberSpaceKind::ALL {
            let records = self
                .retry_journals(|fields| take_retry_records::<T, P, EmptyPos>(fields, over, space));
            for record in records {
                if space == PacketNumberSpaceKind::Initial
                    && let SentPacketState::Sent(sent) = record.state
                {
                    initial = Some(initial.map_or(sent, |first: InstantOf<T>| first.min(sent)));
                }
                if !record.content_handed_back {
                    for summary in &record.summaries {
                        self.retry_feedback(|mut feedback| {
                            Feedback::dispatch_feedback(
                                &mut feedback,
                                SummaryFeedback::Lost(summary).into_run(),
                                (at, space),
                            );
                        });
                    }
                }
            }
        }
        initial.filter(|sent| *sent < at).map(|sent| at - sent)
    }

    fn retry_state<R>(&mut self, decide: impl FnOnce(&mut RetrySideState<T>) -> R) -> R {
        self.retry_decision(decide)
    }

    fn report_retry(&mut self, at: InstantOf<T>, packet: &[u8]) {
        // A Retry has no packet number, but accepting it restarts the
        // idle timer just like processing a numbered packet (RFC 9000 §10.1).
        let rearm = self.idle(|mut timeouts| {
            timeouts
                .iter_mut()
                .next()
                .is_some_and(|(_, idle)| idle.packet_processed(at))
        });
        if rearm {
            self.idle_changed(|firing| firing.defer());
        }
        self.events(|sink| report_retry::<T, P>(sink, at, packet));
    }

    fn install_retry(&mut self, source: ConnectionId) {
        self.retry_install(|list_pat![backends, keys, mut ids, mut sides]| {
            // Validation and installation share the same receive batch.
            let (_, ids) = ids
                .iter_mut()
                .next()
                .expect("Retry was accepted during the handshake");
            let (_, backend) = backends
                .iter()
                .next()
                .expect("the handshake has an open parent");
            install_retry::<T, P, EmptyPos>(
                list![*backend, keys, &mut **ids],
                sides.iter_mut().next().map(|(_, ids)| &mut **ids),
                source,
            );
        });
    }

    fn restart_link_recovery(
        &mut self,
        over: &LinkIdOf<T>,
        initial_rtt: Option<core::time::Duration>,
    ) {
        self.retry_recovery(|restart| restart(over, initial_rtt));
    }

    fn retry_initial_keys_installed(&mut self) {
        // The receive call holds its live path for the entire Retry batch.
        self.initial_installed(|mut firing| firing.fire(()));
    }

    fn retry_destination_ids_changed(&mut self) {
        // The receive call holds its live path for the entire Retry batch.
        self.destinations_changed(|firing| firing.defer());
    }

    fn retry_received(&mut self) {
        // The receive call holds its live path for the entire Retry batch.
        self.announce_retry(|mut firing| firing.fire(()));
    }

    fn retry_send_keys_changed(&mut self) {
        // The receive call holds its live path for the entire Retry batch.
        self.send_keys_changed(|mut firing| firing.fire(()));
    }
}

impl<I: Pos, T, P, Own, Tokens, Early, Frames, Feedback> ReceivePathPhases<T, P>
    for DeclaredReceive<'_, I, T, P, Own, Tokens, Early, Frames, Feedback>
where
    T: Choices<Clock: 'static>,
    T::Side: Side<Own = Own>
        + StateSide<
            NewTokens = Tokens,
            OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>, VersionOf<P>> = Early,
        >,
    P: ProtocolList
        + LogicalPathKeys
        + PartStarts<T, P>
        + FrameFieldsErrors<P>
        + ConnectionErrorsOf
        + FeedbackSummariesOf
        + StreamResetsOf
        + 'static,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, BasePartIndex>,
    VersionOf<P>: VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    FeedbackSummaryOf<T, P>: 'static,
    EventsOf<T, P>: crate::v1::events::PacketEvents<InstantOf<T>, P> + 'static,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
    MigrationPolicyOf<T>: MigrationPolicy<
            <<T as ConnectionChoices>::Link as sakuya_link::Link>::Local,
            <<T as ConnectionChoices>::Link as sakuya_link::Link>::Peer,
            InstantOf<T>,
        >,
    PartSlots<Part>: Lookup<Option<DisableActiveMigration>, DisableActiveMigrationIndex>,
    Own: 'static,
    Tokens: Numbered + NewTokenIssuance<<T::Link as sakuya_link::Link>::Peer> + 'static,
    Early: RetireEarlyKeys<InstantOf<T>> + 'static,
    Frames: DispatchFrameCapability<T, P>,
    Feedback: DispatchFeedbackCapability<T, P>,
{
    fn receive_now(&mut self) -> InstantOf<T> {
        self.now(|clock| clock.now())
    }

    fn receive_queue<R>(&mut self, use_queue: impl FnOnce(&mut PathInput<T, P>) -> R) -> R {
        self.queue(use_queue)
    }

    fn count_arrival(&mut self, over: &LinkIdOf<T>, size: usize) -> bool {
        self.link_account(|mut entries| {
            entries
                .with_key(receive_link_key(over), |steps| {
                    let (changed, steps) = steps.next(|list_pat![credit, facts]| {
                        count_received_on_link(credit, facts, size)
                    });
                    if changed {
                        steps.skip().next(|mut firing| firing.fire(()));
                    }
                })
                .is_some()
        })
    }

    fn apply_processed(
        &mut self,
        over: &LinkIdOf<T>,
        destination: ConnectionId,
        may_move_peer: bool,
        at: InstantOf<T>,
    ) -> bool {
        let reordered_move = core::mem::take(&mut self.reordered_move);
        self.migration(|mut fields| {
            apply_ordered_packet::<T, P>(
                &mut fields,
                over,
                destination,
                may_move_peer,
                reordered_move,
                at,
            )
        })
    }

    fn apply_validation(&mut self, at: InstantOf<T>) -> Result<bool, PathValidationClose> {
        let failure =
            match self.migration(|mut fields| apply_validation_at::<T, P>(&mut fields, at)) {
                Ok(settle) => return Ok(settle),
                Err(failure) => failure,
            };
        if failure.reason == PathValidationClose::Silently {
            return Err(failure.reason);
        }
        let over = failure.over;
        let path = self.path_key_read(|key| key);
        let additional = path != <P as InitialLogicalPathKey>::initial_key();
        let closing = self.read_reason(|reason| reason.is_written());
        if additional && failure.address {
            // The part abandoning this path knows its error code. Let it
            // ask the policy while the failed link and its RTT are still
            // there, before any request to remove the link.
            if !closing {
                self.migration(|mut fields| {
                    fields.additional_path_failed(&over, PathValidationOutcome::AddressFailed);
                });
            }
            if self.read_reason(|reason| reason.is_written()) {
                self.queue(stop_receive_input::<T, _>);
            } else {
                self.minimum_failure(|list_pat![_, _, _, _, _, _, requests]| {
                    requests.push(NodeRequest::new(
                        kind::LogicalPath::<T, P>::at(path),
                        kind::LogicalPathRequest::EndLinkPath(over),
                    ));
                });
            }
            return Ok(true);
        }
        let failed_link = over.clone();
        let mut rtt = None;
        let mut remaining = RemainingPaths::<T, P>::new();
        self.validation_paths(|steps| {
            let ((open_alive, before_draining_alive), paths) =
                steps.next(|list_pat![open, sending]| (!open.is_empty(), !sending.is_empty()));
            paths.next(|paths| {
                observe_remaining::<T, P, _>(
                    paths,
                    open_alive,
                    before_draining_alive,
                    &mut remaining,
                    |walked| {
                        let failed = *walked.path == path && *walked.link == over;
                        if failed {
                            rtt = walked.rtt;
                        }
                        failed
                    },
                );
            });
        });
        // Keep the failed link available to send a close if the policy
        // declines to wait. Otherwise remove it before polling more input.
        let decision = self.minimum_failure(
            |list_pat![
                entries,
                thresholds,
                peer,
                mut availability,
                timers,
                clock,
                requests
            ]| {
                let other_active = entries
                    .iter()
                    .any(|(_, list_pat![link, transport])| remaining.usable_on(link, &transport.0));
                if !other_active
                    && !closing
                    && let Some((_, list_pat![state, waker])) = availability.iter_mut().next()
                {
                    let pto = rtt.map(|rtt| path_pto(thresholds, peer, rtt));
                    let now = clock.now();
                    match wait_for_path::<T, P>(
                        state,
                        NoViablePathContext {
                            role: <T::Side as CommonSide>::ROLE,
                            reason: PathLossReason::BelowMinimum,
                            now,
                            path: &path,
                            link: Some(&over),
                            rtt,
                            pto,
                            remaining_link_paths: remaining
                                .link_paths(now, |at, by| clock.checked_add(at, by)),
                        },
                        || {
                            LocalCloseCause::Connection(v1_error::<P, BasePartIndex>(
                                ConnectionError::NoViablePath,
                            ))
                        },
                        |deadline| {
                            timers.set(deadline, waker, ConnectionPriority::Timer);
                        },
                    ) {
                        NoViablePathDecision::WaitUntil(_) => {}
                        close => return Err(close),
                    }
                }
                requests.push(NodeRequest::new(
                    kind::LogicalPath::<T, P>::at(path),
                    kind::LogicalPathRequest::EndLinkPath(over),
                ));
                Ok(true)
            },
        );
        match decision {
            Ok(settle) => {
                // A logical path other than the initial one is not the
                // connection: with its link path ended, it is left to
                // whatever follows the failure to take the path away.
                if additional && !closing {
                    self.migration(|mut fields| {
                        fields.additional_path_failed(
                            &failed_link,
                            PathValidationOutcome::MinimumUnsupported,
                        );
                    });
                }
                Ok(settle)
            }
            // The connection ends at once without NO_VIABLE_PATH; the
            // reason still records it.
            Err(NoViablePathDecision::CloseSilently) => {
                self.closing(|mut closing| {
                    let cause = LocalCloseCause::Connection(v1_error::<P, BasePartIndex>(
                        ConnectionError::NoViablePath,
                    ));
                    if closing.write_reason(CloseReason::Local(Arc::new(cause))) {
                        closing.notify_close();
                    }
                    closing.end_connection();
                });
                self.queue(stop_receive_input::<T, _>);
                Ok(true)
            }
            Err(_) => Err(PathValidationClose::NoViablePath),
        }
    }

    fn quic_bit_reception(&mut self) -> sakuya_wire_v1::header::QuicBitReception {
        self.bit_state(|s| crate::protocol::QuicBitSpec::reception(&s.0))
    }
    fn request_link_path(
        &mut self,
        arrival: &sakuya_link::ArrivalFacts<<T as ConnectionChoices>::Link>,
        destination: ConnectionId,
        at: InstantOf<T>,
    ) -> CandidateRequestOutcome {
        if self.bit_state(|s| s.check_arrival(arrival)).is_err() {
            return CandidateRequestOutcome::Refused;
        }
        self.admission(
            |list_pat![
                path,
                mut sides,
                parameters,
                root_requests,
                path_requests,
                open,
                sending,
                links,
                entries,
                local
            ]| {
                // An abandoned path takes no new link paths (RFC 10069 §3.4).
                let Some((_, list_pat![_, migration, active])) = sides.iter_mut().next() else {
                    return CandidateRequestOutcome::Abandoned;
                };
                let Some((_, parameters)) = parameters.iter().next() else {
                    return CandidateRequestOutcome::Refused;
                };
                let open_alive = !open.is_empty();
                let before_draining_alive = !sending.is_empty();
                let active_link = active.link().cloned();
                let paths = links
                    .iter()
                    .map(
                        |(_, list_pat![link, expiry, migration, used, recovery])| MigrationPath {
                            link,
                            role: derive_link_path_role(
                                link,
                                active_link.as_ref(),
                                true,
                                !recovery.is_empty(),
                                expiry.is_settling(),
                                open_alive,
                                before_draining_alive,
                            ),
                            migration,
                            used,
                            entry: entries.iter().find_map(|(_, list_pat![key, entry])| {
                                (key == link).then_some(*entry)
                            }),
                        },
                    )
                    .collect();
                let requested = request_link_path::<T, P, DisableActiveMigrationIndex>(
                    RequestLinkPath {
                        admission: AdmitLinkPath {
                            paths,
                            local,
                            parameters,
                            migration,
                        },
                        path,
                        root_requests,
                        path_requests,
                    },
                    arrival.link().clone(),
                    destination,
                    at,
                );
                if requested {
                    CandidateRequestOutcome::Requested
                } else {
                    CandidateRequestOutcome::Refused
                }
            },
        )
    }

    fn validate_after_handshake(&mut self, over: &LinkIdOf<T>) {
        if !self.initial_keys(|keys| receive_can_validate_link::<T, P>(keys)) {
            return;
        }
        self.link_account(|mut entries| {
            entries.with_key(receive_link_key(over), |steps| {
                let (changed, steps) = steps
                    .skip()
                    .next(|list_pat![credit, facts]| validate_received_link(credit, facts));
                if changed {
                    steps.next(|mut firing| firing.fire(()));
                }
            });
        });
    }

    fn note_closing_datagram(&mut self, over: &LinkIdOf<T>) {
        self.closing_datagram(|steps| {
            let (closing, steps) = steps.next(|list_pat![open, sending, sides]| {
                !sending.is_empty() && open.is_empty() && !sides.is_empty()
            });
            if !closing {
                return;
            }
            steps.next(|mut paths| {
                paths.with_key(receive_link_key(over), |steps| {
                    let (changed, steps) = steps.next(|packet| count_closing_arrival(true, packet));
                    if changed {
                        steps.next(|mut firing| firing.fire(()));
                    }
                });
            });
        });
    }
}

use crate::protocol::QuicBitState;
