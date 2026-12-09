//! Declare and consume a complete receive batch for the native v1 part.

use core::marker::PhantomData;

use nitori_driver::{
    capability::Capability,
    id::Numbered,
    need::{
        At, Cap, Clock, Defer, EachChild, EmptyPos, Fire, Members, Mut, OwnKey, Pos, Ref, Requests,
        SequentialNeeds, Under, View, WakerOf,
    },
    nitori_hetero::{List, list_pat},
    request::NodeRequest,
};
use nitori_driver_timer::TimerTable;
use sakuya_recovery_v1::{
    factory::LendCongestion, packet_number_space::PacketNumberSpaceKind,
    send_journals::SentPacketState,
};
use sakuya_stream_sets::resets::StreamResetsOf;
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
    role::LinkPathRole,
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, EventsOf, MakerChoices, Part, Side,
        aead_usage::AeadUsage,
        amplification::AntiAmplification,
        close::CloseReasonRecord,
        close::roles_driver::CloseConnection,
        close_packet::ClosePacket,
        component_events::{
            AckPendingChanged, AmplificationCreditChanged, ClosePacketChanged, CryptoOutputChanged,
            DestinationConnectionIdsChanged, KeysDiscarded, KeysInstalled, RetryReceived,
            level::Initial,
        },
        confirmation::HandshakeConfirmation,
        connection_ids::{
            ConnectionIdsOf, InitialDestinationConnectionIds, LocalConnectionIdUsedByPeer,
            PeerHandshakeConnectionId, reset_token_driver::PathResetSignal,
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
                receiving::recovery::{ReceiveEarlyRetirement, ReceiveRetryRecovery},
                take_retry_records, validate_received_link,
            },
        },
        key_phase::KeyPhaseNumbers,
        keys::{
            HandshakeKeys, InitialKeys, OneRttKeys, PacketProtectionBackend, RetireEarlyKeys,
            timer::OneRttGenerationChanged,
        },
        link::{LinkClone, LinkFacts},
        migration::{
            MigrationPolicy,
            rules::{
                ConnectionMigrationOf, LinkPathMigrationOf, PathValidationClose,
                native::{
                    AdmitLinkPath, MigrationPath, RequestLinkPath, apply_processed_packet,
                    apply_validation, request_link_path,
                },
            },
        },
        new_token::NewTokenIssuance,
        parameters::{LocalTransportParameters, PartSlots},
        recovery::{
            CongestionPartOf, OthersOf, RecoveryFactoryOf, timeout_driver::RecoveryPeerLimits,
        },
        send_planning::core_driver::SendKeysChanged,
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
            OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>> = Early,
        >,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + FrameFieldsErrors<P>
        + ConnectionErrorsOf
        + FeedbackSummariesOf
        + StreamResetsOf
        + 'static,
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
    steps: View<
        't,
        <V1ReceiveCapability<T, P, Own, Tokens, Early, Frames, Feedback> as Capability>::Needs,
        I,
    >,
}

crate::v1::input::driver::__v1_branch_tree! {
    cap [V1ReceiveCapability<T, P, Own, Tokens, Early, Frames, Feedback>] [T, P, Own, Tokens, Early, Frames, Feedback];
    loan [pub(super)] DeclaredReceive [T, P, Own, Tokens, Early, Frames, Feedback];
    where [
        T: Choices<Clock: 'static>,
        T::Side: Side<Own = Own>
            + StateSide<
                NewTokens = Tokens,
                OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>> = Early,
            >,
        P: LogicalPathKeys
            + PartStarts<T, P>
            + FrameFieldsErrors<P>
            + ConnectionErrorsOf
            + FeedbackSummariesOf
            + StreamResetsOf
            + 'static,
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
        reset => [Ref<PathResetSignal>];
        reset_roles => [Under<HandshakeConfirmation, Ref<LinkPathRole<InstantOf<T>>>>];
        roles => [EachChild<PacketNumbers, LinkPathRole<InstantOf<T>>, Ref<LinkPathRole<InstantOf<T>>>>];
        queue => [Mut<LogicalPathInput<<T as ConnectionChoices>::Link, <T as MakerChoices>::Receiver>>];
        poll_fields => [List![
            Mut<LogicalPathInput<<T as ConnectionChoices>::Link, <T as MakerChoices>::Receiver>>,
            Ref<InitialKeys<<T as StateMakerChoices>::Crypto>>,
            Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto>>,
            Ref<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
            Ref<Early>, Mut<ConnectionEventSink<EventsOf<T, P>>>,
        ]];
        judge_fields => [List![
            Mut<LogicalPathInput<<T as ConnectionChoices>::Link, <T as MakerChoices>::Receiver>>,
            Ref<PeerHandshakeConnectionId>, Ref<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
            Under<PacketNumbers, List![OwnKey<LinkIdOf<T>>, Ref<LinkPathRole<InstantOf<T>>>]>,
        ]];
        closing => [Cap<CloseConnection<T, P>>];
        read_reason => [Ref<CloseReasonRecord<CloseCauseOf<T, P>>>];
        events => [Mut<ConnectionEventSink<EventsOf<T, P>>>];
        now => [Clock<<T as ConnectionChoices>::Clock>];
        idle => [Mut<IdleTimeout<InstantOf<T>>>];
        path_key_read => [OwnKey<PathKey<P>>];
        open_packet => [List![
            Ref<InitialKeys<<T as StateMakerChoices>::Crypto>>,
            Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto>>,
            Ref<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
            Ref<Early>, Ref<PathReceiveJournals<InstantOf<T>>>,
            Ref<KeyPhaseNumbers>, Ref<PeerHandshakeConnectionId>, Mut<AeadUsage>,
        ]];
        journals => [SequentialNeeds<List![
            Ref<PathReceiveJournals<InstantOf<T>>>,
            Mut<KeyPhaseNumbers>,
            List![
                Mut<PathReceiveJournals<InstantOf<T>>>, Ref<AckRangeLimit>, Mut<PathAckObligationsOf<T>>,
                Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
                WakerOf<PathAckObligationsOf<T>>,
            ],
        ]>];
        retire_early => [Cap<ReceiveEarlyRetirement<T, P, Early>>];
        learn_peer => [List![Mut<PeerHandshakeConnectionId>, Mut<ConnectionIdsOf<T>>]];
        destinations_changed => [Defer<DestinationConnectionIdsChanged>];
        address_arrival => [EachChild<PacketNumbers, LinkPathRole<InstantOf<T>>, Mut<LinkPathMigrationOf<T>>>];
        current_address => [Mut<ConnectionMigrationOf<T>>];
        old_address => [List![
            Mut<ConnectionMigrationOf<T>>,
            Under<PacketNumbers, List![
                Ref<LinkPathRole<InstantOf<T>>>, Ref<LinkPathMigrationOf<T>>,
            ]>,
        ]];
        receive_generation => [List![
            Mut<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
            Ref<RecoveryPeerLimits>,
        ]];
        generation_changed => [At<HandshakeConfirmation, Fire<OneRttGenerationChanged>>];
        generation_events => [List![Mut<AeadUsage>, Mut<ConnectionEventSink<EventsOf<T, P>>>]];
        frames => [Cap<Frames>];
        ack_changed => [Defer<AckPendingChanged>];
        idle_changed => [At<HandshakeConfirmation, Defer<IdleDeadlineChanged>>];
        discard_initial => [List![
            Mut<InitialKeys<<T as StateMakerChoices>::Crypto>>,
            Mut<CryptoSender<CryptoSendBufferOf<T>>>,
            Mut<ConnectionEventSink<EventsOf<T, P>>>,
        ]];
        initial_discarded => [At<HandshakeConfirmation, Fire<KeysDiscarded<Initial>>>];
        crypto_output_changed => [At<HandshakeConfirmation, Fire<CryptoOutputChanged>>];
        link_account => [EachChild<
            HandshakeConfirmation, LinkClone<<T as ConnectionChoices>::Link>,
            SequentialNeeds<List![
                List![Mut<AntiAmplification>, Ref<LinkFacts>],
                List![Mut<AntiAmplification>, Mut<LinkFacts>],
                Fire<AmplificationCreditChanged>,
            ]>,
        >];
        initial_keys => [Ref<InitialKeys<<T as StateMakerChoices>::Crypto>>];
        closing_datagram => [EachChild<PacketNumbers, LinkPathRole<InstantOf<T>>,
            SequentialNeeds<List![
                List![Ref<LinkPathRole<InstantOf<T>>>, Mut<ClosePacket>],
                Fire<ClosePacketChanged>,
            ]>,
        >];
        migration => [Cap<V1ReceiveMigration<T, P, Tokens>>];
        admission => [List![
            OwnKey<PathKey<P>>, Ref<ConnectionIdsOf<T>>,
            Ref<LocalTransportParameters<Part>>, Mut<ConnectionMigrationOf<T>>,
            Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
            Requests<NodeRequest<kind::Connection<T, P>, kind::LogicalPath<T, P>>>,
            Under<PacketNumbers, List![
                OwnKey<LinkIdOf<T>>, Ref<LinkPathRole<InstantOf<T>>>,
                Ref<LinkPathMigrationOf<T>>, Ref<LocalConnectionIdUsedByPeer>,
            ]>,
            Under<HandshakeConfirmation, List![OwnKey<LinkIdOf<T>>, Ref<LinkFacts>]>,
        ]];
        validate_unprotected_fields => [List![
            Ref<InitialDestinationConnectionIds>, Ref<PeerHandshakeConnectionId>,
            Ref<PacketProtectionBackend<<T as StateMakerChoices>::Crypto>>,
        ]];
        retry_journals => [List![OwnKey<PathKey<P>>, Mut<PathSendJournalsOf<T, P>>]];
        retry_feedback => [Cap<Feedback>];
        retry_decision => [Mut<Own>];
        retry_install => [List![
            Ref<PacketProtectionBackend<<T as StateMakerChoices>::Crypto>>,
            Mut<InitialKeys<<T as StateMakerChoices>::Crypto>>,
            Mut<InitialDestinationConnectionIds>, Mut<ConnectionIdsOf<T>>,
        ]];
        retry_recovery => [Cap<ReceiveRetryRecovery<T, P>>];
        initial_installed => [At<HandshakeConfirmation, Fire<KeysInstalled<Initial>>>];
        announce_retry => [At<HandshakeConfirmation, Fire<RetryReceived>>];
        send_keys_changed => [At<HandshakeConfirmation, Fire<SendKeysChanged>>];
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
            OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>> = Early,
        >,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + FrameFieldsErrors<P>
        + ConnectionErrorsOf
        + FeedbackSummariesOf
        + StreamResetsOf
        + 'static,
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
        read: impl FnOnce(View<'_, ValidateUnprotected<T>, EmptyPos>) -> R,
    ) -> R {
        self.validate_unprotected_fields(read)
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

    fn install_retry(&mut self, source: ConnectionId) {
        self.retry_install(|fields| install_retry::<T, EmptyPos>(fields, source));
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
            OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>> = Early,
        >,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + FrameFieldsErrors<P>
        + ConnectionErrorsOf
        + FeedbackSummariesOf
        + StreamResetsOf
        + 'static,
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

    fn receive_queue<R>(&mut self, use_queue: impl FnOnce(&mut PathInput<T>) -> R) -> R {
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
        self.migration(|mut fields| {
            apply_processed_packet::<T, P>(&mut fields, over, destination, may_move_peer, at)
        })
    }

    fn apply_validation(&mut self, at: InstantOf<T>) -> Result<bool, PathValidationClose> {
        self.migration(|mut fields| apply_validation::<T, P>(&mut fields, at))
    }

    fn request_link_path(
        &mut self,
        link: <T as ConnectionChoices>::Link,
        destination: ConnectionId,
        at: InstantOf<T>,
    ) -> bool {
        self.admission(
            |list_pat![
                path,
                ids,
                parameters,
                migration,
                root_requests,
                path_requests,
                links,
                entries
            ]| {
                let paths = links
                    .iter()
                    .map(
                        |(_, list_pat![link, role, migration, used])| MigrationPath {
                            link,
                            role,
                            migration,
                            used,
                            entry: entries.iter().find_map(|(_, list_pat![key, entry])| {
                                (key == link).then_some(*entry)
                            }),
                        },
                    )
                    .collect();
                request_link_path::<T, P, DisableActiveMigrationIndex>(
                    RequestLinkPath {
                        admission: AdmitLinkPath {
                            paths,
                            ids,
                            parameters,
                            migration,
                        },
                        path,
                        root_requests,
                        path_requests,
                    },
                    link,
                    destination,
                    at,
                )
            },
        )
    }

    fn validate_after_handshake(&mut self, over: &LinkIdOf<T>) {
        if !self.initial_keys(receive_can_validate_link::<T>) {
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
        self.closing_datagram(|mut paths| {
            paths.with_key(receive_link_key(over), |steps| {
                let (changed, steps) =
                    steps.next(|list_pat![role, packet]| count_closing_arrival(role, packet));
                if changed {
                    steps.next(|mut firing| firing.fire(()));
                }
            });
        });
    }
}
