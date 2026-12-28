//! Consume the short loans in the native sender's order.

use core::{
    cell::Cell,
    num::NonZeroUsize,
    task::{Context, Poll, Waker},
    time::Duration,
};

use crate::protocol::{OneRttKeyOf, ProtocolList, StreamResetsOf, VersionOf};
use nitori_driver::{
    capability::EachByPart,
    driver::child_key_step,
    id::Numbered,
    need::{EmptyPos, Members as _},
    nitori_hetero::{
        list, list_pat,
        position::In,
        sum::{Alternative, Sum},
    },
};
use sakuya_link::SendAcceptance;
use sakuya_recovery_v1::{factory::LendCongestion, packet_number_space::PacketNumberSpaceKind};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_v1::packet_number::PacketNumber;

use crate::{
    clock::{ConnectionChoices, InstantOf},
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf, InjectSummary},
    frame_source::{
        HandshakePacket, InitialPacket, OneRttPacket, OneRttProbePacket, PartsFrameSources,
        SettlingProbePacket, ZeroRttPacket,
    },
    kind::{self, ConnectionPriority},
    part::BasePartIndex,
    role::{derive_link_path_role, has_usable_active_link},
    send_strategy::{
        DatagramFillPlan, FrameSourceSet, LinkPathRoleKind, Observe, PacketOverheads,
        PlannedDatagram, SendIntentsOf, SendStrategyTypes,
    },
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, EventsOf, ImmediateClosePolicyOf, SendParametersOf, Side,
        StreamSetFamilyOf,
        aead_usage::AeadLimitReachedError,
        close::ImmediateClosePolicy,
        close::roles_driver::CloseDisposition,
        close_packet::seal_driver::seal_close,
        common_choices::CommonSide,
        error::V1ConnectionErrorOf,
        events::{ConnectionEvents, PacketEvents},
        feedback::FeedbackSummary,
        keys::OneRttProtection,
        migration::MigrationPolicy,
        path_availability::{
            NoViablePathContext, NoViablePathDecision, PathLossReason, RemainingLinkPath,
            driver::{path_pto, wait_for_path},
        },
        path_validation::{PathValidation, PathValidationOf},
        recovery::{
            CongestionPartOf, OthersOf, RecoveryFactoryOf,
            driver::RecoveryLayerId,
            feedback_driver::{
                AdditionalRetainedFeedback, PacketLossReport, hand_back_all_unacknowledged,
                lost_record_retention, return_unwatched_records,
            },
        },
        send::{
            GatherPaths, LogicalPathReading, PathReading, SendTypes, SendingPath,
            V1FrameWriterLoan,
            pending_driver::{GatherV1Content, GatherWithWriters},
        },
        send_planning::{
            ComponentPublishing, DriverLinkPathPlannerOf, HostSendStrategyTypes,
            LinkPathSendPlannerOf, PublisherOf, SendStrategyOf, StrategyPublisherFor,
            link_path_driver::poll_with_contents, path_packet_overheads,
        },
        sending::{
            DatagramBatchOf,
            accepted_driver::AcceptDatagrams,
            close_copies_driver::{FillCloseCopies, poll_close_copies},
            conditions_driver::{
                DatagramConditions, EvaluateDatagramNeeds, MeasuredDatagram, SendRecoveryFields,
                evaluate_datagram, has_usable_active_path, remaining_link_paths,
                select_send_recovery, with_recovery_layer, with_send_recovery,
            },
            fill_datagram_driver::{
                DatagramMarking, DatagramRoom, FillDatagramNeeds, ReportColumns, ReportNotices,
                ReportRemainder, fill_datagram, prepare_datagram, repeat_crypto, report_in_place,
            },
            give_up_driver::{GiveUpDatagrams, PendingDatagram, give_up_datagrams},
            handover_driver::WakePendingHandover,
            key_update_driver::{prepare_sending_key, report_send_key_update},
            packet_plans::WriteDatagram,
            planned_batch::{
                Carried, FillBatchNeeds, InPlace, PlannedDatagramFields, filling_ended,
                poll_planned_batch, threshold_granularity,
            },
            send_path::{SendPathPhases, SendPathState},
        },
        state_choices::{MigrationPolicyOf, StateMakerChoices, StateSide},
        streams::{StreamsOf, native_set::StreamSetPositions, send::StreamIntent},
    },
    write::PaddingSummary,
};

use super::super::{
    FillWith,
    attached::{Attach, Plans},
};
use super::{
    DeclaredSendPathLoan, SendExtraWriter, V1DriverContentLoan, V1FrameWriteLoan,
    paths::{OwnPath, sibling_marks_outstanding, split_paths, take_recoveries},
    with_send_path_pos,
};
use crate::v1::{packet_service::Attached, sending::planned_batch::poll_planned_batch_with};

type Instant<T> = InstantOf<T>;
type Transport<T> = <T as ConnectionChoices>::Link;
type FillFields<'a, T, P, Extra> = PlannedDatagramFields<
    'a,
    T,
    P,
    V1FrameWriterLoan<'a, T, P, <Extra as SendExtraWriter>::Loan<'a>>,
>;

with_send_path_pos! {
    for [I, T, P, Extra];
    impl [I, T, P, Q, Own, Tokens, Early, Retained, Extra, S, Ls]
        [DeclaredSendPathLoan<'_, I, T, P, Q, Own, Tokens, Early, Retained, Extra, S, Ls>]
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
            + FeedbackSummariesOf
            + ConnectionErrorsOf
            + StreamResetsOf
            + StreamSetPositions
            + 'static,
        VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
        OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
        <P as FeedbackSummariesOf>::FeedbackSummaries<InstantOf<T>>:
            Alternative<FeedbackSummary<InstantOf<T>>, BasePartIndex>,
        FeedbackSummaryOf<T, P>: 'static,
        EventsOf<T, P>: 'static,
        Q: nitori_driver::call::Composition<Clock = T::Clock, Priority = ConnectionPriority>,
        Own: 'static,
        Tokens: 'static,
        Early: 'static,
        Retained: AdditionalRetainedFeedback<T, P>,
        Extra: SendExtraWriter,
        S: 'static,
        Ls: Clone + 'static,
        SendTypes<T, P>: HostSendStrategyTypes,
        SendStrategyOf<T, P>: 'static,
        DriverLinkPathPlannerOf<T, P>: 'static,
        PublisherOf<T, P>:
            StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
        StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
        StreamsOf<T, P>: 'static + crate::v1::streams::control::Control<
    crate::v1::CloseCauseOf<T,P>,SendTypes<T,P>,crate::protocol::StreamResetsOfParts<P>,
    crate::v1::streams::PlacementOf<T>,SendParameters=SendParametersOf<T>>,
        RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
                InstantOf<T>,
                OthersOf<'a, T, P>,
                Part = CongestionPartOf<T, P>,
                SentState = S,
                LossState = Ls,
            >,
    ]
    {
    fn read_send_state(&mut self) -> SendPathState<Instant<T>> {
        let (state, waiting) = self.read_state(
            |list_pat![
                journals,
                link,
                expiry,
                recovery,
                open_and_availability,
                sending,
                clock,
                sides
            ]| {
                let mut open_alive = false;
                let mut waiting = false;
                for (_, list_pat![_, availability]) in open_and_availability.iter() {
                    open_alive = true;
                    waiting |= availability.deadline().is_some();
                }
                let side = sides.iter().next();
                let has_send_side = side.is_some();
                let active_link = side.and_then(|(_, list_pat![_, active])| active.link());
                let role = derive_link_path_role(
                    &link,
                    active_link,
                    has_send_side,
                    !recovery.is_empty(),
                    expiry.is_settling(),
                    open_alive,
                    !sending.is_empty(),
                );
                (
                    SendPathState {
                        retried: journals.was_retried(),
                        role,
                        now: clock.now(),
                        has_send_side,
                    },
                    waiting,
                )
            },
        );
        if waiting && state.role == LinkPathRoleKind::Active {
            self.read_viability(|steps| {
                let (usable, next) = steps.next(|list_pat![links, sides, entries, _, _, _, _, _, _]| {
                    has_usable_active_path::<T, P>(&links, &sides, &entries)
                });
                if usable {
                    next.next(|list_pat![mut availability, timers, _]| {
                        if let Some((_, list_pat![availability, waker])) =
                            availability.iter_mut().next()
                        {
                            availability.restored();
                            timers.clear(waker);
                        }
                    });
                }
            });
        }
        state
    }

    fn derive_own_role(&mut self) -> LinkPathRoleKind {
        self.read_state(
            |list_pat![_, link, expiry, recovery, open_and_availability, sending, _, sides]| {
                let open_alive = open_and_availability.iter().next().is_some();
                let side = sides.iter().next();
                let has_send_side = side.is_some();
                let active_link = side.and_then(|(_, list_pat![_, active])| active.link());
                derive_link_path_role(
                    &link,
                    active_link,
                    has_send_side,
                    !recovery.is_empty(),
                    expiry.is_settling(),
                    open_alive,
                    !sending.is_empty(),
                )
            },
        )
    }

    /// Lend the current recovery with its peers in storage order.
    pub fn send_recovery<R>(
        &mut self,
        run: impl for<'a> FnOnce(Option<SendRecoveryFields<'a, T, P>>) -> R,
    ) -> R {
        self.recovery_fields(|list_pat![mut factories, members]| {
            let Some((_, factory)) = factories.iter_mut().next() else {
                return run(None);
            };
            with_send_recovery::<T, P, _>(factory, members, run)
        })
    }

    /// Lend the recovery layer `layer`, which may have moved to another link
    /// path; `None` once it is gone.
    pub(in crate::v1::sending) fn recovery_layer<R>(
        &mut self,
        layer: Option<RecoveryLayerId>,
        run: impl for<'a> FnOnce(SendRecoveryFields<'a, T, P>) -> R,
    ) -> Option<R> {
        self.recovery_fields(|list_pat![mut factories, members]| {
            let (_, factory) = factories.iter_mut().next()?;
            with_recovery_layer::<T, P, _>(factory, members, layer?, run)
        })
    }

    /// Read the live link path's datagram limits and amplification credit.
    pub fn path_facts<R>(&mut self, run: impl FnOnce(EvaluateDatagramNeeds<Transport<T>>) -> R) -> R {
        let role = self.derive_own_role();
        self.read_datagram_facts(|list_pat![over, peer, confirmed, entries]| {
            // A live path retains its link entry throughout a send batch.
            let list_pat![link, facts, credit] = entries
                .get(&over)
                .expect("the live send path must have a matching link entry");
            run(EvaluateDatagramNeeds::new(
                &link.0,
                facts,
                credit,
                *peer,
                role,
                confirmed,
            ))
        })
    }

    /// Lend the packet writers and the selected recovery for one datagram.
    /// Returns `None` once the open node or the path's send side has ended.
    ///
    /// Only for tests: it does not hand back whether a written frame ended
    /// the path's sending, such as its own PATH_ABANDON, after which the
    /// path must fill no further datagram. A sender fills through
    /// [`SendPathPhases::fill_batch`](crate::v1::sending::send_path::SendPathPhases::fill_batch) or
    /// [`poll_planned_batch`](crate::v1::sending::planned_batch::poll_planned_batch),
    /// which stop after that datagram.
    #[doc(hidden)]
    pub fn plan_and_fill_fields<R>(
        &mut self,
        run: impl for<'a> FnOnce(FillFields<'a, T, P, Extra>) -> R,
    ) -> Option<R> {
        let challenge_due = self.validation_due(|v| v.is_some_and(PathValidation::is_due));
        let mut staged = challenge_due.then(PathValidationOf::<T>::for_challenge_write);
        let result = self.fill_fields(|list_pat![
            at,
            over,
            mut sending,
            list_pat![
                streams,
                list_pat![timers, clock],
                mut open,
                own,
                tokens,
            ],
            extension,
            numbers,
            initial,
            handshake,
            zero_rtt,
            one_rtt,
            sent,
            list_pat![usage,quic_bit],
            mut factories,
            events,
            mut entries,
            peer,
            thresholds,
            _,
            _,
            _,
            mut sides,
            mut logical,
            _,
        ]| {
            let (_, list_pat![core, publisher]) = sending.iter_mut().next()?;
            let (_, list_pat![crypto, protection]) = open.iter_mut().next()?;
            let (_, factory) = factories.iter_mut().next()?;
            let path = child_key_step::<kind::Connection<T, P>, kind::PathEntry<T, P>, _>(at.route())
                .expect("the send path has a logical parent")
                .key;
            let hold_ecn = sibling_marks_outstanding::<T, P>(&logical, path, &over);
            let recovery = take_recoveries(&mut logical, path, &over)
                .map(|(current, peers)| select_send_recovery(factory, current, peers));
            let mut extension = Extra::extract_extra(extension);
            let ended = Cell::new(false);
            let link = over.clone();
            split_paths(&mut logical, &mut sides, path, &link, None, |carrier, mut others| {
                let entry = entries
                    .get_mut(&over)
                    .map(|list_pat![_, facts, credit]| (*facts, &mut **credit));
                let fields = PlannedDatagramFields::<T, P, _> {
                    planner: carrier.planner,
                    core,
                    writer: V1FrameWriterLoan {
                        streams,
                        publisher,
                        ack: list![
                            carrier.journals,
                            carrier.obligations,
                            carrier.key_phase,
                            list![timers, carrier.ack_waker],
                            clock
                        ],
                        crypto,
                        role: carrier.role,
                        link: over.clone(),
                        active_link: carrier.active_link,
                        response: carrier.response,
                        probe_pings: carrier.probe_pings,
                        pmtu_probe: carrier.pmtu_probe,
                        protection,
                        validation: staged.as_mut(),
                        ids: carrier.ids,
                        local_ids: carrier.local_ids,
                        own,
                        tokens,
                        others: others.reborrow(),
                        extension: Extra::reborrow_loan(&mut extension),
                        sending: SendingPath::new(path, &ended),
                    },
                    close: carrier.close,
                    over: over.clone(),
                    packet: list![
                        path.clone(),
                        over,
                        numbers,
                        initial,
                        handshake,
                        zero_rtt,
                        one_rtt,
                        sent,
                        usage,quic_bit
                    ],
                    recovery,
                    events,
                    entry,
                    peer: *peer,
                    granularity: threshold_granularity(thresholds),
                    hold_ecn,
                };
                run(fields)
            })
        });
        if let Some(challenge) = staged
            .as_mut()
            .and_then(PathValidation::take_staged_challenge)
        {
            self.validation_mut(|v| {
                if let Some(v) = v {
                    v.commit_staged_challenge(challenge);
                }
            });
        }
        result
    }

    fn accept_fields<R>(
        &mut self,
        layer: Option<RecoveryLayerId>,
        run: impl FnOnce(AcceptDatagrams<'_, T, P>) -> R,
    ) -> R {
        self.accept_columns(|list_pat![
            rejection, peer, journals, mut recoveries, first, numbers, mut idle, events, _
        ]| {
            run(AcceptDatagrams {
                rejection,
                peer: *peer,
                journals,
                recovery: recoveries.iter_mut().find_map(|(_, list_pat![congestion, loss, ecn])| {
                    (Some(congestion.1) == layer).then_some((&mut **loss, &mut **ecn))
                }),
                first,
                numbers,
                idle: idle.iter_mut().next().map(|(_, timer)| &mut **timer),
                events,
            })
        })
    }

    /// Leave the batch's charges with their recovery layers while the call
    /// waits or retires the Initial space.
    fn hold_charges(&mut self, batch: &mut DatagramBatchOf<T, P, S>, handing_over: bool) {
        self.accept_columns(|list_pat![_, _, journals, mut recoveries, _, _, _, _, link]| {
            if handing_over {
                journals.early.hold(&link);
            }
            for (_, list_pat![congestion, loss, _]) in recoveries.iter_mut() {
                loss.1.hold(&link, batch.take_charges(congestion.1));
            }
        });
    }

    fn restore_charges(&mut self, batch: &mut DatagramBatchOf<T, P, S>) {
        self.accept_columns(|list_pat![_, _, _, mut recoveries, _, _, _, _, link]| {
            for (_, list_pat![congestion, loss, _]) in recoveries.iter_mut() {
                batch.put_back_charges(congestion.1, &link, &mut loss.1);
            }
        });
    }

    fn report_early_acks(&mut self) {
        if self.handover_fields(|steps| {
            steps.next(|journals| !journals.early.delivered.is_empty()).0
        }) {
            self.early_ack_notice(|mut firing| firing.fire(()));
        }
    }

    fn accept_validation(&mut self, at: Instant<T>) {
        self.validation_accepted(|list_pat![validation, clock]| {
            if let Some(validation) = validation {
                validation.accepted(at, |at, by| clock.checked_add(at, by));
            }
        });
    }

    /// Settle the accepted prefix of the handed-over datagram batch, each
    /// datagram at the recovery layer it was sealed under: while the link
    /// held the batch, that layer can have moved to another link path.
    pub fn accept_datagrams(
        &mut self,
        batch: &mut DatagramBatchOf<T, P, S>,
        receipt: SendAcceptance<Instant<T>>,
        now: Instant<T>,
        ceiling: Option<usize>,
    ) where
        EventsOf<T, P>: PacketEvents<Instant<T>, P>,
    {
        let mut accepted = receipt.count.get();
        while let Some((layer, count)) = batch.first_of_one_layer(accepted) {
            let receipt = SendAcceptance { count, at: receipt.at };
            crate::__v1_accept_datagrams!(self, batch, layer, receipt, now, ceiling, T, P, S, Ls);
            accepted -= count.get();
        }
        self.return_after_send_side_ended(now);
        self.report_early_acks();
    }

    /// With the connection open and the logical path's send side ended, the
    /// packets the link accepted just now are in flight on a path that sends
    /// nothing more: their content goes back to its frame sources at once,
    /// as that of the packets in flight when the send side ended did
    /// ([`ReturnEndedSendSideContents`](crate::v1::recovery::feedback_driver::ReturnEndedSendSideContents)).
    /// The packets stay in the journal for a late acknowledgment.
    fn return_after_send_side_ended(&mut self, now: Instant<T>) {
        let ended = self.ended_send_side(|list_pat![open, sides]| {
            open.iter().next().is_some() && sides.iter().next().is_none()
        });
        if ended {
            self.unsent_fields(|list_pat![_, _, _, journals, mut feedback]| {
                hand_back_all_unacknowledged(&mut journals.spaces, now, |contents| {
                    feedback.report(contents);
                });
            });
        }
    }

    /// The recovery layer the packets were sealed under ended while the link
    /// held them: they are declared lost at once, as those it watched were.
    /// The RTT of this link path, or the initial one without a recovery
    /// layer, says how long their records are kept. The feedback is given in
    /// the closing period too, as for every other datagram the link takes
    /// then.
    fn return_unwatched(
        &mut self,
        packets: Vec<(PacketNumberSpaceKind, PacketNumber)>,
        now: Instant<T>,
    ) {
        use sakuya_recovery_v1::rtt::{INITIAL_RTT, RttEstimate, RttEstimator as _};

        let own = self.own_recovery(|own| own.map(|own| own.1));
        let rtt = self
            .recovery_layer(own, |recovery| recovery.state.rtt.0.estimate())
            .unwrap_or_else(|| RttEstimate::initial(INITIAL_RTT));
        self.unsent_fields(|list_pat![_, peer, thresholds, journals, mut feedback]| {
            let packets = packets.into_iter().map(|(space, number)| {
                let retain_until = now + lost_record_retention(&rtt, thresholds, *peer, space);
                (space, number, retain_until)
            });
            return_unwatched_records(&mut journals.spaces, packets, now, |contents| {
                feedback.report(contents);
            });
        });
        // another link path may be the one to carry it now
        self.shared_send_inputs_changed(|firing| firing.defer());
    }

    /// Whether `layer` is the recovery layer of this link path.
    fn has_layer(&mut self, layer: Option<RecoveryLayerId>) -> bool {
        self.own_recovery(|own| own.is_some_and(|own| Some(own.1) == layer))
    }

    /// The congestion state of `layer` changed. Away from this link path,
    /// every recovery layer of the logical path reads its own again.
    fn notify_congestion_update(&mut self, layer: Option<RecoveryLayerId>) {
        if self.has_layer(layer) {
            self.congestion_deadline_notice(|firing| firing.defer());
            self.congestion_changed(|firing| firing.defer());
        } else {
            self.layers_congestion_notices(|mut links| {
                links.for_each_mut(|_, mut layers| {
                    layers.for_each_mut(|_, list_pat![deadline, congestion]| {
                        deadline.defer();
                        congestion.defer();
                    });
                });
            });
        }
    }

    /// The probing policy of `layer` changed, as for the congestion state.
    fn notify_layer_pmtu_update(&mut self, layer: Option<RecoveryLayerId>) {
        if self.has_layer(layer) {
            self.notify_pmtu_update();
        } else {
            self.layers_pmtu_notices(|mut links| {
                links.for_each_mut(|_, mut layers| {
                    layers.for_each_mut(|_, steps| {
                        let ((), conclusion) = steps.next(|mut notice| notice.fire(()));
                        conclusion.next(|mut notice| notice.fire(()));
                    });
                });
            });
        }
    }

    fn notify_pmtu_update(&mut self) {
        self.pmtu_deadline_notice(|mut firing| firing.fire(()));
        self.pmtu_concluded(|mut firing| firing.fire(()));
    }

    /// The link accepted datagrams sealed under `layer`.
    fn notify_probe_timeout(&mut self, layer: Option<RecoveryLayerId>) {
        if self.own_recovery(|own| own.is_some()) {
            self.probe_timeout_notice(|firing| firing.defer());
        }
        if layer.is_some() && !self.has_layer(layer) {
            self.layers_probe_timeout_notices(|mut links| {
                links.for_each_mut(|_, mut layers| {
                    layers.for_each_mut(|_, firing| firing.defer());
                });
            });
        }
    }

    fn notify_datagram_credit(&mut self) {
        self.amplification_notice(|mut firing| firing.fire(()));
    }

    fn notify_datagram_congestion_deadline(&mut self) {
        self.congestion_deadline_notice(|firing| firing.defer());
    }

    fn notify_datagram_crypto(&mut self) {
        self.crypto_notice(|mut firing| firing.fire(()));
    }
    }
}

impl<I: nitori_driver::need::Pos, T, P, Q, Own, Tokens, Early, Retained, Extra, S, Ls>
    WakePendingHandover
    for DeclaredSendPathLoan<'_, I, T, P, Q, Own, Tokens, Early, Retained, Extra, S, Ls>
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
        + FeedbackSummariesOf
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions
        + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    <P as FeedbackSummariesOf>::FeedbackSummaries<InstantOf<T>>:
        Alternative<FeedbackSummary<InstantOf<T>>, BasePartIndex>,
    FeedbackSummaryOf<T, P>: 'static,
    EventsOf<T, P>: 'static,
    Q: nitori_driver::call::Composition<Clock = T::Clock, Priority = ConnectionPriority>,
    Own: 'static,
    Tokens: 'static,
    Early: 'static,
    Retained: AdditionalRetainedFeedback<T, P>,
    Extra: SendExtraWriter,
    S: 'static,
    Ls: Clone + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    SendStrategyOf<T, P>: 'static,
    DriverLinkPathPlannerOf<T, P>: 'static,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, P>: 'static
        + crate::v1::streams::control::Control<
            crate::v1::CloseCauseOf<T, P>,
            SendTypes<T, P>,
            crate::protocol::StreamResetsOfParts<P>,
            crate::v1::streams::PlacementOf<T>,
            SendParameters = SendParametersOf<T>,
        >,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
            LossState = Ls,
        >,
{
    fn wake_handover_on_role_change(&mut self, waker: &Waker) {
        self.planner(|planner| planner.keep_send_waker(waker));
    }
}

with_send_path_pos! {
    for [I, T, P, Extra];
    impl [I, T, P, Q, Own, Tokens, Early, Retained, Extra, S, Ls] [SendPathPhases<T, P, S>
        for DeclaredSendPathLoan<'_, I, T, P, Q, Own, Tokens, Early, Retained, Extra, S, Ls>]
    where [
        T: Choices<Clock: 'static>,
        MigrationPolicyOf<T>: MigrationPolicy<
            <Transport<T> as sakuya_link::Link>::Local,
            <Transport<T> as sakuya_link::Link>::Peer,
            InstantOf<T>,
        >,
        T::Side: Side<Own = Own>
            + StateSide<
                NewTokens = Tokens,
                OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>, VersionOf<P>> = Early,
            >,
        ConnectionErrorOf<P>: crate::v1::close::TransportClose,
        P: ProtocolList
            + LogicalPathKeys
            + PartStarts<T, P>
            + FeedbackSummariesOf
            + ConnectionErrorsOf
            + SendIntentsOf
            + StreamResetsOf
            + StreamSetPositions
            + 'static,
        VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
        OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
        <P as crate::send_strategy::SendIntentsOf>::SendIntents: 'static,
        <P as FeedbackSummariesOf>::FeedbackSummaries<InstantOf<T>>:
            Alternative<FeedbackSummary<InstantOf<T>>, BasePartIndex>,
        FeedbackSummaryOf<T, P>: InjectSummary<PaddingSummary, (BasePartIndex, In<0>)>
            + 'static,
        EventsOf<T, P>: ConnectionEvents<InstantOf<T>> + PacketEvents<InstantOf<T>, P> + 'static,
        ImmediateClosePolicyOf<T>: ImmediateClosePolicy<CloseCauseOf<T, P>>,
        Q: V1DriverContentLoan<T, P>
            + for<'s, 'p> GatherWithWriters<Extra::Loan<'s>, GatherPaths<'p, T, P>, <SendTypes<T, P> as SendStrategyTypes>::SendIntents>
            + V1FrameWriteLoan<T, P, Extra>
            + for<'e> WriteDatagram<T, P, crate::v1::sending::PacketSent<'e, EventsOf<T, P>, InstantOf<T>, P>>
            + nitori_driver::call::Composition<Clock = T::Clock, Priority = ConnectionPriority>
            + 'static,
        LinkPathSendPlannerOf<T, P>: Observe<crate::send_strategy::DatagramLimits> + Observe<PacketOverheads>,
        Own: Numbered + 'static,
        Tokens: 'static,
        Early: 'static,
        Retained: AdditionalRetainedFeedback<T, P>,
        Extra: SendExtraWriter,
        S: 'static,
        Ls: Clone + 'static,
        SendTypes<T, P>: HostSendStrategyTypes,
        SendStrategyOf<T, P>: 'static,
        DriverLinkPathPlannerOf<T, P>: 'static,
        PublisherOf<T, P>:
            StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
        StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
        StreamsOf<T, P>: 'static + crate::v1::streams::control::Control<
    crate::v1::CloseCauseOf<T,P>,SendTypes<T,P>,crate::protocol::StreamResetsOfParts<P>,
    crate::v1::streams::PlacementOf<T>,SendParameters=SendParametersOf<T>>,
        for<'a> PartsFrameSources<InitialPacket, P>:
            FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
        for<'a> PartsFrameSources<HandshakePacket, P>:
            FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
        for<'a> PartsFrameSources<ZeroRttPacket, P>:
            FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
        for<'a> PartsFrameSources<OneRttPacket, P>:
            FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
        for<'a> PartsFrameSources<OneRttProbePacket, P>:
            FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
        for<'a> PartsFrameSources<SettlingProbePacket, P>:
            FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
        RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
                InstantOf<T>,
                OthersOf<'a, T, P>,
                Part = CongestionPartOf<T, P>,
                SentState = S,
                LossState = Ls,
            >,
    ]
    {
    fn sending_limits(&mut self) -> Option<NonZeroUsize> {
        // A close may precede this call's first poll. Its copies still
        // use the configured batch size until draining starts.
        self.read_limits(|limits| {
            limits.iter().next().map(|(_, limit)| limit.max_datagrams_per_send)
        })
    }

    fn send_state(&mut self) -> Option<SendPathState<Instant<T>>> {
        Some(self.read_send_state())
    }

    fn take_back_charges(&mut self, batch: &mut DatagramBatchOf<T, P, S>) {
        self.restore_charges(batch);
    }

    fn end_handover(&mut self) {
        self.handover_status(|list_pat![journals, link]| journals.early.release(&link));
    }

    fn give_up(
        &mut self,
        datagrams: impl IntoIterator<Item = PendingDatagram<T, P, S>>,
        now: Instant<T>,
        link_ceiling: Option<usize>,
    ) {
        use sakuya_recovery_v1::rtt::RttEstimator as _;

        let mut datagrams = datagrams.into_iter().peekable();
        while let Some(layer) = datagrams.peek().map(|datagram| datagram.layer()) {
            let of_layer = core::iter::from_fn(|| {
                datagrams.next_if(|datagram| datagram.layer() == layer)
            });
            let rtt = self.recovery_layer(layer, |recovery| recovery.state.rtt.0.estimate());
            let unsent = self.unsent_fields(
                |list_pat![rejection, peer, thresholds, journals, feedback]| {
                    give_up_datagrams::<T, P, _, S>(
                        GiveUpDatagrams {
                            rejection,
                            peer: *peer,
                            thresholds,
                            rtt,
                            journals,
                            feedback,
                        },
                        of_layer,
                        now,
                    )
                },
            );
            crate::__v1_give_up_datagrams!(@settle &mut *self, layer, unsent, now, link_ceiling);
        }
        self.report_early_acks();
    }

    fn seal_close(&mut self, now: Instant<T>) {
        seal_close::<T, P>(self, now);
    }

    fn fill_close_copies(&mut self, batch: &mut DatagramBatchOf<T, P, S>, cx: &mut Context<'_>) -> Poll<()> {
        let filled = self.close_copies_fields(|list_pat![mut sending, planner, packet, over, mut entries]| {
            let (_, list_pat![core, publisher]) = sending.iter_mut().next()?;
            Some(poll_close_copies(
                FillCloseCopies::<T, P>::on_link(
                    core,
                    publisher,
                    planner,
                    packet,
                    &over,
                    &mut entries,
                ),
                batch,
                cx,
            ))
        });
        let Some(filled) = filled else { return Poll::Pending; };
        filled.notify_credit_changed(|| self.amplification_notice(|mut firing| firing.fire(())))
    }

    fn prepare_keys(&mut self, now: Instant<T>) -> Result<(), AeadLimitReachedError> {
        let updated = self.prepare_key(|steps| prepare_sending_key::<T, P, _, _>(steps, now))?;
        if let Some(updated) = updated {
            self.reports(|events| report_send_key_update::<T, P>(events, now, &updated));
        }
        Ok(())
    }

    fn fill_batch(
        &mut self,
        batch: &mut DatagramBatchOf<T, P, S>,
        ended: &Cell<bool>,
        cx: &mut Context<'_>,
    ) -> Result<Poll<()>, V1ConnectionErrorOf<P>> {
        poll_planned_batch(self, batch, ended, cx)
    }

    fn wait_below_minimum(
        &mut self, cause: impl FnOnce() -> CloseCauseOf<T, P>,
    ) -> NoViablePathDecision<Instant<T>> {
        use sakuya_recovery_v1::rtt::RttEstimator as _;
        struct OwnedRemaining<K, Lk, I> {
            path: K,
            link: Lk,
            role: LinkPathRoleKind,
            path_abandoned: bool,
            validation_gives_up_at: Option<I>,
        }
        let rtt = self.send_recovery(|own| own.map(|r| r.state.rtt.0.estimate()));
        self.read_viability(|steps| {
            let (observed, next) = steps.next(|list_pat![
                links, sides, _, key, over, thresholds, peer, clock, close_reason
            ]| {
                // The connection already closes for another reason.
                if close_reason.is_written() {
                    return None;
                }
                let pto = rtt.map(|rtt| path_pto(thresholds, peer, rtt));
                let now = clock.now();
                let remaining: Vec<_> = remaining_link_paths::<T, P>(
                    &links,
                    &sides,
                    &key.0,
                    &over,
                    thresholds.0.granularity(),
                    peer.max_ack_delay,
                    now,
                    |at, by| clock.checked_add(at, by),
                )
                .map(|entry| OwnedRemaining {
                    path: entry.path.clone(),
                    link: entry.link.clone(),
                    role: entry.role,
                    path_abandoned: entry.path_abandoned,
                    validation_gives_up_at: entry.validation_gives_up_at,
                })
                .collect();
                Some((key.0.clone(), over.clone(), now, pto, remaining))
            });
            let Some((path, link, now, pto, remaining)) = observed else {
                return NoViablePathDecision::Close;
            };
            next.next(|list_pat![mut availability, timers, _]| {
                let Some((_, list_pat![state, waker])) = availability.iter_mut().next() else {
                    return NoViablePathDecision::Close;
                };
                let remaining_link_paths = remaining.iter().map(|entry| RemainingLinkPath {
                    path: &entry.path,
                    link: &entry.link,
                    role: entry.role,
                    path_abandoned: entry.path_abandoned,
                    validation_gives_up_at: entry.validation_gives_up_at,
                });
                wait_for_path::<T, P>(state, NoViablePathContext {
                    role: <T::Side as CommonSide>::ROLE,
                    reason: PathLossReason::BelowMinimum,
                    now, path: &path, link: Some(&link), rtt, pto, remaining_link_paths,
                }, cause, |deadline| {
                    timers.set(deadline, waker, ConnectionPriority::Timer);
                })
            })
            .0
        })
    }

    fn end_filling_below_minimum(&mut self, cx: &mut Context<'_>) {
        if self.planner(|planner| filling_ended::<T, P>(planner, false, true, cx)) {
            cx.waker().wake_by_ref();
        }
    }

    fn record_close(&mut self, reason: CloseReason<CloseCauseOf<T, P>>) -> bool {
        self.close(|mut closing| closing.write_reason(reason))
    }

    fn notify_close(&mut self) {
        self.close(|mut closing| closing.notify_close());
    }

    fn end_data_sending(&mut self) {
        self.close(|mut closing| closing.begin_closing());
    }

    fn end_connection(&mut self) {
        self.close(|mut closing| closing.end_connection());
    }

    fn prepare_handover(&mut self, batch: &mut DatagramBatchOf<T, P, S>, retry: bool) -> Option<Transport<T>> {
        crate::__v1_prepare_handover!(self, batch, retry, T, P, S)
    }

    fn settle_handover(
        &mut self,
        batch: &mut DatagramBatchOf<T, P, S>,
        retry: bool,
        link: &Transport<T>,
        receipt: Option<SendAcceptance<Instant<T>>>,
    ) {
        crate::__v1_settle_handover!(self, batch, retry, link, receipt);
    }

    fn sleep_for(&mut self, wait: Duration) -> <T::Clock as crate::clock::MonotonicClock>::Sleep {
        self.handover_fields(|steps| {
            steps.skip().skip().skip().next(|clock| clock.sleep_until(clock.now() + wait)).0
        })
    }
    }
}

// These implementations borrow exactly the same capability. The only
// additional obligation is that the attached plans can write the packets.
macro_rules! batch_impl {
    ([$($params:ident),*] [$($head:tt)*] [$($extra:tt)*] $body:tt) => {
        with_send_path_pos! {
            for [I, T, P, Extra];
            impl [I, T, P, Q, Own, Tokens, Early, Retained, Extra, S, Ls $(, $params)*]
                [$($head)*]
            where [
                $($extra)*
        T: Choices<Clock: 'static>,
        T::Side: Side<Own = Own>
            + StateSide<
                NewTokens = Tokens,
                OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>, VersionOf<P>> = Early,
            >,
        P: ProtocolList
            + LogicalPathKeys
            + PartStarts<T, P>
            + FeedbackSummariesOf
            + ConnectionErrorsOf
            + crate::send_strategy::SendIntentsOf
            + StreamResetsOf
            + StreamSetPositions
            + 'static,
        VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
        OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
        <P as crate::send_strategy::SendIntentsOf>::SendIntents: 'static,
        <P as FeedbackSummariesOf>::FeedbackSummaries<InstantOf<T>>:
            Alternative<FeedbackSummary<InstantOf<T>>, BasePartIndex>,
        FeedbackSummaryOf<T, P>: InjectSummary<PaddingSummary, (BasePartIndex, In<0>)>
            + 'static,
        EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
        Q: V1DriverContentLoan<T, P>
            + for<'s, 'p> GatherWithWriters<Extra::Loan<'s>, GatherPaths<'p, T, P>, <SendTypes<T, P> as SendStrategyTypes>::SendIntents>
            + V1FrameWriteLoan<T, P, Extra>
            + for<'e> WriteDatagram<T, P, crate::v1::sending::PacketSent<'e, EventsOf<T, P>, InstantOf<T>, P>>
            + nitori_driver::call::Composition<Clock = T::Clock, Priority = ConnectionPriority>
            + 'static,
        LinkPathSendPlannerOf<T, P>: Observe<crate::send_strategy::DatagramLimits> + Observe<PacketOverheads>,
        Own: Numbered + 'static,
        Tokens: 'static,
        Early: 'static,
        Retained: AdditionalRetainedFeedback<T, P>,
        Extra: SendExtraWriter,
        S: 'static,
        Ls: Clone + 'static,
        SendTypes<T, P>: HostSendStrategyTypes,
        SendStrategyOf<T, P>: 'static,
        DriverLinkPathPlannerOf<T, P>: 'static,
        PublisherOf<T, P>:
            StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
        StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
        StreamsOf<T, P>: 'static + crate::v1::streams::control::Control<
    crate::v1::CloseCauseOf<T,P>,SendTypes<T,P>,crate::protocol::StreamResetsOfParts<P>,
    crate::v1::streams::PlacementOf<T>,SendParameters=SendParametersOf<T>>,
        for<'a> PartsFrameSources<InitialPacket, P>:
            FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
        for<'a> PartsFrameSources<HandshakePacket, P>:
            FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
        for<'a> PartsFrameSources<ZeroRttPacket, P>:
            FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
        for<'a> PartsFrameSources<OneRttPacket, P>:
            FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
        for<'a> PartsFrameSources<OneRttProbePacket, P>:
            FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
        for<'a> PartsFrameSources<SettlingProbePacket, P>:
            FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
        RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
                InstantOf<T>,
                OthersOf<'a, T, P>,
                Part = CongestionPartOf<T, P>,
                SentState = S,
                LossState = Ls,
            >,
            ]
            $body
        }
    };
}

batch_impl! {
    [X] [FillWith<T, P, S, Attached<X>> for DeclaredSendPathLoan<'_, I, T, P, Q, Own, Tokens, Early, Retained, Extra, S, Ls>]
    [
        Self: SendPathPhases<T, P, S>,
        X: 'static,
        Plans<Q, X>: for<'e> WriteDatagram<T, P, crate::v1::sending::PacketSent<'e, EventsOf<T, P>, InstantOf<T>, P>>,
    ]
    {
    fn fill_with(
        &mut self,
        application: &mut Attached<X>,
        batch: &mut DatagramBatchOf<T, P, S>,
        ended: &Cell<bool>,
        cx: &mut Context<'_>,
    ) -> Result<Poll<()>, V1ConnectionErrorOf<P>> {
        poll_planned_batch_with::<T, P, S, _>(
            self, batch, ended, cx,
            |loan, batch, room, cx, fill| loan.plan_with(application, batch, room, cx, fill),
        )
    }
    }
}

batch_impl! {
    [] [FillBatchNeeds<T, P, S> for DeclaredSendPathLoan<'_, I, T, P, Q, Own, Tokens, Early, Retained, Extra, S, Ls>] []
    {
    fn now(&mut self) -> Instant<T> {
        self.handover_fields(|steps| steps.skip().skip().skip().next(|clock| clock.now()).0)
    }

    fn conditions(&mut self, now: Instant<T>) -> Option<DatagramConditions<Transport<T>>> {
        crate::__v1_evaluate_datagram!(self, now)
    }

    fn role(&mut self) -> LinkPathRoleKind {
        self.read_send_state().role
    }

    fn viable_path(&mut self) -> bool {
        self.read_viability(|steps| {
            let (usable, next) = steps.next(|list_pat![links, sides, entries, _, _, _, _, _, _]| {
                has_usable_active_path::<T, P>(&links, &sides, &entries)
            });
            usable
                || next
                    .next(|list_pat![availability, _, _]| {
                        // A connection waiting for a path keeps filling.
                        availability
                            .iter()
                            .any(|(_, list_pat![state, _])| state.deadline().is_some())
                    })
                    .0
        })
    }

    fn overheads(&mut self, max_len: usize) -> (Option<usize>, PacketOverheads) {
        self.read_overheads(|list_pat![sides, numbers, journals, initial, handshake, early, one_rtt, own, local, link]| {
            path_packet_overheads::<T, P, EmptyPos>(
                sides
                    .iter()
                    .next()
                    .map(|(_, list_pat![ids, active])| (&**ids, active.link())),
                list![numbers, journals, initial, handshake, early, one_rtt, own, local, link],
                max_len,
            )
        })
    }

    fn conditions_after(
        &mut self,
        path: EvaluateDatagramNeeds<Transport<T>>,
        measured: MeasuredDatagram,
    ) -> DatagramConditions<Transport<T>> {
        if measured.pmtu_changed {
            self.notify_pmtu_update();
        }
        self.pending_pmtu(|pending| evaluate_datagram(path, Some(measured), pending))
    }

    #[inline(always)]
    fn report(&mut self, remainder: ReportRemainder<T>) -> bool {
        crate::__v1_report_datagram_remainder!(self, remainder, T, P)
    }

    fn congestion_deadline_changed(&mut self) {
        self.notify_datagram_congestion_deadline();
    }

    fn take_published_change(&mut self) -> bool {
        self.publisher(|mut publishers| {
            publishers.iter_mut().next().is_some_and(|(_, publisher)| publisher.take_changed().is_some())
        })
    }

    fn send_intents_changed(&mut self) {
        self.notify_send_intents(|mut firing| firing.fire(()));
    }

    fn filling_ended(&mut self, blocked: bool, waits: bool, cx: &mut Context<'_>) -> bool {
        self.planner(|planner| filling_ended::<T, P>(planner, blocked, waits, cx))
    }
    fn plan_and_fill(
        &mut self,
        batch: &mut DatagramBatchOf<T, P, S>,
        room: DatagramRoom<'_, Transport<T>>,
        cx: &mut Context<'_>,
        fill: InPlace<'_, T>,
    ) -> Poll<PlannedDatagram<Option<ReportRemainder<T>>>> {
        self.plan_with(&mut (), batch, room, cx, fill)
    }
    }
}

batch_impl! {
    [] [DeclaredSendPathLoan<'_, I, T, P, Q, Own, Tokens, Early, Retained, Extra, S, Ls>] []
    {
    /// Plan and fill datagrams under one fill loan, reporting each as far as
    /// the loan allows, for as long as nothing needs another loan.
    fn plan_with<A: Attach<Q, P>>(
        &mut self,
        application: &mut A,
        batch: &mut DatagramBatchOf<T, P, S>,
        room: DatagramRoom<'_, Transport<T>>,
        cx: &mut Context<'_>,
        fill: InPlace<'_, T>,
    ) -> Poll<PlannedDatagram<Option<ReportRemainder<T>>>>
    where
        A::Plans: for<'e> WriteDatagram<T, P, crate::v1::sending::PacketSent<'e, EventsOf<T, P>, InstantOf<T>, P>>,
    {
        let InPlace {
            previous,
            carry,
            congestion_deadline,
            ended,
        } = fill;
        let challenge_due = self.validation_due(|v| v.is_some_and(PathValidation::is_due));
        let mut staged = challenge_due.then(PathValidationOf::<T>::for_challenge_write);
        let mut result = self.fill_fields(|list_pat![
            at,
            over,
            mut sending,
            list_pat![
                mut streams,
                list_pat![timers, clock],
                mut open,
                own,
                tokens,
            ],
            extension,
            numbers,
            initial,
            handshake,
            zero_rtt,
            one_rtt,
            sent,
            list_pat![usage,quic_bit],
            mut factories,
            events,
            mut entries,
            peer,
            thresholds,
            confirmed,
            connection_id_deadlines,
            shared_send_inputs,
            mut sides,
            mut logical,
            local,
        ]| {
            // Only ordinary packets require the open node. Closing copies
            // and receipts for previously sealed datagrams use other loans.
            let Some((_, list_pat![core, publisher])) = sending.iter_mut().next() else {
                return Poll::Ready(PlannedDatagram::Fill(None));
            };
            let Some(((_, list_pat![crypto, protection]), (_, factory))) =
                open.iter_mut().next().zip(factories.iter_mut().next())
            else {
                return Poll::Ready(PlannedDatagram::Fill(None));
            };
            let path = child_key_step::<kind::Connection<T, P>, kind::PathEntry<T, P>, _>(at.route())
                .expect("the send path has a logical parent")
                .key;
            let hold_ecn = sibling_marks_outstanding::<T, P>(&logical, path, &over);
            // The recoveries leave the paths for the loan, so that the
            // writers can borrow the paths beside the filled one's recovery.
            let mut recovery = take_recoveries(&mut logical, path, &over)
                .map(|(current, peers)| select_send_recovery(factory, current, peers));
            let mut extension = Extra::extract_extra(extension);
            let granularity = threshold_granularity(thresholds);
            let peer = *peer;
            let now = room.at;
            let mut conditions = DatagramConditions {
                link: room.link.clone(),
                limits: room.limits,
            };
            let mut overheads = room.overheads;
            let mut shortest = room.shortest;
            // The link's largest datagram, read once for the later datagrams of
            // this loan. A change meanwhile is met as one after a read is: the
            // link refuses what is too large, and the next loan reads anew.
            let mut ceiling = None;
            // A writer can end the path's sending with the frame it writes
            // (RFC 10069 §3.4): no later datagram of this loan follows, and
            // the caller fills none after the loan.
            // The sender checked for its send side at the start of this poll,
            // and the tree does not change within it; without one, it fills
            // nothing.
            split_paths(&mut logical, &mut sides, path, &over, Some(&room.limits), |carrier, mut others| {
            let OwnPath {
                planner,
                role,
                active_link,
                response,
                probe_pings,
                pmtu_probe,
                close,
                registrar,
                local_ids,
                journals,
                obligations,
                key_phase,
                ack_waker,
                ids,
            } = carrier;
            loop {
                let room = DatagramRoom {
                    link: &conditions.link,
                    at: now,
                    limits: conditions.limits,
                    overheads,
                    shortest,
                };
                let mut writer = V1FrameWriterLoan::<T, P, _> {
                    streams: streams.as_deref_mut(),
                    publisher,
                    ack: list![
                        &mut *journals,
                        &mut *obligations,
                        &mut *key_phase,
                        list![&mut *timers, ack_waker],
                        clock,
                    ],
                    crypto: &mut **crypto,
                    role,
                    link: over.clone(),
                    active_link,
                    response: &mut *response,
                    probe_pings: &mut *probe_pings,
                    pmtu_probe: &mut *pmtu_probe,
                    protection,
                    validation: staged.as_mut(),
                    ids: &mut *ids,
                    local_ids: &mut *local_ids,
                    own: &mut *own,
                    tokens: &mut *tokens,
                    others: others.reborrow(),
                    extension: Extra::reborrow_loan(&mut extension),
                    sending: SendingPath::new(path, ended),
                };
                let planned = {
                    let list_pat![journals, acks, _, _, _] = &writer.ack;
                    let contents: GatherV1Content<'_, T, P> = list![
                        &**acks,
                        &**journals,
                        Some(&*writer.crypto),
                        &*writer.own,
                        &*writer.tokens,
                        Some(&*writer.ids),
                        &*writer.local_ids,
                        &*writer.probe_pings,
                        &*writer.response,
                        &*writer.pmtu_probe,
                        writer.validation.as_deref(),
                        close
                    ];
                    let paths = GatherPaths {
                        own_key: path,
                        own: PathReading {
                            logical: Some(LogicalPathReading {
                                local_ids: &*writer.local_ids,
                                journals: &**journals,
                                obligations: &**acks,
                                active: has_usable_active_link(writer.active_link),
                            }),
                            ids: Some(&*writer.ids),
                        },
                        others: writer.others.reborrow(),
                        confirmation: confirmed,
                    };
                    poll_with_contents::<T, P>(
                        &mut *planner,
                        core,
                        &mut *writer.publisher,
                        |out| Q::gather_with_writers(&writer.extension, &paths, out, |out| {
                            <Q as crate::v1::send::pending_driver::DriverContentPlans<_>>::Branches::each(
                                &mut Q::into_content_loan(contents), out,
                            );
                        }),
                        room.limits,
                        room.overheads,
                        cx,
                    )
                };
                let filled = match planned {
                    Poll::Pending => {
                        // The planner has nothing for this datagram: sending
                        // is limited by the application if the window, pacing
                        // and the amplification limit each leave room for one
                        // (RFC 9002 §7.8). `room.limits` are this datagram's
                        // conditions, measured after the ones sealed before
                        // it in this loan.
                        if let Some(recovery) = recovery.as_mut() {
                            recovery.state.flight.enter_app_limited(&room.limits);
                        }
                        return Poll::Pending;
                    }
                    Poll::Ready(PlannedDatagram::ResendClose) => {
                        return Poll::Ready(PlannedDatagram::ResendClose);
                    }
                    // blocks, not closures, which would carry all they use along
                    Poll::Ready(PlannedDatagram::Fill(mut plan)) => 'filled: {
                        let Some(leading) = plan.leading_content() else {
                            drop(writer);
                            break 'filled None;
                        };
                        let prepared = prepare_datagram::<T, _>(
                            writer.ids,
                            local,
                            writer.own,
                            writer.pmtu_probe,
                            over.clone(),
                            writer.active_link.link(),
                            writer.role,
                            leading,
                            plan.goes_as_path_challenge(),
                            &room,
                        );
                        let Some(prepared) = prepared else {
                            drop(writer);
                            break 'filled None;
                        };
                        let repeating = repeat_crypto::<T>(writer.probe_pings, writer.crypto);
                        let mut sources = application.attach(Q::into_write_loan(writer));
                        let entry = entries
                            .get_mut(&over)
                            .map(|list_pat![_, facts, credit]| (*facts, &mut **credit));
                        let filled = if let Some((facts, amplification)) = entry {
                            fill_datagram::<
                                T,
                                P,
                                A::Plans,
                                _,
                                S,
                                (BasePartIndex, In<0>),
                            >(
                                FillDatagramNeeds {
                                    state: list![
                                        path.clone(),
                                        over.clone(),
                                        &mut *numbers,
                                        &*initial,
                                        &*handshake,
                                        &*zero_rtt,
                                        &*one_rtt,
                                        &mut *sent,
                                        &mut *usage,&mut *quic_bit
                                    ],
                                    events: &mut *events,
                                    amplification,
                                    facts,
                                    recovery: recovery.as_mut().map(SendRecoveryFields::reborrow),
                                },
                                &mut sources,
                                batch,
                                &mut plan,
                                room,
                                prepared,
                                DatagramMarking {
                                    peer,
                                    granularity,
                                    hold_ecn,
                                },
                            )
                        } else {
                            None
                        };
                        if repeating {
                            Q::clear_writer_repeats(A::writer(&mut sources));
                        }
                        filled
                    }
                };
                let Some(filled) = filled else {
                    return Poll::Ready(PlannedDatagram::Fill(None));
                };
                // The report retires the pending probes. Charge their permit
                // before measuring the next datagram, even inside the window.
                if let Some(current) = recovery.as_mut()
                    && current.state.flight.probe_permits() > 0
                    && filled.needs_probe_permit_charge(probe_pings)
                {
                    current.state.flight.use_probe_permit();
                }
                let remainder = report_in_place(
                    filled,
                    ReportColumns {
                        ids: &mut *ids,
                        registrar: &mut *registrar,
                        probe_pings: &mut *probe_pings,
                        validation: staged.as_mut(),
                    },
                    ReportNotices {
                        connection_id_deadlines,
                        shared_send_inputs,
                        congestion_deadline: &mut *congestion_deadline,
                    },
                );
                // Past this point the loan ends with the datagram, and the
                // outer loop goes on from the same state.
                let stop = ended.get()
                    || !remainder.is_empty()
                    || batch.len() == *previous
                    || batch.is_full();
                let done = move || Poll::Ready(PlannedDatagram::Fill(Some(remainder)));
                if stop {
                    return done();
                }
                // The conditions of `__v1_evaluate_datagram!` for the next datagram.
                let Some(list_pat![link, facts, credit]) = entries.get(&over) else {
                    return done();
                };
                let ceiling =
                    *ceiling.get_or_insert_with(|| link.max_datagram_size().ok());
                let needs = EvaluateDatagramNeeds::with_ceiling(
                    &link.0, ceiling, facts, credit, peer, role, confirmed,
                );
                let Some(current) = recovery.as_mut() else {
                    return done();
                };
                let measured = current.reborrow().measure(&needs, now);
                if measured.congestion_changed {
                    *congestion_deadline = true;
                }
                if measured.pmtu_changed {
                    *carry = Some(Carried::Measured {
                        path: needs,
                        measured,
                    });
                    return done();
                }
                let next = evaluate_datagram(needs, Some(measured), &mut *pmtu_probe);
                if !next.limits.supports_minimum() {
                    *carry = Some(Carried::Conditions(next));
                    return done();
                }
                (shortest, overheads) = path_packet_overheads::<T, P, EmptyPos>(
                    Some((&*ids, active_link.link())),
                    list![
                        &*numbers,
                        &*sent,
                        &*initial,
                        &*handshake,
                        &*zero_rtt,
                        &*one_rtt,
                        &*own,
                        &*local,
                        over.clone()
                    ],
                    next.limits
                        .capacity_for(sakuya_wire_v1::frame::write::FlightClass::AckOnly),
                );
                conditions = next;
                *previous = batch.len();
            }
            })
            .unwrap_or(Poll::Ready(PlannedDatagram::Fill(None)))
        });
        if let Some(challenge) = staged
            .as_mut()
            .and_then(PathValidation::take_staged_challenge)
        {
            self.validation_mut(|v| {
                if let Some(v) = v {
                    v.commit_staged_challenge(challenge);
                }
            });
        }
        if let Poll::Ready(PlannedDatagram::Fill(Some(remainder))) = &mut result
            && remainder.effects.discard_initial
        {
            // The first client Handshake packet retires Initial during this
            // fill. Let retirement see the whole batch, including any probes
            // taken back after a partial receipt. Only the other spaces'
            // charges come back for the rest of the fill.
            self.hold_charges(batch, false);
            // Consume the notices once, leaving only the stop decision for
            // the outer planning loop.
            let report = ReportRemainder::<T> {
                at: remainder.at,
                max_ack_delay: remainder.max_ack_delay,
                effects: core::mem::take(&mut remainder.effects),
            };
            remainder.effects.blocked = self.report(report);
            self.restore_charges(batch);
        }
        result
    }
    }
}
