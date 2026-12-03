//! Consume the short loans in the native sender's order.

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_declared_send_phases {
    (
        [$q:ident], [$($t:tt)+], [$($p:tt)+], [$($owner:tt)+];
        empty_content [$($empty_content:ty),*];
        empty_writers [$($empty_writers:ty),*];
    ) => {
        const _: () = {
            use ::core::{num::NonZeroUsize, task::{Context, Poll}};
            use ::nitori_driver::{capability::{BranchOwner, ContributionOf, DispatchBranch, EachRun, EmptyBranch},
                driver::child_key_step, need::EmptyPos,
                nitori_hetero::{list, list_pat}, structure::KeyAddress,
            };
            use ::sakuya_link::SendAcceptance;
            use ::sakuya_stream_v1::connection::CloseReason;
            use ::sakuya_wire::parts::In;
            use ::sakuya_wire_v1::connection_id::ConnectionId;
            use $crate::{
                frame_source::driver::FrameWritePlans,
                send_strategy::{DriverContent, PacketOverheads, PlannedDatagram, SendStrategyTypes},
                v1::{
                    CloseCauseOf, aead_usage::AeadLimitReachedError,
                    close::roles_driver::{CloseDisposition, close_rtt_estimate},
                    send::{SendTypes, V1FrameWriterLoan},
                    sending::{
                        DatagramBatchOf,
                        accepted_driver::AcceptDatagrams,
                        close_copies_driver::{FillCloseCopies, poll_close_copies},
                        conditions_driver::{
                            DatagramConditions, EvaluateDatagramNeeds, SendRecoveryFields, supports_minimum,
                            with_send_recovery,
                        },
                        fill_datagram_driver::{DatagramRoom, FilledDatagram},
                        give_up_driver::PendingDatagram,
                        key_update_driver::{SendKeyUpdateFields, report_send_key_update},
                        planned_batch::{
                            FillBatchNeeds, PlannedDatagramFields, filling_ended, poll_planned_batch,
                            threshold_granularity,
                        },
                        send_path::{SendPathPhases, SendPathState},
                    },
                    send_planning::path_packet_overheads,
                },
            };
            use $crate::v1::send::pending_driver::{DriverContents, DriverContentPlans, GatherV1Content};

            type SendChoices = $($t)+;
            type SendProtocol = $($p)+;
            type Instant = InstantOf<SendChoices>;
            type Transport = <SendChoices as ConnectionChoices>::Link;
            type Sent = SentStateOf<SendChoices, SendProtocol>;
            type Lost = LossStateOf<SendChoices, SendProtocol>;
            type Batch = DatagramBatchOf<SendChoices, SendProtocol, Sent>;
            type FillFields<'a> = PlannedDatagramFields<
                'a, SendChoices, SendProtocol, V1FrameWriterLoan<'a, SendChoices, SendProtocol>,
            >;
            type Root = kind::Connection<SendChoices, SendProtocol>;
            type Path = kind::LogicalPath<SendChoices, SendProtocol>;
            type Timer = ::nitori_driver_timer::Part<$q>;
            type Intents = <SendTypes<SendChoices, SendProtocol> as SendStrategyTypes>::SendIntents;

            pub struct Gather;

            impl BranchOwner for Gather {
                type Part = $($owner)+;
            }

            impl DispatchBranch<GatherV1Content<'_, SendChoices>, (), &mut DriverContent<Intents>, ()> for Gather {
                fn run(fields: &mut GatherV1Content<'_, SendChoices>, (): (), content: &mut DriverContent<Intents>) {
                    <ContributionOf<$($owner)+, DriverContents, $q> as EachRun<
                        DriverContents, DriverContent<Intents>,
                    >>::each_run::<EmptyPos>(*fields, content);
                }
            }

            impl DriverContentPlans<Intents> for $q {
                type Loan<'t> = GatherV1Content<'t, SendChoices>;
                type Branches = List![Gather, $(EmptyBranch<$empty_content>,)* EmptyBranch<Timer>];
            }

            impl FrameWritePlans<SendProtocol> for $q {
                type Loan<'t> = V1FrameWriterLoan<'t, SendChoices, SendProtocol>;
                type Branches = List![
                    ContributionOf<$($owner)+, FrameWriters, $q>, $(EmptyBranch<$empty_writers>),*
                ];
            }

            impl DeclaredSendPathLoan<'_, SendLoanPosition> {
                fn read_send_state(&mut self) -> SendPathState<Instant> {
                    self.read_state(|list_pat![ids, role, clock]| SendPathState {
                        retry: ids.retry_source(), role: *role, now: clock.now(),
                    })
                }

                /// Lend the current recovery with its peers in storage order.
                pub fn send_recovery<R>(
                    &mut self,
                    run: impl for<'a> FnOnce(Option<SendRecoveryFields<'a, SendChoices, SendProtocol>>) -> R,
                ) -> R {
                    self.recovery_fields(|list_pat![factory, members]| {
                        with_send_recovery::<SendChoices, SendProtocol, _>(factory, members, run)
                    })
                }

                /// Read the live link path's datagram limits and amplification credit.
                pub fn path_facts<R>(&mut self, run: impl FnOnce(EvaluateDatagramNeeds<Transport>) -> R) -> R {
                    self.read_datagram_facts(|list_pat![over, peer, role, confirmed, entries]| {
                        // A live path retains its link entry throughout a send batch.
                        let list_pat![link, facts, credit] = entries.get(&over)
                            .expect("the live send path must have a matching link entry");
                        run(EvaluateDatagramNeeds::new(&link.0, facts, credit, *peer, role.kind(), *confirmed))
                    })
                }

                /// Lend the packet writers and the selected recovery for one datagram.
                pub fn plan_and_fill_fields<R>(
                    &mut self,
                    run: impl for<'a> FnOnce(FillFields<'a>) -> R,
                ) -> R {
                    self.fill_fields(|list_pat![
                        at, over, planner, core,
                        list_pat![
                            streams, publisher, ack, crypto, role, response, probe_pings, pmtu_probe,
                            protection, validation, ids, own, tokens,
                        ],
                        close, numbers, initial, handshake, zero_rtt, one_rtt, sent, usage,
                        factory, members, events, mut entries, peer, thresholds,
                    ]| {
                        let path = child_key_step::<Root, Path, _>(at.route())
                            .expect("the send path has a logical parent")
                            .key;
                        let hold_ecn = members.iter().any(|(list_pat![key, link], list_pat![_, _, _, _, ecn])| {
                            key == path && link != &over && ecn.marked_outstanding() > 0
                        });
                        let entry = entries.get_mut(&over).map(|list_pat![facts, credit]| (*facts, &mut **credit));
                        with_send_recovery::<SendChoices, SendProtocol, _>(factory, members, |recovery| {
                            let fields = PlannedDatagramFields::<SendChoices, SendProtocol, _> {
                                planner, core,
                                writer: V1FrameWriterLoan {
                                    streams, publisher, ack, crypto, role, response, probe_pings, pmtu_probe,
                                    protection, validation, ids, own, tokens,
                                },
                                close, over: over.clone(),
                                packet: list![path.clone(), over, numbers, initial, handshake, zero_rtt, one_rtt, sent, usage],
                                recovery, events, entry, peer: *peer,
                                granularity: threshold_granularity(thresholds),
                                hold_ecn,
                            };
                            run(fields)
                        })
                    })
                }

                fn accept_fields<R>(&mut self, run: impl FnOnce(AcceptDatagrams<'_, SendChoices, SendProtocol>) -> R) -> R {
                    self.accept_columns(|list_pat![rejection, peer, journals, recovery, first, numbers, validation, idle]| {
                        run(AcceptDatagrams {
                            rejection, peer: *peer, journals,
                            recovery: recovery.map(|list_pat![loss, ecn]| (loss, ecn)),
                            first, numbers, validation, idle,
                        })
                    })
                }

                /// Settle the accepted prefix of the handed-over datagram batch.
                pub fn accept_datagrams(
                    &mut self,
                    batch: &mut Batch,
                    receipt: SendAcceptance<Instant>,
                    now: Instant,
                    ceiling: Option<usize>,
                ) {
                    $crate::__v1_accept_datagrams!(
                        self, batch, receipt, now, ceiling, SendChoices, SendProtocol, Sent, Lost
                    )
                }
            }

            impl SendPathPhases<SendChoices, SendProtocol, Sent> for DeclaredSendPathLoan<'_, SendLoanPosition> {
                fn sending_limits(&mut self) -> Option<NonZeroUsize> {
                    Some(self.read_limits(|limits| limits.max_datagrams_per_send))
                }

                fn send_state(&mut self) -> Option<SendPathState<Instant>> {
                    Some(self.read_send_state())
                }

                fn give_up(
                    &mut self,
                    datagrams: impl IntoIterator<Item = PendingDatagram<SendChoices, SendProtocol, Sent>>,
                    now: Instant,
                    link_ceiling: Option<usize>,
                ) {
                    use $crate::v1::sending::give_up_driver::{GiveUpDatagrams, give_up_datagrams};
                    let unsent = self.unsent_fields(
                        |list_pat![rejection, peer, thresholds, rtt, journals, feedback]| {
                            give_up_datagrams::<SendChoices, SendProtocol, _, Sent>(
                                GiveUpDatagrams {
                                    rejection, peer: *peer, thresholds, rtt, journals, feedback,
                                },
                                datagrams,
                                now,
                            )
                        },
                    );
                    $crate::__v1_give_up_datagrams!(@settle self, unsent, now, link_ceiling);
                }

                fn seal_close(&mut self, now: Instant) {
                    $crate::v1::close_packet::seal_driver::seal_close::<SendChoices, SendProtocol>(self, now);
                }

                fn fill_close_copies(&mut self, batch: &mut Batch, cx: &mut Context<'_>) -> Poll<()> {
                    let filled = self.close_copies_fields(|list_pat![core, publisher, planner, packet, over, mut entries]| {
                        let entry = entries.get_mut(&over).map(|list_pat![facts, credit]| (*facts, &mut **credit));
                        poll_close_copies(
                            FillCloseCopies::<SendChoices, SendProtocol> { core, publisher, planner, packet, entry },
                            batch,
                            cx,
                        )
                    });
                    if filled.credit_changed {
                        self.amplification_notice(|mut firing| firing.fire(()));
                    }
                    filled.ready
                }

                fn prepare_keys(&mut self, now: Instant) -> Result<(), AeadLimitReachedError> {
                    let generation = self.prepare_key(|steps| {
                        let (updated, steps) = steps.next(
                            |list_pat![keys, usage, phases, journals, confirmed, thresholds, peer, rtts]| {
                                SendKeyUpdateFields::<SendChoices, SendProtocol> {
                                    keys, usage, phases, journals, confirmed, thresholds, peer,
                                }.prepare(now, rtts.iter().map(|(_, rtt)| close_rtt_estimate::<Instant, _>(rtt)))
                            },
                        );
                        let Some(updated) = updated? else { return Ok(None) };
                        steps.next(|mut firing| firing.fire(updated.peer_delay));
                        Ok(Some(updated.generation))
                    })?;
                    if let Some(generation) = generation {
                        self.reports(|events| report_send_key_update::<SendChoices, SendProtocol>(events, now, generation));
                    }
                    Ok(())
                }

                fn fill_batch(
                    &mut self,
                    batch: &mut Batch,
                    cx: &mut Context<'_>,
                ) -> Result<Poll<()>, $crate::v1::error::V1ConnectionErrorOf<SendProtocol>> {
                    poll_planned_batch(self, batch, cx)
                }

                fn record_close(&mut self, reason: CloseReason<CloseCauseOf<SendChoices, SendProtocol>>) -> bool {
                    self.close(|mut closing| closing.write_reason(reason))
                }

                fn notify_close(&mut self) {
                    self.close(|mut closing| closing.notify_close());
                }

                fn end_data_sending(&mut self) {
                    self.close(|mut closing| closing.begin_closing());
                }

                fn prepare_handover(&mut self, batch: &mut Batch, retry: Option<ConnectionId>) -> Option<Transport> {
                    $crate::__v1_prepare_handover!(self, batch, retry, SendChoices, SendProtocol, Sent)
                }

                fn settle_handover(
                    &mut self,
                    batch: &mut Batch,
                    retry: Option<ConnectionId>,
                    link: &Transport,
                    receipt: Option<SendAcceptance<Instant>>,
                ) {
                    $crate::__v1_settle_handover!(self, batch, retry, link, receipt);
                }
            }

            impl FillBatchNeeds<SendChoices, SendProtocol, Sent> for DeclaredSendPathLoan<'_, SendLoanPosition> {
                fn now(&mut self) -> Instant {
                    self.handover_fields(|steps| steps.skip().skip().skip().next(|clock| clock.now()).0)
                }

                fn conditions(&mut self, now: Instant) -> Option<DatagramConditions<Transport>> {
                    $crate::__v1_evaluate_datagram!(self, now)
                }

                fn role(&mut self) -> LinkPathRole<Instant> {
                    self.read_send_state().role
                }

                fn viable_path(&mut self) -> bool {
                    self.read_viability(|list_pat![links, recoveries, entries]| {
                        links.iter().any(|(key, role)| match role {
                            LinkPathRole::Candidate => true,
                            LinkPathRole::Active => {
                                let list_pat![_, over] = key;
                                let Some(link) = entries.get(over) else { return false };
                                supports_minimum::<SendChoices, _>(&link.0, recoveries.get(key).copied())
                            }
                            _ => false,
                        })
                    })
                }

                fn overheads(&mut self, max_len: usize) -> (Option<usize>, PacketOverheads) {
                    self.read_overheads(|fields| path_packet_overheads::<SendChoices, SendProtocol, EmptyPos>(fields, max_len))
                }

                fn plan_and_fill(
                    &mut self,
                    batch: &mut Batch,
                    room: DatagramRoom<'_, Transport>,
                    cx: &mut Context<'_>,
                ) -> Poll<PlannedDatagram<Option<FilledDatagram<SendChoices>>>> {
                    self.plan_and_fill_fields(|fields| {
                        $crate::__v1_poll_plan_and_fill!(
                            fields, batch, room, cx, SendChoices, SendProtocol, $q, Sent, (In<0>, In<0>)
                        )
                    })
                }

                fn report(&mut self, filled: FilledDatagram<SendChoices>) -> bool {
                    $crate::__v1_report_filled_datagram!(self, filled, SendChoices, SendProtocol)
                }

                fn take_published_change(&mut self) -> bool {
                    self.publisher(|publisher| publisher.take_changed().is_some())
                }

                fn send_intents_changed(&mut self) {
                    self.notify_send_intents(|mut firing| firing.fire(()));
                }

                fn filling_ended(&mut self, blocked: bool, waits: bool, cx: &mut Context<'_>) -> bool {
                    self.planner(|planner| filling_ended::<SendChoices, SendProtocol>(planner, blocked, waits, cx))
                }
            }

            // Match the field methods used by the common fill report. The
            // surrounding phase established these nodes are live.
            impl DeclaredSendPathLoan<'_, SendLoanPosition> {
                fn connection_id_deadlines_changed(&mut self) {
                    self.cid_deadline_notice(|mut firing| firing.fire(()));
                }

                fn notify_congestion_update(&mut self, peer: Option<usize>) {
                    self.congestion_deadline_notice(|mut firing| firing.fire(peer));
                    self.congestion_changed(|mut firing| firing.fire(()));
                }

                fn notify_pmtu_update(&mut self) {
                    self.pmtu_deadline_notice(|mut firing| firing.fire(()));
                    self.pmtu_concluded(|mut firing| firing.fire(()));
                }

                fn notify_probe_timeout(&mut self, peer: RecoveryPeerLimits) {
                    if self.has_recovery(|recovery| recovery.is_some()) {
                        self.probe_timeout_notice(|mut firing| firing.fire(peer));
                    }
                }

                fn notify_datagram_credit(&mut self) {
                    self.amplification_notice(|mut firing| firing.fire(()));
                }

                fn notify_datagram_congestion_deadline(&mut self, peer: Option<usize>) {
                    self.congestion_deadline_notice(|mut firing| firing.fire(peer));
                }

                fn notify_datagram_crypto(&mut self) {
                    self.crypto_notice(|mut firing| firing.fire(()));
                }
            }
        };
    };
}
