//! Consume the short loans in the native sender's order.

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_declared_send_phases {
    (
        [$q:ty], [$($t:tt)+], [$($p:tt)+], [$($owner:tt)+];
        empty_content_before [$([$($empty_before:tt)+]),*];
        empty_content_after [$([$($empty_after:tt)+]),*];
        empty_writers [$($empty_writers:ty),*];
        writer_before [$([$($before:tt)+] [$before_part:ty] $before_writer:tt),*];
        writer_after [$([$($after:tt)+] [$after_part:ty] $after_writer:tt),*];
        writer_extension $extension_writer:tt;
    ) => {
        $crate::__v1_declared_send_phases! {
            @gen [[] [] [] []];
            [$q], [$($t)+], [$($p)+], [$($owner)+];
            empty_content_before [$([$($empty_before)+]),*];
            empty_content_after [$([$($empty_after)+]),*];
            empty_writers [$($empty_writers),*];
            writer_before [$([$($before)+] [$before_part] $before_writer),*];
            writer_after [$([$($after)+] [$after_part] $after_writer),*];
            writer_extension $extension_writer;
        }
    };
    (
        @gen [[$($g_decl_trail:tt)*] [$($g_decl_lead:tt)*] [$($g_args:tt)*] [$($g_args_lead:tt)*]];
        [$q:ty], [$($t:tt)+], [$($p:tt)+], [$($owner:tt)+];
        empty_content_before [$([$($empty_before:tt)+]),*];
        empty_content_after [$([$($empty_after:tt)+]),*];
        empty_writers [$($empty_writers:ty),*];
        writer_before [$([$($before:tt)+] [$before_part:ty] $before_writer:tt),*];
        writer_after [$([$($after:tt)+] [$after_part:ty] $after_writer:tt),*];
        writer_extension $extension_writer:tt;
    ) => {
        const _: () = {
            use ::core::{num::NonZeroUsize, task::{Context, Poll, Waker}};
            use $crate::composition::__private::nitori_driver::{capability::{BranchOwner, ContributionOf, DispatchBranch, EachRun, EmptyBranch},
                driver::child_key_step, need::EmptyPos,
                nitori_hetero::{list, list_pat}, structure::KeyAddress,
            };
            use $crate::composition::__private::sakuya_link::SendAcceptance;
            use ::sakuya_stream_v1::connection::CloseReason;
            use ::sakuya_wire::parts::In;
            use ::sakuya_wire_v1::connection_id::ConnectionId;
            use $crate::{
                frame_source::driver::FrameWritePlans,
                send_strategy::{DriverContent, PacketOverheads, PlannedDatagram, SendStrategyTypes},
                v1::{
                    CloseCauseOf, aead_usage::AeadLimitReachedError,
                    close::roles_driver::CloseDisposition,
                    send::{SendTypes, V1FrameWriterLoan},
                    sending::{
                        DatagramBatchOf,
                        accepted_driver::AcceptDatagrams,
                        close_copies_driver::{FillCloseCopies, poll_close_copies},
                        conditions_driver::{
                            DatagramConditions, EvaluateDatagramNeeds, SendRecoveryFields, has_viable_path,
                            with_send_recovery,
                        },
                        fill_datagram_driver::{DatagramRoom, FilledDatagram},
                        give_up_driver::PendingDatagram,
                        handover_driver::WakePendingHandover,
                        key_update_driver::{prepare_sending_key, report_send_key_update},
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

            type SendProtocol = $($p)+;
            type Instant<T> = InstantOf<T>;
            type Transport<T> = <T as ConnectionChoices>::Link;
            type Sent<T> = SentStateOf<T, SendProtocol>;
            type Lost<T> = LossStateOf<T, SendProtocol>;
            type Batch<T> = DatagramBatchOf<T, SendProtocol, Sent<T>>;
            type PacketWriter<'a, T> = V1FrameWriterLoan<
                'a, T, SendProtocol,
                $crate::__v1_declared_send_phases!(@extra_type ['a] $extension_writer),
            >;
            type FillFields<'a, T> = PlannedDatagramFields<'a, T, SendProtocol, PacketWriter<'a, T>>;
            type Root<T> = kind::Connection<T, SendProtocol>;
            type Path<T> = kind::LogicalPath<T, SendProtocol>;
            type Intents<T> = <SendTypes<T, SendProtocol> as SendStrategyTypes>::SendIntents;

            $crate::__v1_declared_send_phases! { @gather_marker [[$($g_decl_trail)*]] [$q] }

            impl<$($g_decl_trail)*> BranchOwner for Gather $($g_args)* {
                type Part = $($owner)+;
            }

            impl<$($g_decl_trail)*> DispatchBranch<GatherV1Content<'_, $($t)+>, (), &mut DriverContent<Intents<$($t)+>>, ()> for Gather $($g_args)* {
                fn run(fields: &mut GatherV1Content<'_, $($t)+>, (): (), content: &mut DriverContent<Intents<$($t)+>>) {
                    <ContributionOf<$($owner)+, DriverContents, $q> as EachRun<
                        DriverContents, DriverContent<Intents<$($t)+>>,
                    >>::each_run::<EmptyPos>(*fields, content);
                }
            }

            impl<$($g_decl_trail)*> DriverContentPlans<Intents<$($t)+>> for $q {
                type Loan<'t> = GatherV1Content<'t, $($t)+>;
                type Branches = List![
                    $(EmptyBranch<$($empty_before)+>,)* Gather $($g_args)*,
                    $(EmptyBranch<$($empty_after)+>,)* EmptyBranch<$crate::composition::__private::nitori_driver_timer::Part<$q>>,
                ];
            }

            $crate::__v1_declared_send_phases! { @check_extra_writer [[$($g_decl_trail)*]] [$q] $extension_writer }

            impl<$($g_decl_trail)*> FrameWritePlans<SendProtocol> for $q {
                type Loan<'t> = PacketWriter<'t, $($t)+>;
                type Branches = List![
                    $($crate::__v1_declared_send_phases!(@branch [$q] [$($before)+] [$before_part] $before_writer),)*
                    ContributionOf<$($owner)+, FrameWriters, $q>,
                    $($crate::__v1_declared_send_phases!(@branch [$q] [$($after)+] [$after_part] $after_writer),)*
                    $(EmptyBranch<$empty_writers>),*
                ];
            }

            impl<$($g_decl_trail)*> DeclaredSendPathLoan<'_, __sakuya_send_loan_position!() $($g_args_lead)*> {
                fn read_send_state(&mut self) -> SendPathState<Instant<$($t)+>> {
                    self.read_state(|list_pat![ids, role, clock]| SendPathState {
                        retry: ids.retry_source(), role: *role, now: clock.now(),
                    })
                }

                /// Lend the current recovery with its peers in storage order.
                pub fn send_recovery<R>(
                    &mut self,
                    run: impl for<'a> FnOnce(Option<SendRecoveryFields<'a, $($t)+, SendProtocol>>) -> R,
                ) -> R {
                    self.recovery_fields(|list_pat![factory, members]| {
                        with_send_recovery::<$($t)+, SendProtocol, _>(factory, members, run)
                    })
                }

                /// Read the live link path's datagram limits and amplification credit.
                pub fn path_facts<R>(&mut self, run: impl FnOnce(EvaluateDatagramNeeds<Transport<$($t)+>>) -> R) -> R {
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
                    run: impl for<'a> FnOnce(FillFields<'a, $($t)+>) -> R,
                ) -> R {
                    self.fill_fields(|list_pat![
                        at, over, planner, core,
                        list_pat![
                            streams, publisher, ack, crypto, role, response, probe_pings, pmtu_probe,
                            protection, validation, ids, own, tokens,
                        ],
                        extension, close, numbers, initial, handshake, zero_rtt, one_rtt, sent, usage,
                        factory, members, events, mut entries, peer, thresholds,
                    ]| {
                        let path = child_key_step::<Root<$($t)+>, Path<$($t)+>, _>(at.route())
                            .expect("the send path has a logical parent")
                            .key;
                        let hold_ecn = members.iter().any(|(list_pat![key, link], list_pat![_, _, _, _, ecn])| {
                            key == path && link != &over && ecn.marked_outstanding() > 0
                        });
                        let entry = entries.get_mut(&over).map(|list_pat![facts, credit]| (*facts, &mut **credit));
                        with_send_recovery::<$($t)+, SendProtocol, _>(factory, members, |recovery| {
                            let fields = PlannedDatagramFields::<$($t)+, SendProtocol, _> {
                                planner, core,
                                writer: V1FrameWriterLoan {
                                    streams, publisher, ack, crypto, role, response, probe_pings, pmtu_probe,
                                    protection, validation, ids, own, tokens,
                                    extension: $crate::__v1_declared_send_phases!(@extra_loan extension $extension_writer),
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

                fn accept_fields<R>(&mut self, run: impl FnOnce(AcceptDatagrams<'_, $($t)+, SendProtocol>) -> R) -> R {
                    self.accept_columns(|list_pat![rejection, peer, journals, recovery, first, numbers, validation, idle, clock]| {
                        run(AcceptDatagrams {
                            rejection, peer: *peer, journals,
                            recovery: recovery.map(|list_pat![loss, ecn]| (loss, ecn)),
                            first, numbers, validation, idle, clock,
                        })
                    })
                }

                /// Settle the accepted prefix of the handed-over datagram batch.
                pub fn accept_datagrams(
                    &mut self,
                    batch: &mut Batch<$($t)+>,
                    receipt: SendAcceptance<Instant<$($t)+>>,
                    now: Instant<$($t)+>,
                    ceiling: Option<usize>,
                ) {
                    $crate::__v1_accept_datagrams!(
                        self, batch, receipt, now, ceiling, $($t)+, SendProtocol, Sent<$($t)+>, Lost<$($t)+>
                    )
                }
            }

            impl<$($g_decl_trail)*> WakePendingHandover for DeclaredSendPathLoan<'_, __sakuya_send_loan_position!() $($g_args_lead)*> {
                fn wake_handover_on_role_change(&mut self, waker: &Waker) {
                    self.planner(|planner| planner.keep_send_waker(waker));
                }
            }

            impl<$($g_decl_trail)*> SendPathPhases<$($t)+, SendProtocol, Sent<$($t)+>> for DeclaredSendPathLoan<'_, __sakuya_send_loan_position!() $($g_args_lead)*> {
                fn sending_limits(&mut self) -> Option<NonZeroUsize> {
                    Some(self.read_limits(|limits| limits.max_datagrams_per_send))
                }

                fn send_state(&mut self) -> Option<SendPathState<Instant<$($t)+>>> {
                    Some(self.read_send_state())
                }

                fn give_up(
                    &mut self,
                    datagrams: impl IntoIterator<Item = PendingDatagram<$($t)+, SendProtocol, Sent<$($t)+>>>,
                    now: Instant<$($t)+>,
                    link_ceiling: Option<usize>,
                ) {
                    use $crate::v1::sending::give_up_driver::{GiveUpDatagrams, give_up_datagrams};
                    let unsent = self.unsent_fields(
                        |list_pat![rejection, peer, thresholds, rtt, journals, feedback]| {
                            give_up_datagrams::<$($t)+, SendProtocol, _, Sent<$($t)+>>(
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

                fn seal_close(&mut self, now: Instant<$($t)+>) {
                    $crate::v1::close_packet::seal_driver::seal_close::<$($t)+, SendProtocol>(self, now);
                }

                fn fill_close_copies(&mut self, batch: &mut Batch<$($t)+>, cx: &mut Context<'_>) -> Poll<()> {
                    let filled = self.close_copies_fields(|list_pat![core, publisher, planner, packet, over, mut entries]| {
                        poll_close_copies(
                            FillCloseCopies::<$($t)+, SendProtocol>::on_link(
                                core, publisher, planner, packet, &over, &mut entries,
                            ),
                            batch,
                            cx,
                        )
                    });
                    filled.notify_credit_changed(|| self.amplification_notice(|mut firing| firing.fire(())))
                }

                fn prepare_keys(&mut self, now: Instant<$($t)+>) -> Result<(), AeadLimitReachedError> {
                    let generation = self.prepare_key(|steps| {
                        prepare_sending_key::<$($t)+, SendProtocol, _, _>(steps, now)
                    })?;
                    if let Some(generation) = generation {
                        self.reports(|events| report_send_key_update::<$($t)+, SendProtocol>(events, now, generation));
                    }
                    Ok(())
                }

                fn fill_batch(
                    &mut self,
                    batch: &mut Batch<$($t)+>,
                    cx: &mut Context<'_>,
                ) -> Result<Poll<()>, $crate::v1::error::V1ConnectionErrorOf<SendProtocol>> {
                    poll_planned_batch(self, batch, cx)
                }

                fn record_close(&mut self, reason: CloseReason<CloseCauseOf<$($t)+, SendProtocol>>) -> bool {
                    self.close(|mut closing| closing.write_reason(reason))
                }

                fn notify_close(&mut self) {
                    self.close(|mut closing| closing.notify_close());
                }

                fn end_data_sending(&mut self) {
                    self.close(|mut closing| closing.begin_closing());
                }

                fn prepare_handover(&mut self, batch: &mut Batch<$($t)+>, retry: Option<ConnectionId>) -> Option<Transport<$($t)+>> {
                    $crate::__v1_prepare_handover!(self, batch, retry, $($t)+, SendProtocol, Sent<$($t)+>)
                }

                fn settle_handover(
                    &mut self,
                    batch: &mut Batch<$($t)+>,
                    retry: Option<ConnectionId>,
                    link: &Transport<$($t)+>,
                    receipt: Option<SendAcceptance<Instant<$($t)+>>>,
                ) {
                    $crate::__v1_settle_handover!(self, batch, retry, link, receipt);
                }
            }

            impl<$($g_decl_trail)*> FillBatchNeeds<$($t)+, SendProtocol, Sent<$($t)+>> for DeclaredSendPathLoan<'_, __sakuya_send_loan_position!() $($g_args_lead)*> {
                fn now(&mut self) -> Instant<$($t)+> {
                    self.handover_fields(|steps| steps.skip().skip().skip().next(|clock| clock.now()).0)
                }

                fn conditions(&mut self, now: Instant<$($t)+>) -> Option<DatagramConditions<Transport<$($t)+>>> {
                    $crate::__v1_evaluate_datagram!(self, now)
                }

                fn role(&mut self) -> LinkPathRole<Instant<$($t)+>> {
                    self.read_send_state().role
                }

                fn viable_path(&mut self) -> bool {
                    self.read_viability(|list_pat![links, recoveries, entries]| {
                        has_viable_path::<$($t)+, SendProtocol>(&links, &recoveries, &entries)
                    })
                }

                fn overheads(&mut self, max_len: usize) -> (Option<usize>, PacketOverheads) {
                    self.read_overheads(|fields| path_packet_overheads::<$($t)+, SendProtocol, EmptyPos>(fields, max_len))
                }

                fn plan_and_fill(
                    &mut self,
                    batch: &mut Batch<$($t)+>,
                    room: DatagramRoom<'_, Transport<$($t)+>>,
                    cx: &mut Context<'_>,
                ) -> Poll<PlannedDatagram<Option<FilledDatagram<$($t)+>>>> {
                    self.plan_and_fill_fields(|fields| {
                        $crate::__v1_poll_plan_and_fill!(
                            fields, batch, room, cx, $($t)+, SendProtocol, $q, Sent<$($t)+>,
                            (<SendProtocol as $crate::part::PartPosition<$crate::v1::Part>>::Index, In<0>)
                        )
                    })
                }

                #[inline(always)]
                fn report(&mut self, filled: FilledDatagram<$($t)+>) -> bool {
                    $crate::__v1_report_filled_datagram!(self, filled, $($t)+, SendProtocol)
                }

                fn take_published_change(&mut self) -> bool {
                    self.publisher(|publisher| publisher.take_changed().is_some())
                }

                fn send_intents_changed(&mut self) {
                    self.notify_send_intents(|mut firing| firing.fire(()));
                }

                fn filling_ended(&mut self, blocked: bool, waits: bool, cx: &mut Context<'_>) -> bool {
                    self.planner(|planner| filling_ended::<$($t)+, SendProtocol>(planner, blocked, waits, cx))
                }
            }

            // Match the field methods used by the common fill report. The
            // surrounding phase established these nodes are live.
            impl<$($g_decl_trail)*> DeclaredSendPathLoan<'_, __sakuya_send_loan_position!() $($g_args_lead)*> {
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
    (@gather_marker [[]] [$q:ty]) => {
        #[doc(hidden)]
        pub struct Gather<Scope = $q>(::core::marker::PhantomData<fn() -> Scope>);
    };
    (@gather_marker [[$($g_decl_trail:tt)+]] [$q:ty]) => {
        #[doc(hidden)]
        pub struct Gather<$($g_decl_trail)+>(::core::marker::PhantomData<fn() -> Choices>);
    };
    (@check_extra_writer [[$($g_decl_trail:tt)*]] [$q:ty]
        [[$($owner:tt)+] [$queues:ty]]
    ) => {
        fn check_writer_needs<W>()
        where
            W: $crate::composition::__private::nitori_driver::capability::Contribute<
                FrameWriters,
                Needs = $crate::composition::__private::nitori_driver::need::Under<
                    $crate::v1::confirmation::HandshakeConfirmation,
                    $crate::composition::__private::nitori_driver::need::Mut<$queues>,
                >,
            >,
        {}
        const _: () = {
            #[allow(dead_code)]
            fn __check_writer<$($g_decl_trail)*>() {
                check_writer_needs::<ContributionOf<$($owner)+, FrameWriters, $q>>();
            }
        };
    };
    (@check_extra_writer $gen:tt [$q:ty] $empty:tt) => {};
    (@extra_type [$loan:lifetime] [[$($owner:tt)+] [$queues:ty]]) => {
        Option<&$loan mut $queues>
    };
    (@extra_type [$loan:lifetime] $empty:tt) => { () };
    (@extra_loan $loan:ident [[$($owner:tt)+] [$queues:ty]]) => {{
        let list_pat![queues] = $loan;
        queues
    }};
    (@extra_loan $loan:ident $empty:tt) => {{ let _ = $loan; }};
    (@branch [$q:ty] $owner:tt [$part:ty] [empty]) => {
        EmptyBranch<$part>
    };
    (@branch [$q:ty] [$($owner:tt)+] [$part:ty] [write $queues:ty]) => {
        ContributionOf<$($owner)+, FrameWriters, $q>
    };
}
