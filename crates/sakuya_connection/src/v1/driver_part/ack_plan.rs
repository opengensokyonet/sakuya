//! The named path and recovery loans for received ACKs.

/// Binds the ACK path, its ordered recovery work, and the composition's feedback.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_ack_operations {
    ($q:ty, $choices:ty, $parts:ty, $ack_delay_index:ty,
        delivered [$delivery:ty], lost [$lost:path],
        loss_time [$loss_time:ty], probe_timeout [$pto:ty],
        congestion_deadline [$deadline:ty], congestion_changed [$changed:ty],
        pmtu_deadline [$pmtu:ty], pmtu_concluded [$pmtu_concluded:ty]
    ) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            AckValidationFields on Path: [List![
                Ref<PathSendJournalsOf<Choices, Protocol>>, Ref<ZeroRttRejection>,
                Ref<KeyPhaseNumbers>, Mut<OneRttKeys<Crypto, InstantOf<Choices>>>,
            ]];
            AckRecordFields on Path: [List![
                Mut<PathSendJournalsOf<Choices, Protocol>>, Mut<PacketNumbers>,
            ]];
            AckPeerFields on Path: [List![
                Ref<HandshakeConfirmation>, Ref<RecoveryPeerLimits>, Ref<PacketNumbers>,
                Ref<PeerTransportParameters<TransportParameterSlots<Protocol>>>,
            ]];
            AckRecoveryLinks on Path: [Under<KeyPhaseNumbers, List![
                OwnAddress<KeyAddress<Root, Recovery>>, Ref<RecoveryRtt<RttOf<Choices, Protocol>>>,
            ]>];
            AckRecoveryDetectionFields on Recovery: [Mut<RecoveryLossDetection<Choices, Protocol>>];
            AckRecoverySampleFields on Recovery: [List![
                Under<HandshakeConfirmation, List![OwnKey<LinkIdOf<Choices>>, Ref<LinkClone<Transport>>]>,
                Ref<RecoveryThresholds>, Mut<RecoveryRtt<RttOf<Choices, Protocol>>>,
                Mut<LinkPathCongestionState<InstantOf<Choices>>>,
                Mut<RecoveryPmtu<PmtuOf<Choices, Protocol>, InstantOf<Choices>>>,
            ]];
            AckRecoverySettleFields on Recovery: [List![
                Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<Choices, Protocol>>>,
                OwnAddress<KeyAddress<Root, Recovery>>,
                Under<HandshakeConfirmation, List![
                    Mut<RecoveryCongestion<CongestionPartOf<Choices, Protocol>>>,
                    Ref<RecoveryRtt<RttOf<Choices, Protocol>>>,
                    Mut<LinkPathCongestionState<InstantOf<Choices>>>,
                    Mut<RecoveryPmtu<PmtuOf<Choices, Protocol>, InstantOf<Choices>>>,
                    Mut<LinkPathEcnState<InstantOf<Choices>>>, Mut<RecoveryLossDetection<Choices, Protocol>>,
                    OwnAddress<KeyAddress<Root, Recovery>>,
                ]>,
            ]];
            AckRecoveryConcludeFields on Recovery: [List![
                Mut<RecoveryRtt<RttOf<Choices, Protocol>>>, Mut<LinkPathCongestionState<InstantOf<Choices>>>,
                Mut<RecoveryPmtu<PmtuOf<Choices, Protocol>, InstantOf<Choices>>>,
                Mut<ProbeTimeout<InstantOf<Choices>>>,
            ]];
            AckRecoveryPmtuFields on Recovery: [List![
                Mut<LinkPathEcnState<InstantOf<Choices>>>,
                Mut<RecoveryPmtu<PmtuOf<Choices, Protocol>, InstantOf<Choices>>>,
            ]];
            AckRecoveryEventFields on Recovery: [Mut<ConnectionEventSink<EventsOf<Choices, Protocol>>>];
        }

        const _: () = {
            use ::nitori_driver::driver::check_reaction_point;
            check_reaction_point::<$crate::v1::operations::LossTimeChanged, $loss_time>();
            check_reaction_point::<$crate::v1::recovery::projection::ProbeTimeoutInputsChanged, $pto>();
            check_reaction_point::<$crate::v1::recovery::projection::CongestionDeadlineChanged, $deadline>();
            check_reaction_point::<$crate::v1::component_events::CongestionChanged, $changed>();
            check_reaction_point::<$crate::v1::recovery::projection::PmtuDeadlineChanged, $pmtu>();
            check_reaction_point::<$crate::v1::component_events::PmtuConcluded, $pmtu_concluded>();
        };

        /// The ACK frame's composed receive operation.
        #[doc(hidden)]
        pub struct AckOperation;

        /// The logical path and root needed while processing one ACK.
        #[doc(hidden)]
        pub struct AckLoan<'a> {
            root: ::nitori_driver::call::RootMut<'a, $q>,
            path: $crate::share::PathKey<$parts>,
            context: &'a mut ::nitori_driver::call::ContextOf<$q>,
        }

        /// The selected recovery during the logical path's ACK processing.
        #[doc(hidden)]
        pub struct AckRecoveryLoan<'a> {
            root: ::nitori_driver::call::RootMut<'a, $q>,
            path: $crate::share::PathKey<$parts>,
            link: $crate::clock::LinkIdOf<$choices>,
            context: &'a mut ::nitori_driver::call::ContextOf<$q>,
        }

        impl ::nitori_driver::driver::ScopedOperation<
            $q, $crate::kind::LogicalPath<$choices, $parts>,
        > for AckOperation {
            type View<'a> = AckLoan<'a>;

            fn lend<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>, $crate::kind::LogicalPath<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(Self::View<'a>) -> R,
            ) -> Option<R> {
                use ::nitori_driver::driver::child_key_step;
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                let key = child_key_step::<Root, Path, _>(at.route())?.key;
                ::nitori_driver::structure::resolve_node(&root, at.route())?;
                Some(f(AckLoan { root, path: key.clone(), context }))
            }
        }

        impl ::nitori_driver::driver::PlanDepth<$q, $crate::kind::LogicalPath<$choices, $parts>>
            for AckOperation
        {
            const DEPTH: usize = {
                use ::nitori_driver::driver::PlanDepth;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                type Recovery = $crate::kind::Recovery<$choices, $parts>;
                let recovery = [
                    <AckRecoverySettleFields as PlanDepth<$q, Recovery>>::DEPTH,
                    <$loss_time as PlanDepth<$q, Recovery>>::DEPTH,
                    <$pto as PlanDepth<$q, Recovery>>::DEPTH,
                    <$deadline as PlanDepth<$q, Recovery>>::DEPTH,
                    <$changed as PlanDepth<$q, Recovery>>::DEPTH,
                    <$pmtu as PlanDepth<$q, Recovery>>::DEPTH,
                    <$pmtu_concluded as PlanDepth<$q, Recovery>>::DEPTH,
                ];
                let mut depth = <$delivery as PlanDepth<$q, Path>>::DEPTH;
                let mut i = 0;
                while i < recovery.len() {
                    if recovery[i] > depth {
                        depth = recovery[i];
                    }
                    i += 1;
                }
                1 + depth
            };
        }

        fn acknowledge_v1(
            mut loan: AckLoan<'_>,
            frame: &::sakuya_wire_v1::frame::ack::AckFrame,
            packet: &$crate::dispatch::DispatchFacts<
                $crate::clock::InstantOf<$choices>, $crate::share::LinkPathIdentifierOf<$choices, $parts>,
            >,
        ) -> Result<(), $crate::v1::ack::AckError> {
            use $crate::v1::recovery::{LossStateOf, SentStateOf};
            $crate::v1::ack::driver::receive_ack::<
                $choices, $parts, $q, SentStateOf<$choices, $parts>,
                LossStateOf<$choices, $parts>, $ack_delay_index,
            >(&mut loan, frame, packet)
        }

        impl AckLoan<'_> {
            fn at(&self) -> ::nitori_driver::structure::KeyAddress<
                $crate::kind::Connection<$choices, $parts>, $crate::kind::LogicalPath<$choices, $parts>,
            > {
                ::nitori_driver::structure::KeyAddress::child(self.path.clone())
            }

            fn with_ack_fields<Plan, R>(
                &mut self,
                use_fields: impl for<'a> FnOnce(Plan::View<'a>) -> R,
            ) -> R
            where
                Plan: ::nitori_driver::driver::ScopedOperation<$q, $crate::kind::LogicalPath<$choices, $parts>>,
            {
                let at = self.at();
                Plan::lend(self.root.reborrow(), &at, self.context, use_fields)
                    .expect("the ACK has a logical path")
            }

            fn recovery_links(&mut self) -> Vec<$crate::clock::LinkIdOf<$choices>> {
                use ::nitori_driver::{driver::child_key_step, nitori_hetero::list_pat};
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                self.with_ack_fields::<AckRecoveryLinks, _>(|recoveries| {
                    recoveries.iter().map(|(_, list_pat![address, _])| {
                        let path = child_key_step::<Root, Path, _>(address.route()).expect("the recovery has a path");
                        let link = child_key_step::<Path, Link, _>(path.below).expect("the recovery has a link path");
                        link.key.clone()
                    }).collect()
                })
            }
        }

        impl $crate::v1::ack::driver::AckPhases<$choices, $parts, $q> for AckLoan<'_> {
            type Recovery<'a> = AckRecoveryLoan<'a>;

            fn with_validation<R>(
                &mut self,
                use_fields: impl for<'a> FnOnce(::nitori_driver::need::View<
                    'a, $crate::v1::ack::driver::ValidateAckNeeds<$choices, $parts>,
                    ::nitori_driver::need::EmptyPos,
                >) -> R,
            ) -> R {
                self.with_ack_fields::<AckValidationFields, _>(use_fields)
            }

            fn with_records<R>(
                &mut self,
                use_fields: impl for<'a> FnOnce(::nitori_driver::need::View<
                    'a, $crate::v1::ack::driver::AckRecords<$choices, $parts>,
                    ::nitori_driver::need::EmptyPos,
                >) -> R,
            ) -> R {
                self.with_ack_fields::<AckRecordFields, _>(use_fields)
            }

            fn with_peer<R>(
                &mut self,
                use_fields: impl for<'a> FnOnce(::nitori_driver::need::View<
                    'a, $crate::v1::ack::driver::AckPeer<$parts>, ::nitori_driver::need::EmptyPos,
                >) -> R,
            ) -> R {
                self.with_ack_fields::<AckPeerFields, _>(use_fields)
            }

            fn recoveries(&mut self, mut visit: impl for<'a> FnMut(Self::Recovery<'a>)) {
                for link in self.recovery_links() {
                    visit(AckRecoveryLoan {
                        root: self.root.reborrow(), path: self.path.clone(), link, context: self.context,
                    });
                }
            }

            fn with_delivered<R>(
                &mut self,
                report: impl for<'a> FnOnce(::nitori_driver::need::View<
                    'a, $crate::v1::ack::driver::AckFeedback<$choices, $parts, $q>,
                    ::nitori_driver::need::EmptyPos,
                >) -> R,
            ) -> R {
                use ::nitori_driver::call::BindLoan;
                let at = self.at();
                // ACK handling holds the logical path throughout this batch.
                <$delivery as BindLoan<
                    $q, $crate::kind::LogicalPath<$choices, $parts>,
                    $crate::v1::ack::driver::AckFeedback<$choices, $parts, $q>,
                >>::bind(self.root.reborrow(), &at, self.context, report)
                    .expect("the resolved ACK path lends its frame feedback")
            }

            fn lost(&mut self) -> $crate::v1::recovery::projection::LossRecords<
                '_, $choices, $parts, impl $crate::v1::recovery::projection::PacketLossReport<$choices, $parts> + '_,
            > {
                $lost(self.root.reborrow(), &self.path, self.context)
            }

            fn settle_lost_sizes(
                &mut self,
                identifier: &$crate::share::LinkPathIdentifierOf<$choices, $parts>,
                space: ::sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind,
                marked: u64,
                acked: Vec<usize>,
                lost: Vec<usize>,
                at: $crate::clock::InstantOf<$choices>,
            ) {
                use $crate::{share::LogicalPathKeys, v1::ack::recovery_driver::AckRecoveryPhases};
                let Some(link) = self.recovery_links().into_iter().find(|link| {
                    &<$parts as LogicalPathKeys>::link_path_identifier(&self.path, link) == identifier
                }) else {
                    return;
                };
                let mut recovery = AckRecoveryLoan {
                    root: self.root.reborrow(), path: self.path.clone(), link, context: self.context,
                };
                let changed = recovery.with_recovery_fields::<AckRecoveryPmtuFields, _>(
                    |::nitori_driver::nitori_hetero::list_pat![ecn, pmtu]| {
                        $crate::v1::ack::recovery_driver::settle_lost_pmtu::<$choices, $parts>(
                            ecn, pmtu, space, marked, acked, lost, at,
                        )
                    },
                );
                if changed {
                    recovery.pmtu_deadline_changed();
                    recovery.pmtu_concluded();
                }
            }
        }

        impl AckRecoveryLoan<'_> {
            fn at(&self) -> ::nitori_driver::structure::KeyAddress<
                $crate::kind::Connection<$choices, $parts>, $crate::kind::Recovery<$choices, $parts>,
            > {
                use ::nitori_driver::structure::KeyAddress;
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                type Over = $crate::kind::LinkPath<$choices, $parts>;
                type Recovery = $crate::kind::Recovery<$choices, $parts>;
                KeyAddress::<Root, Root>::below::<Path, _, _>(
                    self.path.clone(),
                    KeyAddress::<Path, Path>::below::<Over, _, _>(
                        self.link.clone(), KeyAddress::<Over, Over>::child::<Recovery, _>(()),
                    ),
                )
            }

            fn with_recovery_fields<Plan, R>(
                &mut self,
                use_fields: impl for<'a> FnOnce(Plan::View<'a>) -> R,
            ) -> R
            where
                Plan: ::nitori_driver::driver::ScopedOperation<$q, $crate::kind::Recovery<$choices, $parts>>,
            {
                let at = self.at();
                Plan::lend(self.root.reborrow(), &at, self.context, use_fields)
                    .expect("the selected ACK recovery still exists")
            }
        }

        impl $crate::v1::ack::recovery_driver::AckRecoveryPhases<$choices, $parts> for AckRecoveryLoan<'_> {
            fn with_loss_detection<R>(
                &mut self,
                use_detection: impl FnOnce(&mut $crate::v1::loss_detection::RecoveryLossDetection<$choices, $parts>) -> R,
            ) -> R {
                self.with_recovery_fields::<AckRecoveryDetectionFields, _>(use_detection)
            }

            fn with_sample<R>(
                &mut self,
                sample: impl for<'a> FnOnce($crate::v1::ack::recovery_driver::AckRecoverySample<'a, $choices, $parts>) -> R,
            ) -> R {
                use ::nitori_driver::nitori_hetero::list_pat;
                use ::sakuya_link::Link;
                let path = self.path.clone();
                let link = self.link.clone();
                self.with_recovery_fields::<AckRecoverySampleFields, _>(
                    |list_pat![entries, thresholds, rtt, state, pmtu]| {
                        let link_limit = entries.iter().find_map(|(_, list_pat![key, entry])| {
                            (key == &link).then_some(entry)
                        }).and_then(|entry| entry.0.max_datagram_size().ok());
                        sample($crate::v1::ack::recovery_driver::AckRecoverySample {
                            path, link, link_limit, thresholds, rtt, state, pmtu,
                        })
                    },
                )
            }

            fn with_settle<R>(
                &mut self,
                settle: impl for<'a> FnOnce($crate::v1::ack::recovery_driver::AckRecoverySettle<'a, $choices, $parts>) -> R,
            ) -> R {
                use ::nitori_driver::{driver::child_key_step, nitori_hetero::list_pat};
                use $crate::v1::recovery::projection::{CongestionPeer, SelectedCongestion};
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                self.with_recovery_fields::<AckRecoverySettleFields, _>(|list_pat![factory, at, mut recoveries]| {
                    let (mut own, other) = recoveries.split_own();
                    let (_, list_pat![current, _, state, pmtu, ecn, detection, address]) = own.iter_mut()
                        .next().expect("the ACK recovery has its congestion parts");
                    debug_assert!(*address == at);
                    let peers = other.iter().map(|(_, list_pat![part, rtt, _, _, _, _, address])| {
                        let path = child_key_step::<Root, Path, _>(address.route()).expect("the recovery has a path");
                        let link = child_key_step::<Path, Link, _>(path.below).expect("the recovery has a link path");
                        CongestionPeer { path: path.key.clone(), link: link.key.clone(), part, rtt }
                    }).collect();
                    settle($crate::v1::ack::recovery_driver::AckRecoverySettle {
                        congestion: SelectedCongestion { factory, current, peers },
                        state, pmtu, ecn, detection,
                    })
                })
            }

            fn with_conclude<R>(
                &mut self,
                conclude: impl for<'a> FnOnce(::nitori_driver::need::View<
                    'a, $crate::v1::ack::recovery_driver::AckRecoveryConclude<$choices, $parts>,
                    ::nitori_driver::need::EmptyPos,
                >) -> R,
            ) -> R {
                self.with_recovery_fields::<AckRecoveryConcludeFields, _>(conclude)
            }

            $crate::__v1_bind_ack_operations!(@fire $q, $choices, $parts, loss_time_changed, $loss_time,
                peer: $crate::v1::recovery::projection::RecoveryPeerLimits);
            $crate::__v1_bind_ack_operations!(@fire $q, $choices, $parts, probe_timeout_inputs_changed, $pto,
                peer: $crate::v1::recovery::projection::RecoveryPeerLimits);
            $crate::__v1_bind_ack_operations!(@fire $q, $choices, $parts, congestion_deadline_changed, $deadline,
                limit: Option<usize>);
            $crate::__v1_bind_ack_operations!(@fire $q, $choices, $parts, congestion_changed, $changed);
            $crate::__v1_bind_ack_operations!(@fire $q, $choices, $parts, pmtu_deadline_changed, $pmtu);
            $crate::__v1_bind_ack_operations!(@fire $q, $choices, $parts, pmtu_concluded, $pmtu_concluded);

            fn with_events<R>(
                &mut self,
                report: impl FnOnce(&mut $crate::v1::events::ConnectionEventSink<$crate::v1::EventsOf<$choices, $parts>>) -> R,
            ) -> R {
                self.with_recovery_fields::<AckRecoveryEventFields, _>(report)
            }
        }
    };
    (@payload) => { () };
    (@payload $value:ident) => { $value };
    (@fire $q:ty, $choices:ty, $parts:ty, $method:ident, $runner:ty $(, $arg:ident: $arg_ty:ty)?) => {
        fn $method(&mut self $(, $arg: $arg_ty)?) {
            use ::nitori_driver::driver::ScopedOperation;
            let at = self.at();
            // This ACK phase has already resolved the live recovery. Any
            // structural requests remain queued until the batch returns.
            <$runner as ScopedOperation<$q, $crate::kind::Recovery<$choices, $parts>>>
                ::lend(self.root.reborrow(), &at, self.context, |mut run| {
                    run.fire($crate::__v1_bind_ack_operations!(@payload $($arg)?))
                })
                .flatten()
                .expect(concat!("live ACK recovery lends the ", stringify!($runner), " notification"));
        }
    };
}

/// Lends the journal and v1's other frame sources and notices at the same time.
/// Additional protocol branches can use the same projection with their own
/// disjoint fields from the established layer.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_ack_loss_report {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_ack_loss_report!(
            $q, $choices, $parts; feedback [V1LossFeedbackBranch]
        );
    };
    ($q:ty, $choices:ty, $parts:ty; feedback [$($branch:ty),+ $(,)?]) => {
        $crate::__v1_bind_ack_loss_report!(
            $q, $choices, $parts;
            feedback [::nitori_driver::nitori_hetero::List![$($branch),+]]; extra []
        );
    };
    ($q:ty, $choices:ty, $parts:ty; feedback [$branches:ty];
        extra [$($field:ident: $field_ty:ty => $column:ident),* $(,)?]
    ) => {
        /// Feedback fields lent alongside their logical path's send journal.
        #[doc(hidden)]
        pub struct V1LossFeedback<'a> {
            sources: $crate::v1::feedback::V1FeedbackFields<'a, $choices>,
            ack: $crate::v1::feedback::V1AckFeedbackFields<'a, $choices>,
            streams: Option<$crate::v1::feedback::V1StreamFeedbackFields<'a, $choices, $parts>>,
            $(
                #[doc = concat!("The established layer's `", stringify!($column), "` contribution.")]
                pub $field: Option<&'a mut $field_ty>,
            )*
            planners: Vec<(bool, &'a mut $crate::v1::send_planning::DriverLinkPathPlannerOf<$choices, $parts>)>,
        }

        /// The composition's feedback program for a journal lent in place.
        #[doc(hidden)]
        pub struct InPlaceV1Feedback;

        impl ::nitori_driver::need::Need for InPlaceV1Feedback {
            type View<'a, I: ::nitori_driver::need::Pos> = V1LossFeedback<'a>;
        }

        impl $crate::v1::recovery::FeedbackPlans<$crate::feedback::FrameFeedback, $choices, $parts>
            for InPlaceV1Feedback
        {
            type Needs = Self;
            type Branches = $branches;

            fn dispatch<I: ::nitori_driver::need::Pos>(
                loan: &mut ::nitori_driver::need::View<'_, Self::Needs, I>,
                feedback: $crate::feedback::FeedbackRunOf<'_, $crate::feedback::FeedbackSummaryOf<$choices, $parts>>,
                (_, space): ($crate::clock::InstantOf<$choices>, ::sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind),
            ) {
                use ::nitori_driver::capability::DispatchByPart;
                Self::Branches::dispatch(loan, feedback, space);
            }
        }

        struct V1LossAckNotice;
        struct V1LossSendNotice;

        $crate::__v1_bind_ack_loss_report!(
            @notice $choices, $parts, V1LossAckNotice, $crate::v1::component_events::AckPendingChanged
        );
        $crate::__v1_bind_ack_loss_report!(
            @notice $choices, $parts, V1LossSendNotice, $crate::v1::component_events::SendIntentsChanged
        );

        #[doc(hidden)]
        pub struct V1LossFeedbackBranch;

        impl ::nitori_driver::capability::BranchOwner for V1LossFeedbackBranch {
            type Part = $crate::v1::Part;
        }

        impl ::nitori_driver::capability::DispatchBranch<
            V1LossFeedback<'_>,
            $crate::feedback::SummaryFeedback<'_, $crate::v1::feedback::FeedbackSummary<$crate::clock::InstantOf<$choices>>>,
            ::sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind, (),
        > for V1LossFeedbackBranch {
            fn run(
                loan: &mut V1LossFeedback<'_>,
                summary: $crate::feedback::SummaryFeedback<'_, $crate::v1::feedback::FeedbackSummary<$crate::clock::InstantOf<$choices>>>,
                space: ::sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind,
            ) {
                use $crate::v1::feedback::{self, FeedbackAction};
                use ::nitori_driver::driver::ShortReaction;
                let action = if feedback::is_stream_feedback(&summary) {
                    if loan.streams.as_mut().is_some_and(|streams| {
                        feedback::return_stream_feedback_fields::<$choices, $parts>(
                            streams.set, streams.publisher, summary,
                        )
                    }) {
                        FeedbackAction::SendIntentsChanged
                    } else {
                        FeedbackAction::None
                    }
                } else {
                    loan.sources.return_feedback(summary, space)
                };
                match action {
                    FeedbackAction::None => {}
                    FeedbackAction::RestoreAck(before) => {
                        let ack = &mut loan.ack;
                        if feedback::restore_ack_fields::<$choices>(
                            ack.obligations, ack.timers, ack.waker, space, before,
                        ) {
                            ShortReaction::<V1LossAckNotice>::HANDLE.fire(
                                loan.planners.iter_mut().filter(|(own, _)| *own)
                                    .map(|(_, planner)| &mut **planner).collect(),
                                (),
                            );
                        }
                    }
                    FeedbackAction::SendIntentsChanged => {
                        ShortReaction::<V1LossSendNotice>::HANDLE.fire(
                            loan.planners.iter_mut().map(|(_, planner)| &mut **planner).collect(),
                            (),
                        );
                    }
                }
            }
        }

        fn borrow_v1_loss_fields<'a>(
            root: ::nitori_driver::call::RootMut<'a, $q>,
            path: &$crate::share::PathKey<$parts>,
            over: Option<&$crate::clock::LinkIdOf<$choices>>,
        ) -> Option<$crate::v1::sending::give_up_driver::GiveUpDatagrams<
            'a, $choices, $parts, InPlaceV1Feedback, ::nitori_driver::need::EmptyPos,
        >> {
            use ::nitori_driver::{
                capability::ContributionOf,
                driver::{check_reactions, waker_source},
                nitori_hetero::{List, list_pat},
                            };
            use $crate::v1::{
                feedback::{ReturnV1FrameFeedback, V1AckFeedbackFields, V1FeedbackFields, V1StreamFeedbackFields},
                operations::WakeLinkPlanners,
            };
            type Family = $crate::feedback::FrameFeedback;
            type Owner = $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>;
            type Root = $crate::kind::Connection<$choices, $parts>;
            type Path = $crate::kind::LogicalPath<$choices, $parts>;
            let _: ::core::marker::PhantomData<ReturnV1FrameFeedback<$choices, $parts, $q>> =
                ::core::marker::PhantomData::<ContributionOf<Owner, Family, $q>>;
            check_reactions::<$q, Path, $crate::v1::component_events::AckPendingChanged,
                List![WakeLinkPlanners<$choices, $parts>]>();
            check_reactions::<$q, Root, $crate::v1::component_events::SendIntentsChanged,
                List![WakeLinkPlanners<$choices, $parts>]>();

            let root = root.into_parts();
            let list_pat![established, _, paths] = root.children.into_mut();
            let mut planners = Vec::new();
            let mut own_path = None;
            let mut rtt = None;
            let mut over_found = over.is_none();
            for (key, node) in paths.iter_mut() {
                let selected = key == path;
                if selected {
                    let waker = waker_source(&node).component(&node.data.ack_obligations);
                    own_path = Some((node.data, waker));
                }
                let list_pat![links] = node.children.into_mut();
                for (over_key, link) in links.iter_mut() {
                    if selected && over == Some(over_key) {
                        let list_pat![recovery] = link.children.into_read();
                        rtt = recovery.as_ref().map(|recovery| &recovery.data.rtt);
                        over_found = true;
                    }
                    planners.push((selected, &mut link.data.planner));
                }
            }
            if !over_found {
                return None;
            }
            let (data, waker) = own_path?;
            let state = root.data;
            $(let mut $field = None;)*
            let streams = established.as_mut().map(|layer| {
                $($field = Some(&mut layer.data.$column);)*
                V1StreamFeedbackFields {
                    set: &mut layer.data.stream_set,
                    publisher: &mut state.send_strategy_publisher,
                }
            });
            let feedback = V1LossFeedback {
                sources: V1FeedbackFields {
                    journals: &mut data.receive_journals,
                    connection_ids: &mut data.connection_ids,
                    side: &mut state.side_state,
                    crypto: &mut state.crypto_sender,
                    tokens: &mut state.new_tokens,
                },
                ack: V1AckFeedbackFields {
                    obligations: &mut data.ack_obligations,
                    timers: &mut state.timers,
                    waker,
                },
                streams,
                $($field,)*
                planners,
            };
            Some($crate::v1::sending::give_up_driver::GiveUpDatagrams {
                rejection: &data.zero_rtt_rejection,
                peer: state.recovery_peer_limits,
                thresholds: &state.recovery_thresholds,
                rtt,
                journals: &mut data.send_journals,
                feedback,
            })
        }

        fn borrow_v1_ack_losses<'a>(
            root: ::nitori_driver::call::RootMut<'a, $q>,
            path: &$crate::share::PathKey<$parts>,
            _context: &mut ::nitori_driver::call::ContextOf<$q>,
        ) -> $crate::v1::recovery::projection::LossRecords<
            'a, $choices, $parts, impl $crate::v1::recovery::projection::PacketLossReport<$choices, $parts> + 'a,
        > {
            use ::nitori_driver::need::EmptyPos;
            use $crate::{
                feedback::SummaryFeedback,
                v1::recovery::{FeedbackPlans, LostPacketContents},
            };
            // ACK, timed loss, probe and link ending retain this live logical
            // path throughout their batch, including while its journal is lent.
            let fields = borrow_v1_loss_fields(root, path, None)
                .expect("the live logical path lends its packet loss report");
            let mut feedback = fields.feedback;
            $crate::v1::recovery::projection::LossRecords {
                journals: fields.journals,
                report: move |LostPacketContents { at, space, summaries }: LostPacketContents<
                    '_, $crate::clock::InstantOf<$choices>, $crate::feedback::FeedbackSummaryOf<$choices, $parts>,
                >| {
                    for summary in summaries {
                        InPlaceV1Feedback::dispatch::<EmptyPos>(
                            &mut feedback, SummaryFeedback::Lost(summary).into_run(), (at, space),
                        );
                    }
                },
            }
        }

        fn borrow_v1_give_up<'a>(
            root: ::nitori_driver::call::RootMut<'a, $q>,
            at: &::nitori_driver::structure::KeyAddress<
                ::nitori_driver::call::RootOf<$q>, $crate::kind::LinkPath<$choices, $parts>,
            >,
            _context: &mut ::nitori_driver::call::ContextOf<$q>,
        ) -> Option<$crate::v1::sending::give_up_driver::GiveUpDatagrams<
            'a, $choices, $parts, InPlaceV1Feedback, ::nitori_driver::need::EmptyPos,
        >> {
            use ::nitori_driver::driver::child_key_step;
            type Root = $crate::kind::Connection<$choices, $parts>;
            type Path = $crate::kind::LogicalPath<$choices, $parts>;
            type Link = $crate::kind::LinkPath<$choices, $parts>;
            let path = child_key_step::<Root, Path, _>(at.route())?;
            let over = child_key_step::<Path, Link, _>(path.below)?.key;
            borrow_v1_loss_fields(root, path.key, Some(over))
        }
    };
    (@notice $choices:ty, $parts:ty, $runner:ty, $point:ty) => {
        impl ::nitori_driver::driver::ReactionPlan for $runner {
            type Point = $point;
            type Loan<'a> = Vec<&'a mut $crate::v1::send_planning::DriverLinkPathPlannerOf<$choices, $parts>>;

            fn run(loan: &mut Self::Loan<'_>, (): ()) {
                use $crate::v1::operations::WakeLinkPlanners;
                use ::nitori_driver::{need::EmptyPos, react::Reaction};
                <WakeLinkPlanners<$choices, $parts> as Reaction<$point>>::run::<EmptyPos>(
                    ::core::mem::take(loan), (),
                );
            }
        }
    };
}

/// Registers the fields for returning unaccepted datagrams while borrowing
/// their journal and feedback sources together.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_give_up_v1_fields {
    (operations [$($callback:tt)+] ($($state:tt)*) ($choices:ty, $parts:ty)) => {
        $($callback)+! {
            $($state)* => [
                scoped [GiveUpV1Datagrams] [$crate::v1::sending::give_up_driver::GiveUpDatagrams<
                    'a, $choices, $parts, InPlaceV1Feedback, ::nitori_driver::need::EmptyPos,
                >] on [$crate::kind::LinkPath<$choices, $parts>] {
                    |root, at, context| { borrow_v1_give_up(root, at, context) }
                }
            ]
        }
    };
}
