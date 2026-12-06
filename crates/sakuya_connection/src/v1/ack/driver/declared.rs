//! The composition-specific ACK stages at a logical path.

/// Declare the v1 ACK capability using the composition's frame feedback.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_declared_ack {
    (
        $name:ident; own [$($own:tt)+]; tokens [$($tokens:tt)+]; retained [$($retained:tt)+]; delay [$($delay:tt)+];
    ) => {
        $crate::__v1_declared_ack! {
            @gen [[] [] [] []]; for [Q];
            $name; own [$($own)+]; tokens [$($tokens)+]; retained [$($retained)+]; delay [$($delay)+];
        }
    };
    (
        @gen [[$($g_decl_trail:tt)*] [$($g_decl_lead:tt)*] [$($g_args:tt)*] [$($g_args_lead:tt)*]];
        for [$q:ty];
        $name:ident; own [$($own:tt)+]; tokens [$($tokens:tt)+]; retained [$($retained:tt)+]; delay [$($delay:tt)+];
    ) => {
        $crate::__v1_receive_branches! {
            @gen [[$($g_decl_trail)*] [$($g_decl_lead)*] [$($g_args)*] [$($g_args_lead)*]];
            $name, DeclaredAck;
            @scope [Choices];
            validation => [List![
                Ref<PathSendJournalsOf<Choices, Protocol>>, Ref<ZeroRttRejection>, Ref<KeyPhaseNumbers>,
                Mut<OneRttKeys<<Choices as StateMakerChoices>::Crypto, InstantOf<Choices>>>,
            ]];
            records => [List![Mut<PathSendJournalsOf<Choices, Protocol>>, Mut<PacketNumbers>]];
            peer => [List![
                Ref<HandshakeConfirmation>, Ref<RecoveryPeerLimits>, Ref<PacketNumbers>,
                Ref<PeerTransportParameters<TransportParameterSlots<Protocol>>>,
            ]];
            recovery => [EachChild<PacketNumbers, LinkPathRole<InstantOf<Choices>>,
                EachChild<LinkPathRole<InstantOf<Choices>>, RecoveryRtt<RttOf<Choices, Protocol>>,
                    Cap<SettleAckRecovery<Choices, Protocol>>,
                >,
            >];
            delivered => [Cap<FrameFeedbackCapability $($g_args)*>];
            losses => [List![
                Mut<PathSendJournalsOf<Choices, Protocol>>,
                Cap<ReturnLostFramesInPlace<Choices, Protocol, $q, $($own)+, $($tokens)+, $($retained)+>>,
            ]];
            sizes => [Cap<SettleAckSizes<Choices, Protocol>>];
        }

        impl<$($g_decl_trail)*> $crate::v1::dispatch::frames_driver::ReceiveAck<Choices, Protocol> for $name $($g_args)* {
            fn receive<I: Pos>(
                mut loan: Self::Object<'_, I>,
                frame: &::sakuya_wire_v1::frame::ack::AckFrame,
                facts: &$crate::dispatch::DispatchFacts<InstantOf<Choices>, LinkPathIdentifierOf<Choices, Protocol>>,
            ) -> Result<(), $crate::v1::ack::AckError> {
                $crate::v1::ack::driver::receive_ack::<
                    Choices, Protocol, $q, SentStateOf<Choices, Protocol>, LossStateOf<Choices, Protocol>, $($delay)+,
                >(&mut loan, frame, facts)
            }
        }

        type AckTail<P> = <P as Pos>::Tail;
        type AckInner<P> = <P as Pos>::Inner;
        type AckHead<P> = <P as Pos>::Head;
        type AckRecoveryPosition<I> = AckInner<AckInner<AckInner<AckHead<AckTail<AckTail<AckTail<AckInner<I>>>>>>>>;
        type AckLossPosition<I> = AckInner<AckHead<AckTail<AckHead<AckTail<AckTail<AckTail<AckTail<AckTail<AckInner<I>>>>>>>>>>;

        impl<I: Pos $($g_decl_lead)*> $crate::v1::recovery::PacketLossLoans<Choices, Protocol> for DeclaredAck<'_, I $($g_args_lead)*> {
            type Report<'a> = <ReturnLostFramesInPlace<Choices, Protocol, $q, $($own)+, $($tokens)+, $($retained)+>
                as Capability>::Object<'a, AckLossPosition<I>>;

            fn with_loss_records<R>(&mut self, consume: impl for<'a> FnOnce(
                &'a mut PathSendJournalsOf<Choices, Protocol>,
                Self::Report<'a>,
            ) -> R) -> R {
                self.losses(|list_pat![journals, feedback]| consume(journals, feedback))
            }
        }

        impl<I: Pos $($g_decl_lead)*> $crate::v1::ack::driver::AckPhases<Choices, Protocol, $q> for DeclaredAck<'_, I $($g_args_lead)*> {
            type Recovery<'a> = <SettleAckRecovery<Choices, Protocol> as Capability>::Object<'a, AckRecoveryPosition<I>>;

            fn with_validation<R>(&mut self, consume: impl for<'a> FnOnce(
                View<'a, $crate::v1::ack::driver::ValidateAckNeeds<Choices, Protocol>, EmptyPos>,
            ) -> R) -> R { self.validation(consume) }

            fn with_records<R>(&mut self, consume: impl for<'a> FnOnce(
                View<'a, $crate::v1::ack::driver::AckRecords<Choices, Protocol>, EmptyPos>,
            ) -> R) -> R { self.records(consume) }

            fn with_peer<R>(&mut self, consume: impl for<'a> FnOnce(
                View<'a, $crate::v1::ack::driver::AckPeer<Protocol>, EmptyPos>,
            ) -> R) -> R { self.peer(consume) }

            fn recoveries(&mut self, mut visit: impl for<'a> FnMut(Self::Recovery<'a>)) {
                self.recovery(|mut links| links.for_each_mut(|_, mut recoveries| {
                    recoveries.for_each_mut(|_, recovery| visit(recovery));
                }));
            }

            fn report_delivered(&mut self, packets: Vec<$crate::v1::ack::driver::DeliveredPacket<Choices, Protocol>>, at: InstantOf<Choices>, space: ::sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind) {
                use $crate::feedback::SummaryFeedback;
                for record in packets {
                    for summary in record.summaries {
                        self.delivered(|mut feedback| {
                            feedback.dispatch(SummaryFeedback::Delivered(summary).into_run(), (at, space));
                        });
                    }
                }
            }

            fn settle_lost_sizes(&mut self, identifier: &LinkPathIdentifierOf<Choices, Protocol>,
                space: ::sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind,
                marked: u64, acked: Vec<usize>, lost: Vec<usize>, at: InstantOf<Choices>,
            ) {
                use $crate::v1::ack::recovery_driver::ApplyAckSizes;
                self.sizes(|sizes| sizes.apply(identifier, space, marked, acked, lost, at));
            }
        }
    };
}
