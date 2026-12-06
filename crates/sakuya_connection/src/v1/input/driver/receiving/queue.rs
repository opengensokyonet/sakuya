#[doc(hidden)]
#[macro_export]
macro_rules! __v1_declared_receive_queue {
    () => {
        $crate::__v1_declared_receive_queue!(@gen [[] [] [] []]);
    };
    (@gen [[$($g_decl_trail:tt)*] [$($g_decl_lead:tt)*] [$($g_args:tt)*] [$($g_args_lead:tt)*]]) => {
        impl<I: $crate::composition::__private::nitori_driver::need::Pos $($g_decl_lead)*> $crate::v1::input::driver::ReceiveQueuePhases<Choices> for DeclaredReceive<'_, I $($g_args_lead)*> {
            fn reset_received(&mut self, waker: &::core::task::Waker) -> bool {
                self.reset(|signal| $crate::v1::input::driver::ResetSignal { signal }.received(waker))
                    && self.reset_roles(|links| {
                        use $crate::composition::__private::nitori_driver::need::Members as _;
                        links.iter().any(|(_, role)| !matches!(**role, $crate::role::LinkPathRole::Draining(_)))
                    })
            }

            fn drain_for_reset(&mut self) {
                self.closing(|mut closing| {
                    use $crate::v1::close::roles_driver::CloseDisposition;
                    if closing.write_reason(::sakuya_stream_v1::connection::CloseReason::StatelessReset) {
                        closing.notify_close();
                    }
                    closing.begin_draining();
                });
            }

            fn validation_ready(&mut self, waker: &::core::task::Waker) -> bool {
                self.queue(|queue| $crate::v1::input::driver::check_queued_validation::<Choices>(queue, waker))
            }

            fn poll_input(&mut self, cx: &mut ::core::task::Context<'_>) -> ::core::task::Poll<
                $crate::v1::input::driver::NextInput<
                    <Choices as $crate::clock::ConnectionChoices>::Link,
                    <Choices as $crate::v1::MakerChoices>::Receiver,
                >,
            > {
                self.poll_fields(|queue| {
                    $crate::v1::input::driver::poll_path_input::<
                        Choices, Protocol, $crate::composition::__private::nitori_driver::need::EmptyPos,
                    >(queue, cx)
                })
            }

            fn judge<'a>(
                &mut self,
                access: ::sakuya_datagram_routing_v1::claim::candidate::DatagramClaimAccess<'a,
                    $crate::v1::input::driver::ReceiveDatagram<Choices>,
                >,
                route: &::sakuya_datagram_routing_v1::claim::route_match::DatagramRouteMatchInfo<
                    <<Choices as $crate::clock::ConnectionChoices>::Link as $crate::composition::__private::sakuya_link::Link>::Local,
                >,
            ) -> ::sakuya_datagram_routing_v1::claim::candidate::DatagramClaimOutcome<'a, (), (),
                $crate::v1::input::driver::ReceiveDatagram<Choices>,
            > {
                self.judge_fields(|inputs| {
                    $crate::v1::input::driver::judge_candidate::<
                        Choices, $crate::composition::__private::nitori_driver::need::EmptyPos,
                    >(inputs, access, route)
                })
            }

            fn hold_candidate(&mut self, candidate: $crate::v1::input::driver::ReceiveCandidate<Choices>) {
                self.queue(|queue| $crate::v1::input::driver::hold_receive_candidate::<Choices>(queue, candidate));
            }
        }

        impl<I: $crate::composition::__private::nitori_driver::need::Pos $($g_decl_lead)*> $crate::v1::input::driver::ReceiveOutcomePhases<Choices, Protocol> for DeclaredReceive<'_, I $($g_args_lead)*> {
            fn receive_is_closing(&mut self) -> bool {
                self.read_reason(|record| record.is_written())
            }

            fn report_drop(
                &mut self,
                at: $crate::clock::InstantOf<Choices>,
                level: ::sakuya_wire_v1::encryption_level::EncryptionLevel,
                reason: &$crate::v1::receive::DropReason,
            ) {
                self.events(|sink| $crate::v1::input::driver::report_receive_drop::<Choices, Protocol>(
                    sink, at, level, reason,
                ));
            }

            fn hold_packet(&mut self, packet: $crate::v1::input::driver::ReceivePacket<Choices>) {
                self.queue(|queue| $crate::v1::input::driver::hold_packet(queue, packet));
            }

            fn write_receive_close(
                &mut self,
                reason: ::sakuya_stream_v1::connection::CloseReason<$crate::v1::CloseCauseOf<Choices, Protocol>>,
            ) -> bool {
                self.closing(|mut closing| {
                    use $crate::v1::close::roles_driver::CloseDisposition;
                    closing.write_reason(reason)
                })
            }

            fn notify_receive_close(&mut self) {
                self.closing(|mut closing| {
                    use $crate::v1::close::roles_driver::CloseDisposition;
                    closing.notify_close();
                });
            }

            fn begin_receive_close(&mut self) {
                self.closing(|mut closing| {
                    use $crate::v1::close::roles_driver::CloseDisposition;
                    closing.begin_closing();
                });
            }

            fn stop_input(&mut self) {
                self.queue($crate::v1::input::driver::stop_receive_input::<Choices>);
            }
        }
    };
}
