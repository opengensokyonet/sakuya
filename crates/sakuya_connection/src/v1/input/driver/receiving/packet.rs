#[doc(hidden)]
#[macro_export]
macro_rules! __v1_declared_receive_packet {
    () => {
        $crate::__v1_declared_receive_packet!(@gen [[] [] [] []]);
    };
    (@gen [[$($g_decl_trail:tt)*] [$($g_decl_lead:tt)*] [$($g_args:tt)*] [$($g_args_lead:tt)*]]) => {
        impl<I: $crate::composition::__private::nitori_driver::need::Pos $($g_decl_lead)*> $crate::v1::receive::opened_driver::ReceiveKeyPhases<Choices, Protocol> for DeclaredReceive<'_, I $($g_args_lead)*> {
            fn phase_numbers<R>(
                &mut self,
                run: impl FnOnce(&mut $crate::v1::key_phase::KeyPhaseNumbers) -> R,
            ) -> R {
                self.journals(|steps| steps.skip().next(run).0)
            }

            fn promote_receive_key<R>(
                &mut self,
                promote: impl FnOnce(
                    &mut $crate::v1::receive::opened_driver::ReceiveKeys<Choices>,
                    Option<::core::time::Duration>,
                ) -> R,
            ) -> R {
                self.receive_generation(|$crate::composition::__private::nitori_driver::nitori_hetero::list_pat![keys, peer]| {
                    promote(keys, peer.max_ack_delay)
                })
            }

            // The receive call holds the connection through the key update and its notification.
            fn receive_key_changed(&mut self, delay: Option<::core::time::Duration>) {
                self.generation_changed(|mut firing| firing.fire(delay));
            }

            fn report_receive_key(
                &mut self,
                report: impl FnOnce(
                    &mut $crate::v1::aead_usage::AeadUsage,
                    &mut $crate::v1::events::ConnectionEventSink<$crate::v1::EventsOf<Choices, Protocol>>,
                ),
            ) {
                self.generation_events(|$crate::composition::__private::nitori_driver::nitori_hetero::list_pat![usage, events]| {
                    report(usage, events)
                });
            }
        }

        impl<I: $crate::composition::__private::nitori_driver::need::Pos $($g_decl_lead)*> $crate::v1::receive::process_driver::ReceivePacketPhases<Choices, Protocol> for DeclaredReceive<'_, I $($g_args_lead)*> {
            fn link_role(
                &mut self,
                over: &$crate::clock::LinkIdOf<Choices>,
            ) -> Option<$crate::role::LinkPathRole<$crate::clock::InstantOf<Choices>>> {
                self.roles(|mut links| links.with_key(receive_link_key(over), |role| *role))
            }

            fn path_key(&mut self) -> $crate::share::PathKey<Protocol> {
                self.path_key_read(|key| key)
            }

            fn open(
                &mut self,
                packet: $crate::v1::input::driver::ReceivePacket<Choices>,
                role: Option<$crate::role::LinkPathRole<$crate::clock::InstantOf<Choices>>>,
            ) -> Result<
                $crate::v1::receive::Opening<
                    <<Choices as $crate::clock::ConnectionChoices>::Link as $crate::composition::__private::sakuya_link::Link>::Payload,
                    <Choices as $crate::clock::ConnectionChoices>::Link,
                >,
                $crate::v1::aead_usage::AeadLimitReachedError,
            > {
                self.open_packet(|inputs| $crate::v1::receive::packet_driver::open_packet::<
                    Choices, _, $crate::composition::__private::nitori_driver::need::EmptyPos,
                >(inputs, packet, role))
            }

            fn admit(
                &mut self,
                packet: &$crate::v1::receive::OpenedPacket<<Choices as $crate::clock::ConnectionChoices>::Link>,
            ) -> Result<::sakuya_recovery_v1::receive_journals::Admission, $crate::v1::receive::DropReason> {
                self.journals(|steps| {
                    steps.next(|journal| $crate::v1::receive::record_driver::admit_packet(journal, packet)).0
                })
            }

            fn start_zero_rtt_retirement(&mut self) {
                self.retire_early(|retirement| retirement());
            }

            fn learn_peer_id(
                &mut self,
                packet: &$crate::v1::receive::OpenedPacket<<Choices as $crate::clock::ConnectionChoices>::Link>,
            ) -> bool {
                self.learn_peer(|fields| $crate::v1::receive::packet_driver::note_peer_connection_id::<
                    Choices, $crate::composition::__private::nitori_driver::need::EmptyPos,
                >(fields, packet))
            }

            // The receive call just updated the IDs on its live logical path.
            fn destination_ids_changed(&mut self) {
                self.destinations_changed(|mut firing| firing.fire(()));
            }

            fn allows_address(&mut self, over: &$crate::clock::LinkIdOf<Choices>, number: u64) -> bool {
                use $crate::composition::__private::nitori_driver::{need::Members, nitori_hetero::list_pat};
                use $crate::v1::migration::rules::native::{check_current_address, check_old_address, note_address_arrival};
                let built = self.address_arrival(|mut links| links.with_key(receive_link_key(over), |path| {
                    note_address_arrival::<Choices>(path, number);
                }).is_some());
                if let Some(allowed) = self.current_address(|migration| check_current_address::<Choices>(migration, over, number)) {
                    return allowed;
                }
                self.old_address(|list_pat![migration, links]| {
                    let largest = links.iter()
                        .find(|(_, list_pat![role, _])| **role == $crate::role::LinkPathRole::Active)
                        .and_then(|(_, list_pat![_, path])| path.largest_received());
                    check_old_address::<Choices>(migration, over, number, built, largest)
                })
            }

            fn report_opened(
                &mut self,
                packet: &$crate::v1::receive::OpenedPacket<<Choices as $crate::clock::ConnectionChoices>::Link>,
            ) {
                self.events(|events| $crate::v1::receive::opened_driver::report_packet::<Choices, Protocol>(
                    events, packet,
                ));
            }

            fn close_written(&mut self) -> bool {
                self.read_reason(|record| record.is_written())
            }

            fn dispatch_frame(
                &mut self,
                _: &$crate::clock::LinkIdOf<Choices>,
                frame: <Protocol as ::sakuya_wire_v1::frame::set::FrameSet>::Run<::bytes::Bytes>,
                facts: &$crate::dispatch::DispatchFacts<
                    $crate::clock::InstantOf<Choices>,
                    $crate::share::LinkPathIdentifierOf<Choices, Protocol>,
                >,
                closing: bool,
            ) -> Result<(), $crate::error::ConnectionErrorOf<Protocol>> {
                self.frames(|mut loan| loan.dispatch(frame, (facts, closing)))
            }

            fn record_opened(
                &mut self,
                packet: &$crate::v1::receive::OpenedPacket<<Choices as $crate::clock::ConnectionChoices>::Link>,
                admission: ::sakuya_recovery_v1::receive_journals::Admission,
                facts: &$crate::dispatch::PacketFacts,
            ) -> $crate::v1::receive::record_driver::RecordedPacket {
                use $crate::composition::__private::nitori_driver::nitori_hetero::{list, list_pat};
                self.journals(|steps| {
                    steps.skip().skip().next(|list_pat![journals, max_ranges, acks, timers, waker]| {
                        $crate::v1::receive::record_driver::record_packet::<
                            Choices, $crate::composition::__private::nitori_driver::need::EmptyPos,
                        >(list![journals, max_ranges, acks, list![timers, waker]], packet, admission, facts)
                    }).0
                })
            }

            fn ack_pending_changed(&mut self) {
                // The receiving path and its ancestors remain live for this batch.
                self.ack_changed(|mut firing| firing.fire(()));
            }

            fn packet_processed(&mut self, at: $crate::clock::InstantOf<Choices>) {
                self.idle(|idle| idle.packet_processed(at));
            }

            fn idle_deadline_changed(&mut self, _over: &$crate::clock::LinkIdOf<Choices>) {
                // An admitted datagram can outlive its arrival link path. Idle
                // belongs to the connection and uses the live logical path.
                self.idle_changed(|mut firing| firing.fire(()));
            }

            fn discard_initial_after_handshake(&mut self, at: $crate::clock::InstantOf<Choices>) {
                let discarded = self.discard_initial(|$crate::composition::__private::nitori_driver::nitori_hetero::list_pat![keys, crypto, events]| {
                    $crate::v1::keys::discard_initial_fields::<Choices, Protocol>(keys, crypto, events, at)
                });
                if let Some(output_changed) = discarded {
                    // The receiving path and its ancestors remain live for this batch.
                    self.initial_discarded(|mut firing| firing.fire(()));
                    if output_changed {
                        // The receiving path and its ancestors remain live for this batch.
                        self.crypto_output_changed(|mut firing| firing.fire(()));
                    }
                }
            }
        }
    };
}
