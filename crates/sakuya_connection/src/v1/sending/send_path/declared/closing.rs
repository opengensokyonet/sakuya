//! Seal a link path’s close packet from the declared send batch.

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_declared_send_closing {
    ([$($t:tt)+], [$($p:tt)+]) => {
        $crate::__v1_declared_send_closing! {
            @gen [[] [] [] []]; [$($t)+], [$($p)+]
        }
    };
    (
        @gen [[$($g_decl_trail:tt)*] [$($g_decl_lead:tt)*] [$($g_args:tt)*] [$($g_args_lead:tt)*]];
        [$($t:tt)+], [$($p:tt)+]
    ) => {
        const _: () = {
            use $crate::composition::__private::nitori_driver::{need::EmptyPos, nitori_hetero::list_pat};
            use $crate::v1::close_packet::seal_driver::{
                CloseSealFacts, CloseSealState, CloseSealStore, SealClosePhases,
            };

            impl<$($g_decl_trail)*> SealClosePhases<$($t)+, $($p)+>
                for DeclaredSendPathLoan<'_, __sakuya_send_loan_position!() $($g_args_lead)*>
            {
                fn close_facts<R>(&mut self, run: impl FnOnce(CloseSealFacts<'_, $($t)+, $($p)+>) -> R) -> Option<R> {
                    self.seal_facts(|list_pat![mut links, entries, record, ids, peer, link]| {
                        let (own, other) = links.split_own();
                        let (_, list_pat![packet, role]) = own.iter().next()
                            .expect("the closing link must be present in the close sweep");
                        let list_pat![entry, facts, amplification] = entries.get(&link)
                            .expect("the closing link must have the corresponding link entry");
                        let packets = core::iter::once(*packet)
                            .chain(other.iter().map(|(_, list_pat![packet, _])| *packet))
                            .collect();
                        Some(run(CloseSealFacts {
                            packet, role, record, link, ids, peer, packets, entry, facts, amplification,
                        }))
                    })
                }

                fn close_keys<R>(&mut self, run: impl FnOnce(View<'_, CloseSealState<$($t)+, $($p)+>, EmptyPos>) -> R) -> Option<R> {
                    Some(self.seal_keys(run))
                }

                fn close_events<R>(&mut self, run: impl FnOnce(&mut ConnectionEventSink<EventsOf<$($t)+, $($p)+>>) -> R) -> Option<R> {
                    Some(self.reports(run))
                }

                fn close_store<R>(&mut self, run: impl FnOnce(View<'_, CloseSealStore<$($t)+>, EmptyPos>) -> R) -> Option<R> {
                    Some(self.seal_store(run))
                }

                fn close_destination_changed(&mut self) {
                    self.destination_connection_ids_changed(|mut firing| firing.fire(()));
                }

                fn close_packet_changed(&mut self) {
                    self.close_packet_changed(|mut firing| firing.fire(()));
                }
            }
        };
    };
}
