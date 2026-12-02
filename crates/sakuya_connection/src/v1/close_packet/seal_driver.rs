//! Seal a link path's close packet through the native driver.

use core::marker::PhantomData;
use std::sync::Arc;

use bytes::Bytes;

use nitori_driver::need::{EmptyPos, Mut, Ref, View};
use sakuya_link::Link;
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceState, send_journals::SendJournals,
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_v1::packet_number::PacketNumber;

use crate::{
    clock::{InstantOf, LinkIdOf},
    connection_id::{DestinationConnectionIdStrategy, datagram::DatagramConnectionId},
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    feedback::FeedbackSummariesOf,
    role::LinkPathRole,
    share::LogicalPathKeys,
    v1::{
        Choices, CloseCauseOf, EventsOf, ImmediateClosePolicyOf, OwnZeroRttKeysOf, Side,
        aead_usage::AeadUsage,
        amplification::AntiAmplification,
        application_handles::connection::ConnectionHandleStateOf,
        close::{CloseReasonRecord, ImmediateClosePolicy, LocalCloseCause, TransportClose},
        common_choices::{CommonSide, V1Choices},
        confirmation::HandshakeConfirmation,
        connection_ids::{ConnectionIdsOf, LinkPathResetTokenRegistrar, ResetTokenRegistrarOf},
        events::{ConnectionEventSink, ConnectionEvents, PacketEvents, PlainPacket},
        keys::{HandshakeKeys, InitialKeys, OneRttKeys},
        link::{LinkClone, LinkFacts},
        recovery::{datagram_limits, timeout_driver::RecoveryPeerLimits},
        spaces::{driver::PacketNumbers, send_journals_driver::PathSendJournalsOf},
        state_choices::{StateMakerChoices, StateSide},
    },
};

use super::{
    CloseKeys, ClosePacket, ClosePacketShape, ConnectionImmediateClosePolicy, SealedCopies,
    close_at_level, space_index, write_close_datagram,
};

/// The current path, its connection IDs and its matched link entry.
#[doc(hidden)]
pub struct CloseSealFacts<'a, T: Choices, P: ConnectionErrorsOf> {
    pub packet: &'a ClosePacket,
    pub role: &'a LinkPathRole<InstantOf<T>>,
    pub record: &'a CloseReasonRecord<CloseCauseOf<T, P>>,
    pub link: LinkIdOf<T>,
    pub ids: &'a ConnectionIdsOf<T>,
    pub peer: &'a RecoveryPeerLimits,
    pub packets: Vec<&'a ClosePacket>,
    pub entry: &'a LinkClone<T::Link>,
    pub facts: &'a LinkFacts,
    pub amplification: &'a AntiAmplification,
}

/// The key, journal and policy fields used to seal one close packet.
#[doc(hidden)]
pub type CloseSealState<T, P> = ::nitori_driver::nitori_hetero::List![
    Ref<InitialKeys<<T as StateMakerChoices>::Crypto>>,
    Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto>>,
    Ref<OwnZeroRttKeysOf<T>>,
    Ref<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
    Ref<PathSendJournalsOf<T, P>>,
    Ref<PacketNumbers>,
    Ref<HandshakeConfirmation>,
    Ref<<<T as V1Choices>::Side as Side>::Own>,
    Ref<ConnectionHandleStateOf<T, P>>,
    Mut<ConnectionImmediateClosePolicy<ImmediateClosePolicyOf<T>>>,
    Mut<AeadUsage>,
];
pub type CloseSealStore<T> = ::nitori_driver::nitori_hetero::List![
    Mut<ClosePacket>,
    Mut<ConnectionIdsOf<T>>,
    Mut<LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>>
];
/// Short loans and notifications used while preparing a closing path.
#[doc(hidden)]
pub trait SealClosePhases<T, P>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf + 'static,
    EventsOf<T, P>: 'static,
{
    fn close_facts<R>(&mut self, f: impl FnOnce(CloseSealFacts<'_, T, P>) -> R) -> Option<R>;
    fn close_keys<R>(
        &mut self,
        f: impl FnOnce(View<'_, CloseSealState<T, P>, EmptyPos>) -> R,
    ) -> Option<R>;
    fn close_events<R>(
        &mut self,
        f: impl FnOnce(&mut ConnectionEventSink<EventsOf<T, P>>) -> R,
    ) -> Option<R>;
    fn close_store<R>(
        &mut self,
        f: impl FnOnce(View<'_, CloseSealStore<T>, EmptyPos>) -> R,
    ) -> Option<R>;
    fn close_destination_changed(&mut self);
    fn close_packet_changed(&mut self);
}

/// Give a closing link path its one protected close datagram. At this point
/// the other link paths' close packet numbers also count as taken.
pub fn seal_close<T, P>(needs: &mut impl SealClosePhases<T, P>, now: InstantOf<T>) -> Option<()>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf + 'static,
    ConnectionErrorOf<P>: TransportClose,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    ImmediateClosePolicyOf<T>: ImmediateClosePolicy<CloseCauseOf<T, P>>,
{
    let (cause, close, link, offered, taken, mut shape) = needs
        .close_facts(|facts| {
            let CloseSealFacts {
                packet,
                role,
                record,
                link,
                ids,
                peer,
                packets,
                entry,
                facts,
                amplification,
            } = facts;
            if packet.is_sealed() || !matches!(role, LinkPathRole::Closing(_)) {
                return None;
            }
            let CloseReason::Local(cause) = record.reason()? else {
                return None;
            };
            let close = LocalCloseCause::immediate_close(&**cause)?;
            let offered = DestinationConnectionIdStrategy::<
                LinkIdOf<T>,
                InstantOf<T>,
                ResetTokenRegistrarOf<T>,
            >::offer(ids.destination(), &link)
            .next()?;
            let max_len = datagram_limits(
                entry.0.max_datagram_size().ok(),
                peer.max_udp_payload,
                None,
                None,
            )
            .max_udp_payload();
            let budget = amplification
                .credit(facts.validation)
                .map_or(max_len, |credit| {
                    usize::try_from(credit).unwrap_or(usize::MAX).min(max_len)
                });
            let mut taken: [Option<PacketNumber>; 3] = [None; 3];
            for sealed in packets.into_iter().filter_map(ClosePacket::sealed) {
                for (slot, number) in taken.iter_mut().zip(sealed.packet_numbers) {
                    *slot = (*slot).max(number);
                }
            }
            let shape = ClosePacketShape {
                dcid: offered.id,
                scid: ids.local(),
                initial_token: Bytes::new(),
                role: <T::Side as CommonSide>::ROLE,
                max_len,
                budget,
            };
            Some((Arc::clone(cause), close, link, offered, taken, shape))
        })
        .expect("the closing link must lend its packet facts")?;
    // The facts, keys and events all come from the same live path batch.
    let mut copies = SealedCopies::<EventsOf<T, P>, InstantOf<T>> {
        record: <EventsOf<T, P> as ConnectionEvents<InstantOf<T>>>::ENABLED
            && needs
                .close_events(|events| events.active().is_some())
                .expect("the closing link must lend its event sink"),
        packets: Vec::new(),
        events: PhantomData,
    };
    let sealed = needs
        .close_keys(|state| {
            let ::nitori_driver::nitori_hetero::list_pat![
                initial, handshake, early, one_rtt, journals, numbers, confirmed, own, handle,
                policy, usage
            ] = state;
            shape.initial_token = <T::Side as Side>::initial_token(own);
            let confirmed = *confirmed == HandshakeConfirmation::Confirmed;
            let keys = CloseKeys {
                initial: initial.send().filter(|_| !confirmed),
                early: <T::Side as StateSide>::zero_rtt_send_keys(early)
                    .filter(|_| handle.early_taken()),
                handshake: handshake.send().filter(|_| !confirmed),
                one_rtt: one_rtt.send(),
            };
            let levels = keys.levels(
                |space| {
                    let next = journals.0.get(space)?.next_packet_number();
                    let past_taken =
                        taken[space_index(space)].and_then(|number| number.checked_add(1));
                    let largest = numbers
                        .0
                        .get(space)
                        .and_then(PacketNumberSpaceState::largest_acked);
                    Some((next.max(past_taken.unwrap_or(next)), largest))
                },
                |level| {
                    close_at_level(
                        policy.policy_mut().adjust(&cause, level, close.clone()),
                        level,
                    )
                },
            );
            write_close_datagram(levels, shape, usage, &mut copies)
        })
        .expect("the closing link must lend its packet keys")?;
    if copies.record {
        needs
            .close_events(|sink| {
                if let Some(events) = sink.active() {
                    for packet in &copies.packets {
                        events.packet_sent(
                            now,
                            &PlainPacket {
                                level: packet.level,
                                number: packet.number,
                                bytes: &packet.bytes,
                                header_len: packet.header_len,
                                wire_len: packet.wire_len,
                                pmtu_probe: false,
                            },
                        );
                    }
                }
            })
            .expect("the closing link must lend its event sink");
    }
    let ids_changed = needs
        .close_store(|state| {
            let ::nitori_driver::nitori_hetero::list_pat![packet, ids, registrar] = state;
            let chosen = DatagramConnectionId::<_, _, _, InstantOf<T>>::choose_first(
                ids.destination(),
                &link,
                |each| each.sequence == offered.sequence,
            );
            let changed = chosen.is_some_and(|chosen| {
                chosen.used(
                    ids.destination_mut(),
                    registrar.registrar_mut(),
                    &link,
                    sealed.datagram.len(),
                )
            });
            *packet = ClosePacket::Sealed(sealed);
            changed
        })
        .expect("the closing link must lend its packet store");
    if ids_changed {
        needs.close_destination_changed();
    }
    needs.close_packet_changed();
    Some(())
}

/// Declares the successive loans for sealing a link's close datagram.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_seal_close_operations {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty, $destination_changed:ty)
    ) => {
        $($callback)+! {
            $($state)* => [
                scoped [NotifyCloseSealIds] [()] on [$crate::kind::LinkPath<$choices, $parts>] {
                    |root, at, context| {
                        use ::nitori_driver::{
                            driver::{ScopedOperation, child_key_step}, structure::KeyAddress,
                        };
                        type Root = $crate::kind::Connection<$choices, $parts>;
                        type Path = $crate::kind::LogicalPath<$choices, $parts>;
                        let key = child_key_step::<Root, Path, _>(at.route())?.key.clone();
                        // The closing link path has a live logical parent throughout this batch.
                        Some(<$destination_changed as ScopedOperation<$q, Path>>::lend(
                            root, &KeyAddress::child::<Path, _>(key), context,
                            |mut firing| firing.fire(()),
                        ).flatten().expect("the closing link's parent must lend its destination ID reaction"))
                    }
                }
                scoped seal_close [SealClosingLink] [SealClosingLoan<'a>]
                    on [$crate::kind::LinkPath<$choices, $parts>] {
                        phases {
                            facts => [ReadCloseSealFacts],
                            keys => [ReadCloseSealKeys],
                            events => [ReportCloseSeal],
                            store => [StoreCloseSeal],
                            notify_ids => [NotifyCloseSealIds],
                            notify_packet => [NotifyCloseSealPacket],
                        }
                    }
            ]
        }
    };
}

/// Executes the declared close-packet loans in serialization order.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_seal_close {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_seal_close! {
            @borrow $q, $choices, $parts;
            ReadCloseSealFacts: [List![
                Under<KeyPhaseNumbers, List![
                    Ref<ClosePacket>, Ref<LinkPathRole<InstantOf<Choices>>>,
                ]>,
                Under<HandshakeConfirmation, List![
                    Ref<LinkClone<Link>>, Ref<LinkFacts>, Ref<AntiAmplification>, OwnKey<LinkIdOf<Choices>>,
                ]>,
                Ref<CloseReasonRecord<CloseCauseOf<Choices, Protocol>>>,
                Ref<ConnectionIdsOf<Choices>>, Ref<RecoveryPeerLimits>, OwnKey<LinkIdOf<Choices>>,
            ]];
            ReadCloseSealKeys: [List![
                Ref<InitialKeys<Crypto>>, Ref<HandshakeKeys<Crypto>>, Ref<OwnZeroRttKeysOf<Choices>>,
                Ref<OneRttKeys<Crypto, InstantOf<Choices>>>, Ref<PathSendJournalsOf<Choices, Protocol>>,
                Ref<PacketNumbers>, Ref<HandshakeConfirmation>, Ref<<SideChoice as Side>::Own>,
                Ref<ConnectionHandleStateOf<Choices, Protocol>>,
                Mut<ConnectionImmediateClosePolicy<ImmediateClosePolicyOf<Choices>>>, Mut<AeadUsage>,
            ]];
            ReportCloseSeal: [Mut<ConnectionEventSink<EventsOf<Choices, Protocol>>>];
            StoreCloseSeal: [List![
                Mut<ClosePacket>, Mut<ConnectionIdsOf<Choices>>,
                Mut<LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<Choices>>>,
            ]];
            NotifyCloseSealPacket: [Fire<ClosePacketChanged>];
        }
        impl $crate::v1::close_packet::seal_driver::SealClosePhases<$choices, $parts>
            for SealClosingLoan<'_>
        {
            fn close_facts<R>(
                &mut self,
                f: impl FnOnce(
                    $crate::v1::close_packet::seal_driver::CloseSealFacts<'_, $choices, $parts>,
                ) -> R,
            ) -> Option<R> {
                use ::nitori_driver::{driver::expect_live_plan, nitori_hetero::list_pat};
                use $crate::v1::close_packet::seal_driver::CloseSealFacts;

                type LinkPath = $crate::kind::LinkPath<$choices, $parts>;
                Some(self.facts(|list_pat![mut links, entries, record, ids, peer, link]| {
                    let facts = (|| {
                        let (own, other) = links.split_own();
                        let (_, fields) = own.iter().next()?;
                        let list_pat![packet, role] = fields;
                        let (packet, role) = (*packet, *role);
                        let (entry, facts, amplification) = entries.iter().find_map(|(_, fields)| {
                            let list_pat![entry, facts, amplification, key] = fields;
                            (key == &link).then_some((*entry, *facts, *amplification))
                        })?;
                        let packets = core::iter::once(packet)
                            .chain(other.iter().map(|(_, fields)| {
                                let list_pat![packet, _] = fields;
                                *packet
                            })).collect();
                        Some(CloseSealFacts {
                            packet, role, record, link, ids, peer, packets, entry, facts, amplification,
                        })
                    })();
                    f(expect_live_plan::<LinkPath, ReadCloseSealFacts, _>(facts, "scoped phase"))
                }))
            }

            fn close_keys<R>(
                &mut self,
                f: impl FnOnce(
                    ::nitori_driver::need::View<
                        '_,
                        $crate::v1::close_packet::seal_driver::CloseSealState<$choices, $parts>,
                        ::nitori_driver::need::EmptyPos,
                    >,
                ) -> R,
            ) -> Option<R> {
                Some(self.keys(f))
            }

            fn close_events<R>(
                &mut self,
                f: impl FnOnce(
                    &mut $crate::v1::events::ConnectionEventSink<
                        $crate::v1::EventsOf<$choices, $parts>,
                    >,
                ) -> R,
            ) -> Option<R> {
                Some(self.events(f))
            }

            fn close_store<R>(
                &mut self,
                f: impl FnOnce(
                    ::nitori_driver::need::View<
                        '_,
                        $crate::v1::close_packet::seal_driver::CloseSealStore<$choices>,
                        ::nitori_driver::need::EmptyPos,
                    >,
                ) -> R,
            ) -> Option<R> {
                Some(self.store(f))
            }

            fn close_destination_changed(&mut self) {
                // Both close-packet notifications run before releasing the live link-path batch.
                self.notify_ids(|()| ());
            }

            fn close_packet_changed(&mut self) {
                // The link path that just stored the sealed packet remains live.
                self.notify_packet(|mut firing| firing.fire(()));
            }
        }
    };
    (@borrow $q:ty, $choices:ty, $parts:ty; $($plan:ident: [$($needs:tt)*];)+) => {
        $(struct $plan;)+
        const _: () = {
            use ::nitori_driver::{
                call::{BindLoan, ClockOf, ContextOf, RootMut},
                driver::{ScopedOperation, check_reactions},
                need::{Fire, Mut, OwnKey, Ref, Under, View},
                nitori_hetero::List,
                structure::KeyAddress,
            };
            use $crate::{
                clock::{ConnectionChoices, InstantOf, LinkIdOf},
                role::LinkPathRole,
                share::PathKey,
                v1::{
                    CloseCauseOf, EventsOf, ImmediateClosePolicyOf, Side,
                    aead_usage::AeadUsage,
                    amplification::AntiAmplification,
                    application_handles::connection::ConnectionHandleStateOf,
                    close::CloseReasonRecord,
                    close_packet::{ClosePacket, ConnectionImmediateClosePolicy},
                    common_choices::V1Choices,
                    component_events::ClosePacketChanged,
                    confirmation::HandshakeConfirmation,
                    connection_ids::{ConnectionIdsOf, LinkPathResetTokenRegistrar, ResetTokenRegistrarOf},
                    events::ConnectionEventSink,
                    key_phase::KeyPhaseNumbers,
                    keys::{HandshakeKeys, InitialKeys, OneRttKeys},
                    link::{LinkClone, LinkFacts},
                    operations::{WakeLinkPlanner, __nitori_Reaction_WakeLinkPlanner},
                    recovery::RecoveryPeerLimits,
                    send_planning::DriverLinkPathPlannerOf,
                    spaces::{PacketNumbers, PathSendJournals, SendJournalsOf},
                    state_choices::{StateMakerChoices, StateSide},
                },
            };

            type Composition = $q;
            type Choices = $choices;
            type Protocol = $parts;
            type Root = $crate::kind::Connection<Choices, Protocol>;
            type Entry = $crate::kind::LinkEntry<Choices, Protocol>;
            type Path = $crate::kind::LogicalPath<Choices, Protocol>;
            type LinkPath = $crate::kind::LinkPath<Choices, Protocol>;
            type Owner = $crate::part::DriverPart<$crate::v1::Part, Choices, Protocol>;
            type Link = <Choices as ConnectionChoices>::Link;
            type Crypto = <Choices as StateMakerChoices>::Crypto;
            type SideChoice = <Choices as V1Choices>::Side;
            type OwnZeroRttKeysOf<T> = <<T as V1Choices>::Side as StateSide>::OwnZeroRttKeys<
                <T as StateMakerChoices>::Crypto, InstantOf<T>,
            >;
            type PathSendJournalsOf<T, P> = PathSendJournals<SendJournalsOf<T, P>>;

            const _: fn() = check_reactions::<
                Composition, LinkPath, ClosePacketChanged, List![WakeLinkPlanner<Choices, Protocol>]
            >;

            $(
                ::nitori_driver::__migration_lend! {
                    tree {
                        [$plan] on [LinkPath] needs [$($needs)*];
                        layout {
                            impl for Composition: Root, ClockOf<Composition>, $crate::kind::ConnectionPriority;
                            parts [Owner];
                            views {
                                RootView for Root;
                                EntryView for Entry under Root key LinkIdOf<Choices>;
                                PathView for Path under Root key PathKey<Protocol>;
                                LinkView for LinkPath under Path key LinkIdOf<Choices>;
                            }
                        }
                        fields [Owner: [
                            Root: [
                                close_reason: CloseReasonRecord<CloseCauseOf<Choices, Protocol>>,
                                recovery_peer_limits: RecoveryPeerLimits,
                                initial_keys: InitialKeys<Crypto>,
                                handshake_keys: HandshakeKeys<Crypto>,
                                own_zero_rtt_keys: OwnZeroRttKeysOf<Choices>,
                                keys: OneRttKeys<Crypto, InstantOf<Choices>>,
                                handshake_confirmation: HandshakeConfirmation,
                                side_state: <SideChoice as Side>::Own,
                                handle_state: ConnectionHandleStateOf<Choices, Protocol>,
                                immediate_close_policy: ConnectionImmediateClosePolicy<ImmediateClosePolicyOf<Choices>>,
                                aead_usage: AeadUsage,
                                events: ConnectionEventSink<EventsOf<Choices, Protocol>>,
                            ],
                            Entry: [
                                link_clone: LinkClone<Link>,
                                link_facts: LinkFacts,
                                anti_amplification: AntiAmplification,
                            ],
                            Path: [
                                key_phase_numbers: KeyPhaseNumbers,
                                connection_ids: ConnectionIdsOf<Choices>,
                                send_journals: PathSendJournalsOf<Choices, Protocol>,
                                packet_numbers: PacketNumbers,
                            ],
                            LinkPath: [
                                close_packet: ClosePacket,
                                role: LinkPathRole<InstantOf<Choices>>,
                                reset_token_registrar: LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<Choices>>,
                                planner: DriverLinkPathPlannerOf<Choices, Protocol>,
                            ],
                        ]];
                        reactions [Owner: [LinkPath: [
                            ClosePacketChanged => WakeLinkPlanner<Choices, Protocol>
                        ]]];
                    }
                }

                impl ScopedOperation<Composition, LinkPath> for $plan {
                    type View<'a> = View<'a, $($needs)*,
                        <Self as BindLoan<Composition, LinkPath, $($needs)*>>::Position>;

                    fn lend<R>(
                        root: RootMut<'_, Composition>,
                        at: &KeyAddress<Root, LinkPath>,
                        context: &mut ContextOf<Composition>,
                        f: impl for<'a> FnOnce(Self::View<'a>) -> R,
                    ) -> Option<R> {
                        <Self as BindLoan<Composition, LinkPath, $($needs)*>>::bind(root, at, context, f)
                    }
                }
            )+
        };
    };
}
