use core::any::TypeId;

use crate::protocol::{OneRttKeyOf, ProtocolList, StreamResetsOf, VersionOf};
use nitori_driver::{
    need::{EmptyPos, Members as _, Pos},
    nitori_hetero::{list, list_pat},
};
use sakuya_link::Link;
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_recovery_v1::{factory::LendCongestion, receive_journals::Admission};
use sakuya_wire_v1::{frame::set::FrameSet, role::Role};

use crate::{
    clock::{InstantOf, LinkIdOf},
    dispatch::{DispatchFacts, FrameFieldsErrors, PacketFacts},
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    role::derive_link_path_role,
    send_strategy::LinkPathRoleKind,
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, EventsOf, Side,
        aead_usage::{AeadLimitReachedError, AeadUsage},
        common_choices::CommonSide,
        driver_declarations::{DispatchFeedbackCapability, DispatchFrameCapability},
        events::{ConnectionEventSink, PacketEvents},
        key_phase::KeyPhaseNumbers,
        keys::{OneRttProtection, RetireEarlyKeys, ZeroRttSending, discard_initial_fields},
        migration::{
            MigrationPolicy,
            rules::native::{check_current_address, check_old_address, note_address_arrival},
        },
        packet_service::Attached,
        receive::{
            DropReason, OpenedPacket, Opening, ReceivedPacket,
            opened_driver::{ReceiveKeyPhases, ReceiveKeys, report_packet},
            packet_driver::{note_peer_connection_id, open_packet_for},
            process_driver::{DispatchFramesWith, DispatchWith, ReceivePacketPhases},
            record_driver::{
                MigrationRecord, RecordedPacket, admit_packet, record_packet_for_migration,
            },
        },
        recovery::{CongestionPartOf, OthersOf, RecoveryFactoryOf},
        state_choices::{MigrationPolicyOf, StateMakerChoices, StateSide},
    },
};

use super::declared::{DeclaredReceive, receive_link_key};

impl<I: Pos, T, P, Own, Tokens, Early, Frames, Feedback> ReceiveKeyPhases<T, P>
    for DeclaredReceive<'_, I, T, P, Own, Tokens, Early, Frames, Feedback>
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
        + FrameFieldsErrors<P>
        + ConnectionErrorsOf
        + FeedbackSummariesOf
        + StreamResetsOf
        + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    FeedbackSummaryOf<T, P>: 'static,
    EventsOf<T, P>: 'static,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
    MigrationPolicyOf<T>:
        MigrationPolicy<<T::Link as Link>::Local, <T::Link as Link>::Peer, InstantOf<T>>,
    Own: 'static,
    Tokens: 'static,
    Early: RetireEarlyKeys<InstantOf<T>> + 'static,
    Frames: DispatchFrameCapability<T, P>,
    Feedback: DispatchFeedbackCapability<T, P>,
{
    fn phase_numbers<R>(&mut self, run: impl FnOnce(&mut KeyPhaseNumbers) -> R) -> R {
        self.journals(|steps| steps.skip().next(run).0)
    }

    fn promote_receive_key<R>(
        &mut self,
        promote: impl FnOnce(&mut ReceiveKeys<T, P>, Option<core::time::Duration>) -> R,
    ) -> R {
        self.receive_generation(|list_pat![keys, peer]| promote(keys, peer.max_ack_delay))
    }

    // The receive call holds the connection through the key update and its notification.
    fn receive_key_changed(&mut self, delay: Option<core::time::Duration>) {
        self.generation_changed(|mut firing| firing.fire(delay));
    }

    fn report_receive_key(
        &mut self,
        report: impl FnOnce(&mut AeadUsage, &mut ConnectionEventSink<EventsOf<T, P>>),
    ) {
        self.generation_events(|list_pat![usage, events]| report(usage, events));
    }
}

impl<I: Pos, T, P, Own, Tokens, Early, Frames, Feedback> ReceivePacketPhases<T, P>
    for DeclaredReceive<'_, I, T, P, Own, Tokens, Early, Frames, Feedback>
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
        + FrameFieldsErrors<P>
        + ConnectionErrorsOf
        + FeedbackSummariesOf
        + StreamResetsOf
        + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    FeedbackSummaryOf<T, P>: 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
    MigrationPolicyOf<T>:
        MigrationPolicy<<T::Link as Link>::Local, <T::Link as Link>::Peer, InstantOf<T>>,
    Own: 'static,
    Tokens: 'static,
    Early: RetireEarlyKeys<InstantOf<T>> + 'static,
    Frames: DispatchFrameCapability<T, P>,
    Feedback: DispatchFeedbackCapability<T, P>,
{
    fn link_role(&mut self, over: &LinkIdOf<T>) -> Option<LinkPathRoleKind> {
        self.roles(|list_pat![open, sending, sides, links]| {
            let open_alive = !open.is_empty();
            let before_draining_alive = !sending.is_empty();
            let side = sides.iter().next();
            let has_send_side = side.is_some();
            let active_link = side.and_then(|(_, active)| active.link());
            links
                .iter()
                .find_map(|(_, list_pat![link, expiry, recovery])| {
                    (link == over).then(|| {
                        derive_link_path_role(
                            over,
                            active_link,
                            has_send_side,
                            !recovery.is_empty(),
                            expiry.is_settling(),
                            open_alive,
                            before_draining_alive,
                        )
                    })
                })
        })
    }

    fn path_key(&mut self) -> PathKey<P> {
        self.path_key_read(|key| key)
    }

    fn open<B: AsMut<[u8]> + AsRef<[u8]>>(
        &mut self,
        packet: ReceivedPacket<B, T::Link, VersionOf<P>>,
        role: Option<LinkPathRoleKind>,
    ) -> Result<Opening<B, T::Link, VersionOf<P>>, AeadLimitReachedError> {
        let path = self.path_key();
        // A client takes a packet over a new link only on a path it follows
        // the peer on, from a new address of the peer at a local end of the
        // path's (RFC 9000 §9: the client's own local end changing is its
        // own migration).
        let follows_peer = role.is_none()
            && <T::Side as CommonSide>::ROLE == Role::Client
            && self.admission(|list_pat![_, mut sides, _, _, _, _, _, links, _, _]| {
                let over = packet.arrival().link().id();
                sides
                    .iter_mut()
                    .next()
                    .is_some_and(|(_, list_pat![_, migration, _])| migration.follows_peer())
                    && links
                        .iter()
                        .any(|(_, list_pat![link, _, _, _, _])| link.local == over.local)
            });
        self.open_packet(
            |list_pat![
                initial,
                handshake,
                application,
                early,
                journals,
                phases,
                peer,
                usage
            ]| {
                open_packet_for::<T, P, _, EmptyPos>(
                    list![
                        initial,
                        handshake,
                        application,
                        early,
                        journals,
                        phases,
                        peer,
                        usage
                    ],
                    &path,
                    packet,
                    role,
                    follows_peer,
                )
            },
        )
    }

    fn admit<B>(
        &mut self,
        packet: &OpenedPacket<B, T::Link, VersionOf<P>>,
    ) -> Result<Admission, DropReason> {
        self.journals(|steps| steps.next(|journal| admit_packet(journal, packet)).0)
    }

    fn note_server_initial_opened(&mut self, version: VersionOf<P>) {
        if self.initial_keys(|keys| keys.on_server_initial_opened(version)) {
            self.send_keys_changed(|mut firing| firing.fire(()));
        }
    }

    fn start_zero_rtt_retirement(&mut self) {
        // The side that sent 0-RTT has no receive keys to retire. It is told
        // here, before the fields that a retirement needs are gathered.
        if TypeId::of::<Early>() == TypeId::of::<ZeroRttSending<T::Crypto, VersionOf<P>>>() {
            return;
        }
        self.retire_early(|retirement| retirement());
    }

    fn learn_peer_id<B>(&mut self, packet: &OpenedPacket<B, T::Link, VersionOf<P>>) -> bool {
        self.learn_peer(|list_pat![peer, mut sides]| {
            sides.iter_mut().next().is_some_and(|(_, ids)| {
                note_peer_connection_id::<T, EmptyPos, _>(list![peer, &mut **ids], packet)
            })
        })
    }

    // The receive call just updated the IDs on its live logical path.
    fn destination_ids_changed(&mut self) {
        self.destinations_changed(|firing| firing.defer());
    }

    fn allows_address(&mut self, over: &LinkIdOf<T>, number: u64) -> bool {
        let built = self.address_arrival(|mut links| {
            links
                .with_key(receive_link_key(over), |path| {
                    note_address_arrival::<T>(path, number);
                })
                .is_some()
        });
        // An abandoned path's migration state ended with its send side:
        // no address is old any more.
        if let Some(allowed) = self.current_address(|mut sides| {
            sides
                .iter_mut()
                .next()
                .map_or(Some(true), |(_, migration)| {
                    check_current_address::<T>(migration, over, number)
                })
        }) {
            return allowed;
        }
        self.old_address(|list_pat![mut sides, links]| {
            let Some((_, list_pat![migration, active])) = sides.iter_mut().next() else {
                return true;
            };
            let largest = links
                .iter()
                .find(|(_, list_pat![link, _])| active.is_active(link))
                .and_then(|(_, list_pat![_, path])| path.largest_received());
            check_old_address::<T>(migration, over, number, built, largest)
        })
    }

    fn report_opened<B: AsRef<[u8]>>(&mut self, packet: &OpenedPacket<B, T::Link, VersionOf<P>>) {
        self.events(|events| report_packet::<T, P, _>(events, packet));
    }

    fn close_written(&mut self) -> bool {
        self.read_reason(|record| record.is_written())
    }

    fn dispatch_frame(
        &mut self,
        _: &LinkIdOf<T>,
        frame: <P as FrameSet>::Run<&[u8]>,
        facts: &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
        closing: bool,
    ) -> Result<(), ConnectionErrorOf<P>> {
        self.frames(|mut loan| Frames::dispatch_frame(&mut loan, frame, (facts, closing)))
    }

    fn record_opened<B>(
        &mut self,
        packet: &OpenedPacket<B, T::Link, VersionOf<P>>,
        admission: Admission,
        facts: &PacketFacts,
    ) -> RecordedPacket {
        let record = self.journals(|steps| {
            steps
                .skip()
                .skip()
                .next(|list_pat![journals, max_ranges, acks, timers, waker]| {
                    // A packet resumed after a structural change can outlive
                    // the open phase. It no longer creates an ACK obligation.
                    let Some((_, max_ranges)) = max_ranges.iter().next() else {
                        return MigrationRecord::UNRECORDED;
                    };
                    record_packet_for_migration::<T, EmptyPos, VersionOf<P>>(
                        list![journals, *max_ranges, acks, list![timers, waker]],
                        packet,
                        admission,
                        facts,
                    )
                })
                .0
        });
        self.reordered_move = record.reordered_move;
        record.recorded
    }

    fn ack_pending_changed(&mut self) {
        // The receiving path and its ancestors remain live for this batch.
        self.ack_changed(|firing| firing.defer());
    }

    fn packet_processed(&mut self, at: InstantOf<T>) -> bool {
        self.idle(|mut timeouts| {
            timeouts
                .iter_mut()
                .next()
                .is_some_and(|(_, idle)| idle.packet_processed(at))
        })
    }

    fn idle_deadline_changed(&mut self, _over: &LinkIdOf<T>) {
        // An admitted datagram can outlive its arrival link path. Idle
        // belongs to the connection and uses the live logical path.
        self.idle_changed(|firing| firing.defer());
    }

    fn discard_initial_after_handshake(&mut self, at: InstantOf<T>) {
        let discarded = self.discard_initial(|list_pat![keys, mut senders, events]| {
            discard_initial_fields::<T, P>(
                keys,
                senders.iter_mut().next().map(|(_, sender)| &mut **sender),
                events,
                at,
            )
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

impl<I: Pos, T, P, Own, Tokens, Early, Frames, Feedback, X> DispatchWith<T, P, Attached<X>>
    for DeclaredReceive<'_, I, T, P, Own, Tokens, Early, Frames, Feedback>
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
        + FrameFieldsErrors<P>
        + ConnectionErrorsOf
        + FeedbackSummariesOf
        + StreamResetsOf
        + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    FeedbackSummaryOf<T, P>: 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
    MigrationPolicyOf<T>:
        MigrationPolicy<<T::Link as Link>::Local, <T::Link as Link>::Peer, InstantOf<T>>,
    Own: 'static,
    Tokens: 'static,
    Early: RetireEarlyKeys<InstantOf<T>> + 'static,
    Frames: DispatchFramesWith<T, P, X>,
    Feedback: DispatchFeedbackCapability<T, P>,
{
    fn dispatch_with(
        &mut self,
        application: &mut Attached<X>,
        _: &LinkIdOf<T>,
        frame: <P as FrameSet>::Run<&[u8]>,
        facts: &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
        closing: bool,
    ) -> Result<(), ConnectionErrorOf<P>> {
        self.frames(|mut loan| {
            Frames::dispatch_with(&mut loan, &mut application.0, frame, (facts, closing))
        })
    }
}
