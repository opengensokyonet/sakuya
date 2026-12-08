use bytes::Bytes;
use nitori_driver::{
    need::{EmptyPos, Members as _, Pos},
    nitori_hetero::{list, list_pat},
};
use sakuya_link::Link;
use sakuya_recovery_v1::{factory::LendCongestion, receive_journals::Admission};
use sakuya_stream_sets::resets::StreamResetsOf;
use sakuya_wire_v1::frame::set::FrameSet;

use crate::{
    clock::{InstantOf, LinkIdOf},
    dispatch::{DispatchFacts, FrameFieldsErrors, PacketFacts},
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    role::LinkPathRole,
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, EventsOf, Side,
        aead_usage::{AeadLimitReachedError, AeadUsage},
        driver_declarations::{DispatchFeedbackCapability, DispatchFrameCapability},
        events::{ConnectionEventSink, PacketEvents},
        input::driver::ReceivePacket,
        key_phase::KeyPhaseNumbers,
        keys::{RetireEarlyKeys, discard_initial_fields},
        migration::{
            MigrationPolicy,
            rules::native::{check_current_address, check_old_address, note_address_arrival},
        },
        receive::{
            DropReason, OpenedPacket, Opening,
            opened_driver::{ReceiveKeyPhases, ReceiveKeys, report_packet},
            packet_driver::{note_peer_connection_id, open_packet},
            process_driver::ReceivePacketPhases,
            record_driver::{RecordedPacket, admit_packet, record_packet},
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
            OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>> = Early,
        >,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + FrameFieldsErrors<P>
        + ConnectionErrorsOf
        + FeedbackSummariesOf
        + StreamResetsOf
        + 'static,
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
        promote: impl FnOnce(&mut ReceiveKeys<T>, Option<core::time::Duration>) -> R,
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
            OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>> = Early,
        >,
    <T::Link as Link>::Payload: AsMut<[u8]> + Into<Bytes>,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + FrameFieldsErrors<P>
        + ConnectionErrorsOf
        + FeedbackSummariesOf
        + StreamResetsOf
        + 'static,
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
    fn link_role(&mut self, over: &LinkIdOf<T>) -> Option<LinkPathRole<InstantOf<T>>> {
        self.roles(|mut links| links.with_key(receive_link_key(over), |role| *role))
    }

    fn path_key(&mut self) -> PathKey<P> {
        self.path_key_read(|key| key)
    }

    fn open(
        &mut self,
        packet: ReceivePacket<T>,
        role: Option<LinkPathRole<InstantOf<T>>>,
    ) -> Result<Opening<<T::Link as Link>::Payload, T::Link>, AeadLimitReachedError> {
        self.open_packet(|inputs| open_packet::<T, _, EmptyPos>(inputs, packet, role))
    }

    fn admit(&mut self, packet: &OpenedPacket<T::Link>) -> Result<Admission, DropReason> {
        self.journals(|steps| steps.next(|journal| admit_packet(journal, packet)).0)
    }

    fn start_zero_rtt_retirement(&mut self) {
        self.retire_early(|retirement| retirement());
    }

    fn learn_peer_id(&mut self, packet: &OpenedPacket<T::Link>) -> bool {
        self.learn_peer(|fields| note_peer_connection_id::<T, EmptyPos>(fields, packet))
    }

    // The receive call just updated the IDs on its live logical path.
    fn destination_ids_changed(&mut self) {
        self.destinations_changed(|mut firing| firing.fire(()));
    }

    fn allows_address(&mut self, over: &LinkIdOf<T>, number: u64) -> bool {
        let built = self.address_arrival(|mut links| {
            links
                .with_key(receive_link_key(over), |path| {
                    note_address_arrival::<T>(path, number);
                })
                .is_some()
        });
        if let Some(allowed) =
            self.current_address(|migration| check_current_address::<T>(migration, over, number))
        {
            return allowed;
        }
        self.old_address(|list_pat![migration, links]| {
            let largest = links
                .iter()
                .find(|(_, list_pat![role, _])| **role == LinkPathRole::Active)
                .and_then(|(_, list_pat![_, path])| path.largest_received());
            check_old_address::<T>(migration, over, number, built, largest)
        })
    }

    fn report_opened(&mut self, packet: &OpenedPacket<T::Link>) {
        self.events(|events| report_packet::<T, P>(events, packet));
    }

    fn close_written(&mut self) -> bool {
        self.read_reason(|record| record.is_written())
    }

    fn dispatch_frame(
        &mut self,
        _: &LinkIdOf<T>,
        frame: <P as FrameSet>::Run<Bytes>,
        facts: &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
        closing: bool,
    ) -> Result<(), ConnectionErrorOf<P>> {
        self.frames(|mut loan| Frames::dispatch_frame(&mut loan, frame, (facts, closing)))
    }

    fn record_opened(
        &mut self,
        packet: &OpenedPacket<T::Link>,
        admission: Admission,
        facts: &PacketFacts,
    ) -> RecordedPacket {
        self.journals(|steps| {
            steps
                .skip()
                .skip()
                .next(|list_pat![journals, max_ranges, acks, timers, waker]| {
                    record_packet::<T, EmptyPos>(
                        list![journals, max_ranges, acks, list![timers, waker]],
                        packet,
                        admission,
                        facts,
                    )
                })
                .0
        })
    }

    fn ack_pending_changed(&mut self) {
        // The receiving path and its ancestors remain live for this batch.
        self.ack_changed(|mut firing| firing.fire(()));
    }

    fn packet_processed(&mut self, at: InstantOf<T>) -> bool {
        self.idle(|idle| idle.packet_processed(at))
    }

    fn idle_deadline_changed(&mut self, _over: &LinkIdOf<T>) {
        // An admitted datagram can outlive its arrival link path. Idle
        // belongs to the connection and uses the live logical path.
        self.idle_changed(|mut firing| firing.fire(()));
    }

    fn discard_initial_after_handshake(&mut self, at: InstantOf<T>) {
        let discarded = self.discard_initial(|list_pat![keys, crypto, events]| {
            discard_initial_fields::<T, P>(keys, crypto, events, at)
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
