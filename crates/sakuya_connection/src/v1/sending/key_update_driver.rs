//! Prepare the sending key generation before writing the next batch.

use core::time::Duration;

use nitori_driver::need::{
    BranchSource, Cap, Clock, Fire, LentClock, Members, Mut, Pos, Ref, Sequential, Under,
};
use nitori_hetero::{List, list_pat};
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind,
    pto::probe_timeout,
    rtt::{INITIAL_RTT, RttEstimate},
    send_journals::SendJournals,
};

use crate::{
    clock::{ConnectionChoices, InstantOf},
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    protocol::{OneRttKeyOf, ProtocolList, VersionOf},
    share::{LogicalPathKeys, PathKey},
    v1::{
        Choices, EventsOf,
        aead_usage::{AeadLimitReachedError, AeadUsage, check_keys_without_update},
        close::roles_driver::close_rtt_estimate,
        close_request::DatagramAcceptance,
        common_choices::CommonSide,
        confirmation::{HandshakeConfirmation, HandshakePhase},
        events::{ConnectionEventSink, ConnectionEvents, EventInitiator, KeyChange},
        key_phase::KeyPhaseNumbers,
        key_update::prepare_send_generation_for,
        keys::{
            OneRttKeysOf, OneRttProtection,
            timer::{OneRttGenerationChanged, longest_pto},
        },
        pto::driver::RecoveryThresholds,
        recovery::{RttOf, driver::RecoveryRtt, timeout_driver::RecoveryPeerLimits},
        spaces::{DEFAULT_MAX_ACK_DELAY, send_journals_driver::PathSendJournalsOf},
    },
};

/// The sending key and the connection and logical path fields it needs.
pub struct SendKeyUpdateFields<
    'a,
    T: Choices,
    P: ProtocolList + LogicalPathKeys + FeedbackSummariesOf,
> where
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    FeedbackSummaryOf<T, P>: 'static,
{
    pub keys: &'a mut OneRttKeysOf<T, P>,
    pub usage: &'a mut AeadUsage,
    pub phases: &'a mut KeyPhaseNumbers,
    pub journals: &'a PathSendJournalsOf<T, P>,
    pub confirmed: &'a HandshakeConfirmation,
    pub thresholds: &'a RecoveryThresholds,
    pub peer: &'a RecoveryPeerLimits,
}

/// What to publish of a key update after releasing the key fields.
pub struct UpdatedSendKey {
    /// The new sending generation.
    pub generation: u64,
    /// The previous receiving generation, when the update discarded it.
    pub discarded: Option<u64>,
    /// The peer's maximum acknowledgement delay.
    pub peer_delay: Option<Duration>,
}

impl<T, P> SendKeyUpdateFields<'_, T, P>
where
    T: Choices,
    P: ProtocolList + LogicalPathKeys + FeedbackSummariesOf + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    FeedbackSummaryOf<T, P>: 'static,
{
    /// Prepare the sending key, querying the recovery estimates only if needed.
    /// First check the keys that are never updated: those of the spaces that
    /// are left, and the 0-RTT keys while there are no 1-RTT keys to send with.
    pub fn prepare(
        self,
        now: InstantOf<T>,
        clock: &LentClock<T::Clock>,
        estimates: impl Iterator<Item = RttEstimate>,
    ) -> Result<Option<UpdatedSendKey>, AeadLimitReachedError> {
        let Self {
            keys,
            usage,
            phases,
            journals,
            confirmed,
            thresholds,
            peer,
        } = self;
        let spaces = &journals.spaces;
        let zero_rtt = keys.send().is_none().then_some(&spaces.application_data);
        for space in [spaces.initial.as_ref(), spaces.handshake.as_ref(), zero_rtt]
            .into_iter()
            .flatten()
        {
            check_keys_without_update(space.next_packet_number())?;
        }
        let next = spaces.application_data.next_packet_number();
        let previous = keys.previous_generation();
        let changed = prepare_send_generation_for::<_, _, _, PathKey<P>, _, _>(
            keys,
            usage,
            *confirmed,
            phases,
            next,
            now,
            |at, by| clock.checked_add(at, by),
            || {
                let granularity = thresholds.0.granularity();
                let fallback = probe_timeout(
                    &RttEstimate::initial(INITIAL_RTT),
                    granularity,
                    PacketNumberSpaceKind::ApplicationData,
                    peer.max_ack_delay.unwrap_or(DEFAULT_MAX_ACK_DELAY),
                    0,
                );
                longest_pto(estimates, granularity, peer.max_ack_delay, fallback)
            },
        )?;
        Ok(changed.map(|generation| UpdatedSendKey {
            generation,
            discarded: previous,
            peer_delay: peer.max_ack_delay,
        }))
    }
}

type PrepareSendingKey<T, P> = List![
    List![
        Mut<OneRttKeysOf<T, P>>,
        Mut<AeadUsage>,
        Mut<KeyPhaseNumbers>,
        Ref<PathSendJournalsOf<T, P>>,
        Cap<HandshakePhase>,
        Ref<RecoveryThresholds>,
        Ref<RecoveryPeerLimits>,
        Under<DatagramAcceptance, Ref<RecoveryRtt<RttOf<T, P>>>>,
        Clock<<T as ConnectionChoices>::Clock>,
    ],
    Fire<OneRttGenerationChanged>,
];

/// Prepare the sending key and fire its reaction after releasing the key fields.
pub fn prepare_sending_key<T, P, I: Pos, Source: BranchSource>(
    steps: Sequential<'_, PrepareSendingKey<T, P>, I, Source>,
    now: InstantOf<T>,
) -> Result<Option<UpdatedSendKey>, AeadLimitReachedError>
where
    T: Choices,
    P: ProtocolList + LogicalPathKeys + FeedbackSummariesOf + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    FeedbackSummaryOf<T, P>: 'static,
{
    let (prepared, steps) = steps.next(
        |list_pat![
            keys, usage, phases, journals, confirmed, thresholds, peer, rtts, clock
        ]| {
            SendKeyUpdateFields::<T, P> {
                keys,
                usage,
                phases,
                journals,
                confirmed: &confirmed,
                thresholds,
                peer,
            }
            .prepare(
                now,
                clock,
                rtts.iter()
                    .map(|(_, rtt)| close_rtt_estimate::<InstantOf<T>, _>(rtt)),
            )
        },
    );
    let Some(updated) = prepared? else {
        return Ok(None);
    };
    steps.next(|mut firing| firing.fire(updated.peer_delay));
    Ok(Some(updated))
}

/// Report a sending key change after the generation reaction has run.
pub fn report_send_key_update<T, P>(
    events: &mut ConnectionEventSink<EventsOf<T, P>>,
    now: InstantOf<T>,
    updated: &UpdatedSendKey,
) where
    T: Choices,
    P: 'static,
    EventsOf<T, P>: ConnectionEvents<InstantOf<T>> + 'static,
{
    if let Some(events) = events.active() {
        let key = KeyChange::updated(
            <T::Side as CommonSide>::ROLE,
            updated.generation,
            EventInitiator::Local,
        );
        events.key_updated(now, key);
        if let Some(previous) = updated.discarded {
            let peer = <T::Side as CommonSide>::ROLE.peer();
            events.key_discarded(now, KeyChange::generation(peer, previous));
        }
    }
}
