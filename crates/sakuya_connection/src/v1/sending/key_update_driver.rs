//! Prepare the sending key generation before writing the next batch.

use core::time::Duration;

use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind,
    pto::probe_timeout,
    rtt::{INITIAL_RTT, RttEstimate},
    send_journals::SendJournals,
};

use crate::{
    clock::InstantOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    share::LogicalPathKeys,
    v1::{
        Choices, EventsOf,
        aead_usage::{AeadLimitReachedError, AeadUsage},
        common_choices::CommonSide,
        confirmation::HandshakeConfirmation,
        events::{ConnectionEventSink, ConnectionEvents, EventInitiator, KeyChange},
        key_phase::KeyPhaseNumbers,
        key_update::update_now,
        keys::{OneRttKeys, timer::longest_pto},
        pto::driver::RecoveryThresholds,
        recovery::timeout_driver::RecoveryPeerLimits,
        spaces::{DEFAULT_MAX_ACK_DELAY, send_journals_driver::PathSendJournalsOf},
        state_choices::StateMakerChoices,
    },
};

/// The sending key and the connection and logical path fields it needs.
pub struct SendKeyUpdateFields<'a, T: Choices, P: LogicalPathKeys + FeedbackSummariesOf>
where
    FeedbackSummaryOf<T, P>: 'static,
{
    pub keys: &'a mut OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>,
    pub usage: &'a mut AeadUsage,
    pub phases: &'a mut KeyPhaseNumbers,
    pub journals: &'a PathSendJournalsOf<T, P>,
    pub confirmed: &'a HandshakeConfirmation,
    pub thresholds: &'a RecoveryThresholds,
    pub peer: &'a RecoveryPeerLimits,
}

/// The generation and acknowledgement delay to publish after releasing the key fields.
pub struct UpdatedSendKey {
    pub generation: u64,
    pub peer_delay: Option<Duration>,
}

impl<T, P> SendKeyUpdateFields<'_, T, P>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
{
    /// Prepare the sending key, querying the recovery estimates only if needed.
    pub fn prepare(
        self,
        now: InstantOf<T>,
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
        let next = journals.0.application_data.next_packet_number();
        let initiate = update_now(keys, usage, *confirmed, now, || {
            let granularity = thresholds.0.granularity();
            let fallback = probe_timeout(
                &RttEstimate::initial(INITIAL_RTT),
                granularity,
                PacketNumberSpaceKind::ApplicationData,
                peer.max_ack_delay.unwrap_or(DEFAULT_MAX_ACK_DELAY),
                0,
            );
            longest_pto(estimates, granularity, peer.max_ack_delay, fallback)
        })?;
        let changed = initiate && keys.initiate_update().is_some();
        if initiate {
            usage.send_keys_updated();
        }
        let Some(send) = keys.send() else {
            return Ok(None);
        };
        let generation = send.generation().generation();
        if phases.lowest_sent(generation).is_none() {
            phases.sent(generation, next);
        }
        Ok(changed.then_some(UpdatedSendKey {
            generation,
            peer_delay: peer.max_ack_delay,
        }))
    }
}

/// Report a sending key change after the generation reaction has run.
pub fn report_send_key_update<T, P>(
    events: &mut ConnectionEventSink<EventsOf<T, P>>,
    now: InstantOf<T>,
    generation: u64,
) where
    T: Choices,
    P: 'static,
    EventsOf<T, P>: ConnectionEvents<InstantOf<T>> + 'static,
{
    if let Some(events) = events.active() {
        let key = KeyChange::updated(
            <T::Side as CommonSide>::ROLE,
            generation,
            EventInitiator::Local,
        );
        events.key_updated(now, key);
    }
}
