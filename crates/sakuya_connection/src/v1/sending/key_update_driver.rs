//! Prepare the sending key generation before writing the next batch.

use frunk_core::{HList, hlist_pat};
use nitori_driver::need::{At, Cap, Members, Mut, Plus, Pos, Ref, Under, View};
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind,
    pto::probe_timeout,
    rtt::{INITIAL_RTT, RttEstimate, RttEstimator},
    send_journals::SendJournals,
};

use crate::{
    clock::InstantOf,
    feedback::FeedbackSummariesOf,
    share::LogicalPathKeys,
    v1::{
        Choices, EventsOf,
        aead_usage::{AeadLimitReachedError, AeadUsage},
        common_choices::CommonSide,
        confirmation::HandshakeConfirmation,
        events::{ConnectionEventSink, ConnectionEvents, EventInitiator, KeyChange},
        key_phase::KeyPhaseNumbers,
        key_update::update_now,
        keys::{
            OneRttKeys,
            timer::{OneRttGenerationChanged, longest_pto},
        },
        pto::driver::RecoveryThresholds,
        recovery::{RttOf, driver::RecoveryRtt, timeout_driver::RecoveryPeerLimits},
        spaces::{DEFAULT_MAX_ACK_DELAY, send_journals_driver::PathSendJournalsOf},
        state_choices::StateMakerChoices,
    },
};

type Keys<T> = OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>;
type Sink<T, P> = Mut<ConnectionEventSink<EventsOf<T, P>>>;
type Rtts<T, P> =
    At<HandshakeConfirmation, Under<HandshakeConfirmation, Ref<RecoveryRtt<RttOf<T, P>>>>>;
type Settings<T, P> = HList![
    Mut<Keys<T>>, Mut<AeadUsage>, Mut<KeyPhaseNumbers>, Ref<PathSendJournalsOf<T, P>>,
    Ref<HandshakeConfirmation>, Ref<RecoveryThresholds>, Ref<RecoveryPeerLimits>, Rtts<T, P>,
];
pub(super) type PrepareSendKeys<T, P> =
    Plus<HList![Settings<T, P>, Sink<T, P>, Cap<OneRttGenerationChanged>]>;

pub(super) fn prepare_send_keys<T, P, I: Pos>(
    mut needs: View<'_, PrepareSendKeys<T, P>, I>,
    now: InstantOf<T>,
) -> Result<(), AeadLimitReachedError>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + 'static,
    EventsOf<T, P>: ConnectionEvents<InstantOf<T>> + 'static,
{
    let updated = {
        let hlist_pat![
            keys, usage, phases, journals, confirmed, thresholds, peer, rtts
        ] = needs.take::<Settings<T, P>, _>();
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
            longest_pto(
                rtts.iter().map(|(_, rtt)| rtt.0.estimate()),
                granularity,
                peer.max_ack_delay,
                fallback,
            )
        })?;
        let changed = initiate && keys.initiate_update().is_some();
        if initiate {
            usage.send_keys_updated();
        }
        let Some(send) = keys.send() else {
            return Ok(());
        };
        let generation = send.generation().generation();
        if phases.lowest_sent(generation).is_none() {
            phases.sent(generation, next);
        }
        changed.then_some((generation, peer.max_ack_delay))
    };
    if let Some((generation, peer_delay)) = updated {
        needs
            .take::<Cap<OneRttGenerationChanged>, _>()
            .fire(peer_delay);
        if let Some(events) = needs.take::<Sink<T, P>, _>().active() {
            let key = KeyChange::updated(
                <T::Side as CommonSide>::ROLE,
                generation,
                EventInitiator::Local,
            );
            events.key_updated(now, key);
        }
    }
    Ok(())
}
