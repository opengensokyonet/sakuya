//! Check and apply packet protection state before dispatching frames.

use core::time::Duration;

use nitori_hetero::sum::Alternative;

use sakuya_packet_protection_v1::version::VersionProtection;

use crate::{
    clock::InstantOf,
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    protocol::{OneRttKeyOf, ProtocolList, VersionOf},
    share::{LogicalPathKeys, PathKey},
    v1::{
        Choices, EventsOf, Part,
        aead_usage::AeadUsage,
        common_choices::CommonSide,
        error::{ConnectionError, V1ConnectionErrorOf},
        events::{ConnectionEventSink, ConnectionEvents, EventInitiator, KeyChange, PacketEvents},
        key_phase::KeyPhaseNumbers,
        key_update::check_peer_update,
        keys::{OneRttKeys, OneRttProtection},
        state_choices::StateMakerChoices,
    },
};

use super::{OpenedPacket, ReceiveGeneration, report_received, reserved_bits_set, v1_error};

/// Reject nonzero reserved bits after both layers of protection are gone.
pub fn check_header<T, P, Ie, V>(
    packet: &OpenedPacket<impl Sized, T::Link, V>,
) -> Result<(), ConnectionErrorOf<P>>
where
    T: Choices,
    P: ConnectionErrorsOf<ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>>,
{
    let level = packet.level;
    if reserved_bits_set(level, packet.opened.first_byte) {
        return Err(v1_error::<P, Ie>(ConnectionError::ReservedBitsSet {
            level,
        }));
    }
    Ok(())
}

/// Report a packet that was opened, before dispatching its frames.
pub fn report_packet<T, P, V>(
    sink: &mut ConnectionEventSink<EventsOf<T, P>>,
    packet: &OpenedPacket<impl AsRef<[u8]>, T::Link, V>,
) where
    T: Choices,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P>,
{
    report_received::<_, P, _>(
        sink,
        packet.arrival.at(),
        packet.level,
        &packet.opened,
        packet.bytes.as_ref(),
    );
}

/// The receive generations selected by the choices' packet protection backend.
#[doc(hidden)]
pub type ReceiveKeys<T, P = ::nitori_driver::nitori_hetero::List![Part]> = OneRttKeys<
    <T as StateMakerChoices>::Crypto,
    InstantOf<T>,
    VersionOf<P>,
    OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>,
>;

/// The independent phases needed before dispatching a packet's frames.
#[doc(hidden)]
pub trait ReceiveKeyPhases<T: Choices, P: ProtocolList> {
    fn phase_numbers<R>(&mut self, use_numbers: impl FnOnce(&mut KeyPhaseNumbers) -> R) -> R;
    fn promote_receive_key<R>(
        &mut self,
        promote: impl FnOnce(&mut ReceiveKeys<T, P>, Option<Duration>) -> R,
    ) -> R;
    fn receive_key_changed(&mut self, peer_delay: Option<Duration>);
    fn report_receive_key(
        &mut self,
        report: impl FnOnce(&mut AeadUsage, &mut ConnectionEventSink<EventsOf<T, P>>),
    );
}

/// Note the first number of a current generation or promote a new one.
/// The packet has been admitted to the path but its frames are still unread.
pub fn accept_key_generation<T, P, Ie>(
    phases: &mut impl ReceiveKeyPhases<T, P>,
    packet: &OpenedPacket<impl Sized, T::Link, VersionOf<P>>,
) -> Result<(), ConnectionErrorOf<P>>
where
    T: Choices,
    P: ProtocolList
        + LogicalPathKeys
        + ConnectionErrorsOf<ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>>,
    VersionOf<P>: VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    EventsOf<T, P>: 'static,
{
    let Some((generation, current, lowest)) = packet.one_rtt else {
        return Ok(());
    };
    let number = packet.number();
    match generation {
        ReceiveGeneration::Current if lowest.is_none_or(|lowest| number < lowest) => {
            phases.phase_numbers(|phases| phases.received(current, number));
        }
        ReceiveGeneration::Next => {
            // The packet may have waited for its link path since it opened,
            // and a packet of another logical path made the generation it
            // opened with current meanwhile: one update promotes once.
            let now = phases.promote_receive_key(|keys, _| keys.current_generation());
            if let Some(now) = now
                && now != current
            {
                if now == current + 1 {
                    phases.phase_numbers(|phases| phases.received(now, number));
                }
                return Ok(());
            }
            let Some((promotion, replaced, peer_delay)) =
                phases.promote_receive_key(|keys, peer_delay| {
                    // the generation the promotion takes the place of, when
                    // the time to drop it has not come yet
                    let replaced = keys.previous_generation();
                    keys.promote_next_for::<PathKey<P>>()
                        .map(|(promotion, _)| (promotion, replaced, peer_delay))
                })
            else {
                return Ok(());
            };
            phases.receive_key_changed(peer_delay);
            phases
                .phase_numbers(|phases| check_peer_update(phases, promotion, number))
                .map_err(|source| v1_error::<P, Ie>(ConnectionError::KeyUpdate { source }))?;
            phases.report_receive_key(|usage, sink| {
                if promotion.send_updated {
                    usage.send_keys_updated();
                }
                if let Some(events) = sink.active() {
                    let at = packet.arrival.at();
                    let own = <T::Side as CommonSide>::ROLE;
                    let generation = promotion.generation;
                    let initiator = if promotion.send_updated {
                        EventInitiator::Remote
                    } else {
                        EventInitiator::Local
                    };
                    events.key_updated(at, KeyChange::updated(own.peer(), generation, initiator));
                    if promotion.send_updated {
                        events.key_updated(at, KeyChange::updated(own, generation, initiator));
                    }
                    if let Some(replaced) = replaced {
                        events.key_discarded(at, KeyChange::generation(own.peer(), replaced));
                    }
                }
            });
            phases.phase_numbers(|phases| phases.promoted(promotion.generation, number));
        }
        ReceiveGeneration::Current | ReceiveGeneration::Previous => {}
    }
    Ok(())
}
