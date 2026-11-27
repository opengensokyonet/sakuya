//! Check and apply packet protection state before dispatching frames.

use frunk_core::HList;
use nitori_driver::need::{Cap, Mut, Plus, Pos, Ref, View};
use sakuya_wire::parts::CoprodInjector;

use crate::{
    clock::InstantOf,
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    v1::{
        Choices, EventsOf,
        aead_usage::AeadUsage,
        common_choices::CommonSide,
        error::{ConnectionError, V1ConnectionErrorOf},
        events::{ConnectionEventSink, ConnectionEvents, EventInitiator, KeyChange, PacketEvents},
        key_phase::KeyPhaseNumbers,
        key_update::check_peer_update,
        keys::{OneRttKeys, timer::OneRttGenerationChanged},
        recovery::timeout_driver::RecoveryPeerLimits,
        state_choices::StateMakerChoices,
    },
};

use super::{OpenedPacket, ReceiveGeneration, report_received, reserved_bits_set, v1_error};

/// Reject nonzero reserved bits after both layers of protection are gone.
pub fn check_header<T, P, Ie>(packet: &OpenedPacket<T::Link>) -> Result<(), ConnectionErrorOf<P>>
where
    T: Choices,
    P: ConnectionErrorsOf<ConnectionErrors: CoprodInjector<V1ConnectionErrorOf<P>, Ie>>,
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
pub fn report_packet<T, P>(
    sink: &mut ConnectionEventSink<EventsOf<T, P>>,
    packet: &OpenedPacket<T::Link>,
) where
    T: Choices,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P>,
{
    report_received::<_, P, _>(
        sink,
        packet.arrival.at(),
        packet.level,
        &packet.opened,
        &packet.bytes,
    );
}

type Generations<T> = Mut<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>;
type Report<T, P> = Mut<ConnectionEventSink<EventsOf<T, P>>>;

/// The key generations of the connection and the phase numbers of this path.
pub type AcceptKeyGeneration<T, P> = Plus<
    HList![
        Generations<T>,
        Mut<KeyPhaseNumbers>,
        Ref<RecoveryPeerLimits>,
        Mut<AeadUsage>,
        Report<T, P>,
        Cap<OneRttGenerationChanged>,
    ],
>;

/// Note the first number of a current generation or promote a new one.
/// The packet has been admitted to the path but its frames are still unread.
pub fn accept_key_generation<T, P, Ie, I>(
    mut needs: View<'_, AcceptKeyGeneration<T, P>, I>,
    packet: &OpenedPacket<T::Link>,
) -> Result<(), ConnectionErrorOf<P>>
where
    T: Choices,
    P: ConnectionErrorsOf<ConnectionErrors: CoprodInjector<V1ConnectionErrorOf<P>, Ie>>,
    EventsOf<T, P>: 'static,
    I: Pos,
{
    let Some((generation, current, lowest)) = packet.one_rtt else {
        return Ok(());
    };
    let number = packet.number();
    match generation {
        ReceiveGeneration::Current if lowest.is_none_or(|lowest| number < lowest) => {
            needs
                .take::<Mut<KeyPhaseNumbers>, _>()
                .received(current, number);
        }
        ReceiveGeneration::Next => {
            let Some((promotion, _)) = needs.take::<Generations<T>, _>().promote_next() else {
                return Ok(());
            };
            let peer_delay = needs.take::<Ref<RecoveryPeerLimits>, _>().max_ack_delay;
            needs
                .take::<Cap<OneRttGenerationChanged>, _>()
                .fire(peer_delay);
            check_peer_update(needs.take::<Mut<KeyPhaseNumbers>, _>(), promotion, number)
                .map_err(|source| v1_error::<P, Ie>(ConnectionError::KeyUpdate { source }))?;
            if promotion.send_updated {
                needs.take::<Mut<AeadUsage>, _>().send_keys_updated();
            }
            if let Some(events) = needs.take::<Report<T, P>, _>().active() {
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
            }
            needs
                .take::<Mut<KeyPhaseNumbers>, _>()
                .promoted(promotion.generation, number);
        }
        ReceiveGeneration::Current | ReceiveGeneration::Previous => {}
    }
    Ok(())
}
