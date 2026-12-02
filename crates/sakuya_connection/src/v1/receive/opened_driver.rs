//! Check and apply packet protection state before dispatching frames.

use core::time::Duration;

use nitori_driver::need::{Mut, Ref};
use nitori_hetero::sum::Alternative;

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
        keys::OneRttKeys,
        recovery::timeout_driver::RecoveryPeerLimits,
        state_choices::StateMakerChoices,
    },
};

use super::{OpenedPacket, ReceiveGeneration, report_received, reserved_bits_set, v1_error};

/// Reject nonzero reserved bits after both layers of protection are gone.
pub fn check_header<T, P, Ie>(packet: &OpenedPacket<T::Link>) -> Result<(), ConnectionErrorOf<P>>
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

/// The receive generations selected by the choices' packet protection backend.
#[doc(hidden)]
pub type ReceiveKeys<T> = OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>;

/// The root key state and the peer delay used when notifying a promotion.
#[doc(hidden)]
pub type PromoteReceiveKey<T> =
    ::nitori_driver::nitori_hetero::List![Mut<ReceiveKeys<T>>, Ref<RecoveryPeerLimits>,];

/// The fields to report a successful key change after checking the peer.
#[doc(hidden)]
pub type ReportReceiveKey<T, P> = ::nitori_driver::nitori_hetero::List![
    Mut<AeadUsage>,
    Mut<ConnectionEventSink<EventsOf<T, P>>>,
];

/// The independent phases needed before dispatching a packet's frames.
#[doc(hidden)]
pub trait ReceiveKeyPhases<T: Choices, P> {
    fn phase_numbers<R>(&mut self, use_numbers: impl FnOnce(&mut KeyPhaseNumbers) -> R) -> R;
    fn promote_receive_key<R>(
        &mut self,
        promote: impl FnOnce(&mut ReceiveKeys<T>, Option<Duration>) -> R,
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
    packet: &OpenedPacket<T::Link>,
) -> Result<(), ConnectionErrorOf<P>>
where
    T: Choices,
    P: ConnectionErrorsOf<ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>>,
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
            let Some((promotion, peer_delay)) = phases.promote_receive_key(|keys, peer_delay| {
                keys.promote_next()
                    .map(|(promotion, _)| (promotion, peer_delay))
            }) else {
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
                }
            });
            phases.phase_numbers(|phases| phases.promoted(promotion.generation, number));
        }
        ReceiveGeneration::Current | ReceiveGeneration::Previous => {}
    }
    Ok(())
}
