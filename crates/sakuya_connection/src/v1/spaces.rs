//! What a logical path keeps for each packet number space: its packet
//! number state, its receive journals, its ACK obligation and its send
//! journals.
//!
//! Each is one component of [`PacketNumberSpaces`]: the value for a space
//! does not know which space it is. A space exists until its keys are
//! discarded, so a logical path built after the Initial or Handshake keys
//! are discarded has no such space.
//!
//! The send journals record each packet sent with the feedback summaries
//! of its frames, until it is acknowledged, or declared lost and its
//! retention ended.

pub(super) mod ack_driver;
pub(super) mod driver;
#[cfg(feature = "test-util")]
#[doc(hidden)]
pub use driver::PacketNumbers;
pub(super) mod receive_journals_driver;
pub(super) mod retirement_driver;
#[doc(hidden)]
pub use retirement_driver::{
    __nitori_Reaction_RemovePathSpace, __nitori_Reaction_RetireDiscardedHandshakeSpace,
    __nitori_Reaction_RetireDiscardedInitialSpace, RemovePathSpace, RetireDiscardedHandshakeSpace,
    RetireDiscardedInitialSpace, RetirePathSpace, RetiringSpace,
};
pub(super) mod send_journals_driver;
#[cfg(feature = "test-util")]
#[doc(hidden)]
pub use send_journals_driver::PathSendJournals;

use crate::v1::common_choices::V1Choices;
use crate::v1::state_choices::StateHostChoices;
use core::time::Duration;

use sakuya_recovery_v1::packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaces};
use sakuya_wire::parts::Lookup;
use sakuya_wire_v1::encryption_level::EncryptionLevel;
use sakuya_wire_v1::parameters::ParametersOf;
use sakuya_wire_v1::transport_parameters::{
    TransportParameterSlots, TransportParameterSpace, integer::MaxAckDelay,
};

use crate::v1::AckObligationOf;
use crate::{feedback::FeedbackSummaryOf, share::LinkPathIdentifierOf};

use super::parameters::PeerTransportParameters;

/// The ACK obligations of a logical path, of the type the choices `T`
/// give.
pub type AckObligationsOf<T> = PacketNumberSpaces<AckObligationOf<T>>;

/// The send journals of a logical path, of the type the choices `T` give,
/// for the summaries and the link paths of the list of parts `L`.
pub type SendJournalsOf<T, L> = PacketNumberSpaces<
    <<T as V1Choices>::Host as StateHostChoices<T>>::SendJournals<
        FeedbackSummaryOf<T, L>,
        LinkPathIdentifierOf<T, L>,
    >,
>;

/// The `max_ack_delay` a peer assumes when the parameter is absent (RFC
/// 9000 §18.2): 25 ms.
pub const DEFAULT_MAX_ACK_DELAY: Duration = Duration::from_millis(25);

/// The `max_ack_delay` among version 1's transport parameters: its default
/// when absent.
fn max_ack_delay<S: Lookup<Option<MaxAckDelay>, I>, I>(slots: &S) -> Duration {
    slots
        .get()
        .as_ref()
        .map_or(DEFAULT_MAX_ACK_DELAY, |delay: &MaxAckDelay| {
            Duration::from_millis(delay.get().get())
        })
}

/// The peer's `max_ack_delay` once its transport parameters are known: its
/// default when absent; `None` while they are not known.
///
/// Remembered parameters do not count: a client does not use a remembered
/// `max_ack_delay` (RFC 9000 §7.4.1).
pub(super) fn peer_max_ack_delay<L, I>(
    peer: &PeerTransportParameters<TransportParameterSlots<L>>,
) -> Option<Duration>
where
    L: ParametersOf<TransportParameterSpace>,
    TransportParameterSlots<L>: Lookup<Option<MaxAckDelay>, I>,
{
    peer.known().map(max_ack_delay)
}

// ---- the packet number state ----

// ---- the receive journals ----

// ---- the ACK obligations ----

// ---- the send journals ----

/// The packet number space of the packets of `level`.
pub(super) fn space_of(level: EncryptionLevel) -> PacketNumberSpaceKind {
    match level {
        EncryptionLevel::Initial => PacketNumberSpaceKind::Initial,
        EncryptionLevel::Handshake => PacketNumberSpaceKind::Handshake,
        EncryptionLevel::ZeroRtt | EncryptionLevel::OneRtt => {
            PacketNumberSpaceKind::ApplicationData
        }
    }
}
