//! The retirement of a logical path's Initial and Handshake packet number
//! spaces once the keys of their level are discarded (RFC 9002 §6.4,
//! Appendix A.11).
//!
//! [`PacketNumberSpaceRetirement`] is a component of each logical path
//! that subscribes to the Initial and the Handshake keys discarded. When it
//! finds the keys of a level discarded while the logical path still has its
//! space, it retires the space, once:
//!
//! 1. On each link path of the logical path with a recovery layer, the
//!    packets of the space still outstanding leave the bytes in flight, and
//!    the lent congestion controller hears of them as removed without a
//!    signal; the loss detection state of the space goes, with its loss
//!    time and the packets it keeps as declared lost; and the probe
//!    timeout's backoff is reset. The probe timeout computes its deadline
//!    when it is read, from the spaces left, so the driver reads one that
//!    may be earlier (§6.2.2).
//! 2. The logical path's packet number state, receive journals, ACK
//!    obligation and send journals of the space go. The summaries of the
//!    frames the send journals keep go with them: their frame sources hear
//!    nothing of these packets. That the space retired is published at the
//!    logical path.
//!
//! The Application Data space is never retired. Every way the keys are
//! discarded retires the space the same way: a server processing its first
//! Handshake packet, a client sealing its first, the handshake being
//! confirmed, and the connection draining. A closing connection keeps the
//! receiving half of the keys, and the space with it, until they are
//! discarded.
//!
//! A packet of the space that the sending call sealed but its link had not
//! accepted yet is not outstanding: the sending call removes it from the
//! bytes in flight without a signal when the link accepts it or gives it
//! up.

/// The component of a logical path that retires its Initial and Handshake
/// packet number spaces once the keys of their level are discarded, as the
/// [module documentation](self) says.
///
/// It holds nothing: whether a space is retired is whether the logical
/// path still has it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PacketNumberSpaceRetirement;
