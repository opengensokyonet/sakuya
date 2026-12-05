//! The call that follows the datagram size limit of a logical link.
//!
//! Each logical link entry runs this call,
//! beside the one that follows the link's end ([`super::link_end`]).
//! The link's limit ([`Link::max_datagram_size`](sakuya_link::Link::max_datagram_size)) is otherwise read only
//! because something else happened: a link path's planner reads it when
//! another event it subscribes to happens, and the sending call where a
//! datagram starts to be filled, which happens only when the send strategy
//! plans one. No read happens because the limit itself changed, and
//! content held back by the limit can be the last thing left to send. So
//! the call waits on the link's own report that the limit may have changed
//! ([`Link::max_datagram_size_changed`](sakuya_link::Link::max_datagram_size_changed)), and each time it is woken it
//! publishes that the ceiling changed ([`LinkCeilingChanged`]): the
//! planner of every link path over the logical link subscribes to it,
//! reads the limit again after the call's lend and tells its strategy what
//! the link path can send with the limit as it is now. A limit that grew
//! lets held content go; one below the least size every path supports
//! stops the link path's ordinary content at once, without waiting for the
//! next datagram.
//!
//! The call makes the next future before the planners read the limit, so a
//! change after that read is reported by the future it awaits. It starts
//! woken, and its first poll is the same as a wake: a change between the
//! planners' first read and that poll is not missed.

pub(super) mod driver;

use super::component_events::LinkCeilingChanged;

/// The kind of the call of an entry of a logical link. It subscribes to
/// nothing: only the link wakes it.
#[derive(Debug)]
pub struct LinkCeilingWatchingKind;
