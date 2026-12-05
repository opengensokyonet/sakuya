//! The call that follows the end of a logical link.
//!
//! Each logical link entry runs this call alongside the one that follows
//! its datagram size limit. The call waits for the link's end
//! ([`Link::ended`](sakuya_link::Link::ended)) on the entry's clone of the link, and
//! then ends what ran over it, one request after the other:
//!
//! - while another link path is left over another link, it asks for the
//!   end of each link path over this one; the connection goes on, and the
//!   entry ends with the last of them;
//! - when none is left and the record of why the connection closed is
//!   empty, it writes this endpoint's reason, the end of the link with the
//!   link's reason ([`LocalCloseCause::LinkEnded`](super::close::LocalCloseCause::LinkEnded)), and asks for the
//!   connection to end at once: no close is sealed, and the connection
//!   enters neither closing nor draining;
//! - when the record has a reason already, that reason stays, and the call
//!   asks for the end of each link path over this link; the record then
//!   asks for the connection's end once no link path is left.
//!
//! A link path ended this way ends as any link path does: what it has in
//! flight is handed back to the frame sources as lost.

pub(super) mod driver;

/// The kind of the call that follows the end of a logical link. It
/// subscribes to nothing: only the link wakes it.
#[derive(Debug)]
pub struct LinkEndWatchingKind;
