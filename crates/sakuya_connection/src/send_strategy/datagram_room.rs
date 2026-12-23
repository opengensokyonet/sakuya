//! How much one datagram's frames may take now for a destination, as the
//! send strategy answers it ([`AnswerDatagramRoom`]).
//!
//! What a destination means is the strategy's, so the strategy answers for
//! it: the connection reads afresh, from each link path's own components,
//! how many bytes the frames of one 1-RTT packet of it can take now
//! ([`LinkPathDatagramRoom`]), and hands them to the strategy, which
//! answers for the destination from them. Nothing keeps a copy of them.
//! Answering is a capability a strategy may have: what asks for the answer
//! asks for it on its own `where` clause. So is telling when the answer may
//! have changed ([`WatchDatagramRoom`]), apart from answering.

use core::task::Waker;

use super::{LinkPathRoleKind, SendStrategy, SendStrategyTypes};

/// What one link path can give the frames of one 1-RTT packet now
/// (`LinkPathDatagramRoom`), as the connection reads it from the link
/// path's components when it is asked: `Id` is what identifies the link
/// path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LinkPathDatagramRoom<Id> {
    /// The link path.
    pub link_path: Id,
    /// What it does, as the strategy is told of its role.
    pub role: LinkPathRoleKind,
    /// The bytes the frames of one 1-RTT packet of the link path can take
    /// now: the size its datagrams are sent at, less the packet's header,
    /// with the shortest connection ID offered for it, and its AEAD tag.
    pub frame_room: usize,
}

/// A send strategy that answers how much one datagram's frames may take now
/// for a destination (`AnswerDatagramRoom`): a capability a strategy may
/// have beside [`SendStrategy`]; what asks for the answer, such as the
/// handle of an established layer, asks for it on its own `where` clause.
pub trait AnswerDatagramRoom<I: SendStrategyTypes>: SendStrategy<I> {
    /// The most bytes the frames of one 1-RTT packet may take now for
    /// content sent to `destination`, from what each link path can give
    /// them now (`link_paths`); `None` when none of the link paths the
    /// destination allows can send it now.
    fn frame_room(
        &self,
        destination: &Self::Destination,
        link_paths: impl Iterator<Item = LinkPathDatagramRoom<I::LinkPathIdentifier>>,
    ) -> Option<usize>;
}

/// A send strategy that tells when an answer of
/// [`frame_room`](AnswerDatagramRoom::frame_room) may have changed
/// (`WatchDatagramRoom`): a capability a strategy may have beside
/// [`AnswerDatagramRoom`], polled by what waits for the change.
///
/// The change carries no value: the answer is read again. It may be told
/// of a change that did not happen, and never misses one. What waits makes
/// its record of the generation before it reads the answer, so a change
/// after the read is not lost:
///
/// ```ignore
/// let seen = strategy.datagram_room_generation();
/// let room = strategy.frame_room(&destination, link_paths);
/// // use the room; later, to wait for a change:
/// if strategy.datagram_room_generation() == seen {
///     strategy.wake_on_datagram_room_change(cx.waker());
///     // An independent intake may have changed the answer during
///     // registration. Wait only if the generation is still the same.
///     if strategy.datagram_room_generation() == seen {
///         return Poll::Pending;
///     }
/// }
/// ```
pub trait WatchDatagramRoom<I: SendStrategyTypes>: AnswerDatagramRoom<I> {
    /// An input to the link path readings may have changed. Advance the
    /// generation and wake waiters even if the next plan sees the same
    /// inputs as the previous plan: a reader may have seen an intermediate
    /// value, or the sender may still be waiting on the link.
    fn datagram_room_inputs_changed(&mut self);

    /// A count that changes whenever an answer of
    /// [`frame_room`](AnswerDatagramRoom::frame_room) may have changed: it
    /// may change when no answer did, and never stays when one did.
    fn datagram_room_generation(&self) -> u64;

    /// Wake `waker` at the next change of the generation, once; waking
    /// the same task again before then keeps one record of it.
    fn wake_on_datagram_room_change(&mut self, waker: &Waker);
}
