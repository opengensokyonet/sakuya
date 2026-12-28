//! A send buffer keyed by stream offset ([`OffsetMapStreamSendBuffer`]).
use super::covered_bytes::CoveredBytes;
use super::lending::LendingSendBuffer;
use super::visibility::{CoverError, VisibilitySettlement};
use super::{
    AppendError, ApplyResetError, CurrentDestinationOf, DestinationChanges, ExposeUsageError,
    ExposedContent, FinalSizeBeyondWrittenEndError, NextSegment, ReliableSizeBeyondFinalSizeError,
    ResetRetention, SelectedData, SendMarker, StreamSendBuffer, append_error, apply_reset_error,
};
use crate::connection_send_credit::ConnectionCreditReservation;
use crate::send_options::SendOptions;
use crate::send_options::destination::{DestinationFallback, StreamSendDestination, Unfulfilled};
use crate::send_options::urgency::{SendUrgency, Urgency};
use bytes::{Buf, BytesMut};
use core::fmt;
use core::num::NonZeroUsize;
use core::ops::Range;
use nitori_bytes::{SplitTo, SplitToError};
use pieces::Pieces;
use sakuya_var_int::VarInt;
use snafu::{IntoError, ResultExt};
use waiting::{RUN_PIECES, Waiting};

mod lent_blocks;
mod pieces;
mod waiting;

pub use lent_blocks::LentBlocks;

/// A send buffer that keeps each appended piece of data as it arrived, keyed
/// by its stream offset, together with the marker it was written with.
///
/// Appending stores the data without copying the payload; selecting,
/// feedback and a reset split it with [`SplitTo`], also without copying for
/// `Bytes`. Connection credit coverage is kept in an embedded
/// [`VisibilitySettlement`].
///
/// Each piece waits to be sent, is selected and not yet acknowledged, or has
/// no destination left; acknowledged data and data a reset abandoned are
/// gone. The pieces waiting are grouped by the current destination of their
/// markers, and within a destination ordered by urgency, then by offset.
///
/// The selection and feedback of [`StreamSendBuffer`] are implemented for
/// markers that are [`SendOptions`] whose parameters give an urgency
/// ([`SendUrgency`]) and can be compared, and whose destination is a
/// [`StreamSendDestination`].
///
/// [`ready_len`](StreamSendBuffer::ready_len) counts at most
/// [`READY_LEN_PIECES`](Self::READY_LEN_PIECES) pieces, as pieces
/// that were appended apart are never joined: after many small writes of
/// their own data it counts less than waits.
/// The data's [`SplitTo`] cuts at the same lengths as its
/// [`Buf::remaining`] counts.
///
/// # Lending
///
/// The storage it lends ([`LendingSendBuffer`]) is the room left in a block
/// it allocates, of [`FIRST_BLOCK`](Self::FIRST_BLOCK) bytes at first and
/// twice as many each time up to [`LARGEST_BLOCK`](Self::LARGEST_BLOCK), so
/// that a stream that writes little keeps little. When that is less than is
/// wanted and little, the next block is lent with it ([`LentBlocks`]). The
/// room a loan leaves is lent again, and a block whose data is all gone is
/// used again. Data written
/// into the storage with the marker of the data before it joins that data in
/// one piece, as long as none of it was selected: writes of a few bytes that
/// wait together are kept, and counted, as one piece.
pub struct OffsetMapStreamSendBuffer<B, R, M: SendMarker> {
    written_end: VarInt,
    /// The data kept, by offset: not acknowledged and not abandoned by a
    /// reset.
    pieces: Pieces<Piece<B, M>>,
    /// The sum of [`Buf::remaining`] over all pieces currently in `pieces`.
    retained_bytes: u64,
    /// The pieces waiting to be sent, by destination.
    waiting: Waiting<CurrentDestinationOf<M>>,
    visibility: VisibilitySettlement<R>,
    input: Input,
    /// The room left in the block lent last, empty; also of a block that is
    /// full, all of which is there again once its data is gone. `None` before
    /// the first, while it is lent, and once nothing more is written.
    room: Option<BytesMut>,
    /// The size of the next block.
    next_block: usize,
}

/// A piece of data and the marker it was written with.
#[derive(Debug)]
struct Piece<B, M> {
    bytes: PieceBytes<B>,
    marker: M,
    urgency: Urgency,
    state: PieceState,
}

/// The bytes of a piece.
#[derive(Debug)]
enum PieceBytes<B> {
    /// Data that takes no more: appended by a write, or selected.
    Whole(B),
    /// Data written into lent storage and never selected, which data written
    /// into the storage behind it may join.
    Extendable(BytesMut),
}

impl<B: Buf> PieceBytes<B> {
    fn len(&self) -> usize {
        match self {
            Self::Whole(bytes) => bytes.remaining(),
            Self::Extendable(bytes) => bytes.len(),
        }
    }
}

impl<B: SplitTo> SplitTo for PieceBytes<B> {
    fn split_to(&mut self, at: usize) -> Result<Self, SplitToError> {
        match self {
            Self::Whole(bytes) => bytes.split_to(at).map(Self::Whole),
            Self::Extendable(bytes) => SplitTo::split_to(bytes, at).map(Self::Extendable),
        }
    }
}

impl<B: Clone + From<BytesMut>> PieceBytes<B> {
    /// The bytes to send, which take no more from then on.
    fn close(&mut self) -> B {
        if let Self::Extendable(bytes) = self {
            *self = Self::Whole(B::from(core::mem::take(bytes)));
        }
        match self {
            Self::Whole(bytes) => bytes.clone(),
            Self::Extendable(_) => unreachable!("the bytes were closed above"),
        }
    }
}

impl<B: AsRef<[u8]>> AsRef<[u8]> for PieceBytes<B> {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Whole(bytes) => bytes.as_ref(),
            Self::Extendable(bytes) => bytes.as_ref(),
        }
    }
}

impl<B: SplitTo, M> Piece<B, M> {
    // Discarding a suffix never needs a second marker.
    fn truncate(&mut self, at: usize) {
        self.bytes = match self.bytes.split_to(at) {
            Ok(head) => head,
            Err(error) => unreachable!("interior piece boundary: {error}"),
        };
    }
}

impl<B: SplitTo, M: Clone> Piece<B, M> {
    /// Cuts the piece at `at`, an interior point, and returns what lies
    /// behind, with the same state and a copy of the marker.
    fn cut(&mut self, at: usize) -> Self {
        let marker = self.marker.clone();
        let head = match self.bytes.split_to(at) {
            Ok(head) => head,
            // invariant: `at` lies inside the piece.
            Err(error) => unreachable!("cannot split a piece at its interior: {error}"),
        };
        Self {
            bytes: core::mem::replace(&mut self.bytes, head),
            marker,
            urgency: self.urgency,
            state: self.state,
        }
    }
}

/// Where a piece is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PieceState {
    /// It waits to be sent to the current destination of its marker.
    Waiting,
    /// It was selected and is neither acknowledged nor lost.
    Selected,
    /// It was lost or not sent, and its destination has nothing left to fall
    /// back to.
    Exhausted,
}

/// Whether the buffer still takes data.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Input {
    /// Appends are accepted.
    #[default]
    Open,
    /// A reset was applied; the retention is the one applied last.
    Reset(ResetRetention),
}

impl<B, R, M: SendMarker> Default for OffsetMapStreamSendBuffer<B, R, M> {
    fn default() -> Self {
        Self {
            written_end: VarInt::ZERO,
            pieces: Pieces::default(),
            retained_bytes: 0,
            waiting: Waiting::default(),
            visibility: VisibilitySettlement::default(),
            input: Input::Open,
            room: None,
            next_block: Self::FIRST_BLOCK,
        }
    }
}

impl<B, R, M> fmt::Debug for OffsetMapStreamSendBuffer<B, R, M>
where
    B: fmt::Debug,
    R: fmt::Debug,
    M: SendMarker + fmt::Debug,
    CurrentDestinationOf<M>: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OffsetMapStreamSendBuffer")
            .field("written_end", &self.written_end)
            .field("pieces", &self.pieces)
            .field("retained_bytes", &self.retained_bytes)
            .field("waiting", &self.waiting)
            .field("visibility", &self.visibility)
            .field("input", &self.input)
            .field("room", &self.room.as_ref().map(BytesMut::capacity))
            .field("next_block", &self.next_block)
            .finish()
    }
}

impl<B, R, M: SendMarker> OffsetMapStreamSendBuffer<B, R, M> {
    /// How many pieces [`ready_len`](StreamSendBuffer::ready_len) counts at
    /// most, so that one call looks at a bounded part of the order however
    /// small the writes were.
    pub const READY_LEN_PIECES: usize = RUN_PIECES;

    /// The size of the first block whose room is lent.
    pub const FIRST_BLOCK: usize = 1024;

    /// The size blocks grow to.
    pub const LARGEST_BLOCK: usize = 16 * 1024;

    /// The room a loan that wants more is given alone; with less, the next
    /// block is lent too.
    const LEAST_ROOM: usize = 512;

    /// The most one loan holds: what is left in a block, and a whole one.
    pub const LARGEST_LOAN: usize = Self::LEAST_ROOM - 1 + Self::LARGEST_BLOCK;

    /// Total number of bytes currently retained in the buffer: what has not
    /// been acknowledged and not abandoned by a reset. Saturates at
    /// `usize::MAX` for shared data on narrow targets. The internal count
    /// remains exact so subsequent acknowledgments still release bytes.
    pub fn retained_bytes(&self) -> usize {
        usize::try_from(self.retained_bytes).unwrap_or(usize::MAX)
    }

    /// Exact outstanding byte count, including shared data beyond the
    /// address space on narrow platforms.
    pub fn retained_bytes_exact(&self) -> u64 {
        self.retained_bytes
    }

    /// The number of pieces the retained bytes are kept in: one for each
    /// append whose data did not join the piece before it, more once
    /// selecting, feedback or a reset split them.
    pub fn retained_pieces(&self) -> usize {
        self.pieces.len()
    }
}

impl<B, R: ConnectionCreditReservation, M: SendMarker> OffsetMapStreamSendBuffer<B, R, M> {
    /// Creates an empty buffer.
    pub fn new() -> Self {
        Self::default()
    }

    /// The data kept in offset order, as `(offset, data)`: what is not
    /// acknowledged and not abandoned by a reset, whether it waits, was
    /// selected or has no destination left.
    pub fn retained(&self) -> impl Iterator<Item = (VarInt, &[u8])>
    where
        B: AsRef<[u8]>,
    {
        self.pieces
            .iter()
            .map(|(offset, piece)| (offset, piece.bytes.as_ref()))
    }

    /// The visibility settlement: exposure end, final size and uncommitted
    /// coverage.
    pub fn visibility(&self) -> &VisibilitySettlement<R> {
        &self.visibility
    }

    /// The reset retention applied last, if any.
    pub fn retention(&self) -> Option<ResetRetention> {
        match self.input {
            Input::Open => None,
            Input::Reset(retention) => Some(retention),
        }
    }
}

/// The end of `len` bytes at `offset` within the buffer.
fn end_of(offset: VarInt, len: usize) -> VarInt {
    // invariant: every piece lies below the written end, a `VarInt`.
    VarInt::try_from(offset.get().saturating_add(len as u64)).unwrap_or(VarInt::MAX)
}

/// `end − start` for two offsets within one piece, as the `usize` that
/// splitting the piece takes.
fn len_between(start: VarInt, end: VarInt) -> usize {
    // invariant: both lie within one piece, whose length is a `usize`.
    usize::try_from(end.get().saturating_sub(start.get())).unwrap_or(usize::MAX)
}

/// Records `destination` among the changed ones, once.
fn note_changed<C: Eq>(changed: &mut Vec<C>, destination: C) {
    if !changed.contains(&destination) {
        changed.push(destination);
    }
}

/// Gives the parameters and the length of the piece of `pieces` at an offset;
/// found at once if it is the one behind that asked for before.
fn parameters_and_len<'a, B: Buf, P, D: StreamSendDestination>(
    pieces: &'a Pieces<Piece<B, SendOptions<P, D>>>,
) -> impl FnMut(VarInt) -> Option<(&'a P, usize)> {
    let mut position = 0;
    move |offset| {
        position = pieces.find(offset, position)?;
        let (_, piece) = pieces.get(position)?;
        Some((piece.marker.parameters(), piece.bytes.len()))
    }
}

/// Sorts `ranges` by start and joins adjacent ones.
fn join_ranges(mut ranges: Vec<Range<VarInt>>) -> Vec<Range<VarInt>> {
    ranges.sort_by_key(|range| range.start);
    let mut joined: Vec<Range<VarInt>> = Vec::with_capacity(ranges.len());
    for range in ranges {
        match joined.last_mut() {
            Some(last) if last.end == range.start => last.end = range.end,
            _ => joined.push(range),
        }
    }
    joined
}

impl<B, R, P, D> OffsetMapStreamSendBuffer<B, R, SendOptions<P, D>>
where
    B: Buf + SplitTo + Clone,
    R: ConnectionCreditReservation,
    P: SendUrgency + Clone + PartialEq,
    D: StreamSendDestination + Clone,
    D::Current: Clone + Eq,
{
    /// Takes the reservation of `data`, which is to be kept at the written
    /// end, into the coverage, and advances the written end past it.
    #[allow(clippy::type_complexity)] // the bytes and their marker, or the data back
    fn cover<X: Buf>(
        &mut self,
        data: CoveredBytes<X, R, SendOptions<P, D>>,
    ) -> Result<(X, SendOptions<P, D>), AppendError<X, R, SendOptions<P, D>>> {
        if let Input::Reset(_) = self.input {
            return append_error::AfterResetSnafu { data }.fail();
        }
        let offset = self.written_end;
        let Some(end) = offset.checked_add(data.len()) else {
            return append_error::WrittenEndOverflowSnafu {
                written_end: offset,
                data,
            }
            .fail();
        };
        let parts = match self.visibility.cover(offset, data) {
            Ok(parts) => parts,
            Err(CoverError::FinalSizeEstablished { source, data }) => {
                // Only `apply_reset` fixes a final size, and it closes input
                // above, so this one was exposed by a FIN.
                return Err(append_error::AfterFinalSizeSnafu { data }.into_error(source));
            }
            Err(CoverError::NotContiguous { data, .. } | CoverError::EndOverflow { data, .. }) => {
                // invariant: while input is open the coverage starts at the
                // exposure end and ends at the written end, so it continues at
                // `offset` and ends at `end`, a `VarInt`.
                unreachable!(
                    "coverage of an open send buffer ends at its written end; rejected {} bytes",
                    data.len()
                )
            }
        };
        self.written_end = end;
        Ok(parts)
    }

    fn placement(&mut self, marker: &SendOptions<P, D>) -> waiting::Placement<D::Current> {
        let destination = marker.destination().current();
        // Extend the cached run up to the previous append. The new tail can
        // be compared lazily on the next append or selection.
        self.waiting
            .count_run(&destination, parameters_and_len(&self.pieces));
        self.waiting
            .prepare(destination, marker.parameters().urgency())
    }

    /// Keeps `bytes`, covered already, at `offset` as a piece that waits to
    /// be sent; nothing if there are none.
    fn insert(
        &mut self,
        placement: &mut waiting::Placement<D::Current>,
        offset: VarInt,
        bytes: PieceBytes<B>,
        marker: SendOptions<P, D>,
    ) {
        let len = bytes.len();
        if len == 0 {
            return;
        }
        self.count_retained(len);
        self.waiting.append(placement, offset);
        self.pieces.push(
            offset,
            Piece {
                bytes,
                marker,
                urgency: placement.urgency,
                state: PieceState::Waiting,
            },
        );
    }

    /// Counts `len` more bytes as kept.
    fn count_retained(&mut self, len: usize) {
        // Retained ranges are disjoint and below the VarInt written end.
        self.retained_bytes += len as u64;
    }

    /// Makes `at` a piece boundary if a piece whose state `split` accepts
    /// straddles it; the tail keeps the state and a copy of the marker.
    /// Returns the position of the first piece from `at` on, looked for behind
    /// `near` first.
    fn split_at(&mut self, at: VarInt, near: usize, split: impl Fn(PieceState) -> bool) -> usize {
        let position = self.pieces.position_from(at, near);
        let Some(before) = position.checked_sub(1) else {
            return position;
        };
        let Some((start, piece)) = self.pieces.get_mut(before) else {
            return position;
        };
        if end_of(start, piece.bytes.len()) <= at || !split(piece.state) {
            return position;
        }
        let tail = piece.cut(len_between(start, at));
        if tail.state == PieceState::Waiting {
            self.waiting
                .add(tail.marker.destination().current(), tail.urgency, at);
        }
        self.pieces.insert_behind(before, at, tail);
        position
    }

    /// Removes the pieces at `positions`, whatever their state, and returns
    /// the destinations whose waiting data changed.
    fn remove(&mut self, positions: Range<usize>) -> Vec<D::Current> {
        let Self {
            pieces,
            waiting,
            retained_bytes,
            ..
        } = self;
        let mut changed = Vec::new();
        pieces.remove(positions, |offset, piece| {
            let len = piece.bytes.len();
            debug_assert!(*retained_bytes >= len as u64, "retained_bytes underflow");
            *retained_bytes -= len as u64;
            if piece.state == PieceState::Waiting {
                let destination = piece.marker.destination().current();
                waiting.remove(&destination, piece.urgency, offset);
                note_changed(&mut changed, destination);
            }
        });
        changed
    }

    /// The piece at `position` fell back as `fallback`; it now waits or is
    /// exhausted.
    fn apply_fallback(
        &mut self,
        position: usize,
        fallback: DestinationFallback,
        changes: &mut DestinationChanges<D::Current>,
    ) {
        let Some((offset, piece)) = self.pieces.get_mut(position) else {
            return;
        };
        match fallback {
            DestinationFallback::Degraded => {
                piece.state = PieceState::Waiting;
                let destination = piece.marker.destination().current();
                self.waiting.add(destination.clone(), piece.urgency, offset);
                note_changed(&mut changes.pending_changed, destination);
            }
            DestinationFallback::Exhausted => {
                piece.state = PieceState::Exhausted;
                changes
                    .exhausted
                    .push(offset..end_of(offset, piece.bytes.len()));
            }
        }
    }
}

impl<B, R, P, D> StreamSendBuffer<B, R, SendOptions<P, D>>
    for OffsetMapStreamSendBuffer<B, R, SendOptions<P, D>>
where
    B: Buf + SplitTo + Clone + From<BytesMut>,
    R: ConnectionCreditReservation,
    P: SendUrgency + Clone + PartialEq,
    D: StreamSendDestination + Clone,
    D::Current: Clone + Eq,
{
    fn written_end(&self) -> VarInt {
        self.written_end
    }

    fn exposure_end(&self) -> VarInt {
        self.visibility.exposure_end()
    }

    fn append(
        &mut self,
        data: CoveredBytes<B, R, SendOptions<P, D>>,
    ) -> Result<(), AppendError<B, R, SendOptions<P, D>>> {
        let offset = self.written_end;
        let mut placement = self.placement(data.marker());
        let (bytes, marker) = self.cover(data)?;
        self.insert(&mut placement, offset, PieceBytes::Whole(bytes), marker);
        Ok(())
    }

    fn apply_reset(&mut self, retention: ResetRetention) -> Result<(), ApplyResetError> {
        let ResetRetention {
            final_size,
            reliable_size,
        } = retention;
        ReliableSizeBeyondFinalSizeError::check(final_size, reliable_size)
            .context(apply_reset_error::ReliableSizeBeyondFinalSizeSnafu)?;
        FinalSizeBeyondWrittenEndError::check(final_size, self.written_end)
            .context(apply_reset_error::FinalSizeBeyondWrittenEndSnafu)?;
        self.visibility
            .check_final_size(final_size)
            .context(apply_reset_error::FixFinalSizeSnafu)?;

        // Data at and beyond the reliable size loses its eligibility for
        // sending, whatever its state; the piece straddling the reliable size
        // is cut there.
        let first = self.pieces.position_from(reliable_size, 0);
        if let Some(before) = first.checked_sub(1)
            && let Some((start, piece)) = self.pieces.get_mut(before)
            && end_of(start, piece.bytes.len()) > reliable_size
        {
            let keep = len_between(start, reliable_size);
            let discarded = piece.bytes.len() - keep;
            piece.truncate(keep);
            if piece.state == PieceState::Waiting {
                self.waiting
                    .invalidate_run(&piece.marker.destination().current());
            }
            self.retained_bytes -= discarded as u64;
        }
        self.remove(first..self.pieces.end());
        self.visibility
            .fix_final_size(final_size)
            .context(apply_reset_error::FixFinalSizeSnafu)?;
        self.input = Input::Reset(retention);
        self.room = None;
        Ok(())
    }

    fn expose_usage_through(
        &mut self,
        usage_end: VarInt,
        content: ExposedContent,
    ) -> Result<VarInt, ExposeUsageError> {
        let grown = self
            .visibility
            .expose_usage_through(usage_end, content, self.written_end)?;
        if self.visibility.final_size().is_some() {
            self.room = None;
        }
        Ok(grown)
    }

    fn destinations(&self) -> Vec<D::Current> {
        self.waiting.destinations().cloned().collect()
    }

    fn next(&self, destination: &D::Current) -> Option<NextSegment<'_, SendOptions<P, D>>> {
        let offset = self.waiting.offsets(destination).next()?;
        let (_, piece) = self.pieces.get(self.pieces.find(offset, 0)?)?;
        Some(NextSegment {
            offset,
            len: piece.bytes.len(),
            marker: &piece.marker,
        })
    }

    /// Counts the pieces in the order of the destination while their
    /// parameters equal those of the first, at most
    /// [`READY_LEN_PIECES`](Self::READY_LEN_PIECES) of them.
    fn ready_len(&self, destination: &D::Current, limit: usize) -> usize {
        self.waiting
            .run_len(destination, parameters_and_len(&self.pieces))
            .min(limit)
    }

    fn select(&mut self, destination: &D::Current, max_len: usize) -> Option<SelectedData<B>> {
        if max_len == 0 {
            return None;
        }
        let offset = self.waiting.offsets(destination).next()?;
        let position = self.pieces.find(offset, 0)?;
        let (_, piece) = self.pieces.get_mut(position)?;
        let tail = (piece.bytes.len() > max_len).then(|| piece.cut(max_len));
        piece.state = PieceState::Selected;
        let bytes = piece.bytes.close();
        let rest = tail.map(|tail| {
            // The rest keeps waiting at the same position of the order.
            let rest = end_of(offset, max_len);
            self.pieces.insert_behind(position, rest, tail);
            rest
        });
        self.waiting
            .take_first(destination, bytes.remaining(), rest);
        self.waiting
            .count_run(destination, parameters_and_len(&self.pieces));
        Some(SelectedData { offset, bytes })
    }

    fn on_acknowledged(&mut self, range: Range<VarInt>) -> Vec<D::Current> {
        if range.is_empty() {
            return Vec::new();
        }
        let first = self.split_at(range.start, 0, |_| true);
        let end = self.split_at(range.end, first, |_| true);
        // Acknowledged, whatever its state: the data may go, and no later
        // loss finds it again.
        self.remove(first..end)
    }

    fn on_lost(&mut self, range: Range<VarInt>) -> DestinationChanges<D::Current> {
        let mut changes = DestinationChanges::default();
        if range.is_empty() {
            return changes;
        }
        let selected = |state| state == PieceState::Selected;
        let first = self.split_at(range.start, 0, selected);
        let end = self.split_at(range.end, first, selected);
        for position in first..end {
            let Some((_, piece)) = self.pieces.get_mut(position) else {
                continue;
            };
            // Waiting and exhausted pieces are not in flight: a loss
            // reported for them is of a transmission already settled.
            if piece.state != PieceState::Selected {
                continue;
            }
            let fallback = piece.marker.destination_mut().on_lost();
            self.apply_fallback(position, fallback, &mut changes);
        }
        changes.exhausted = join_ranges(changes.exhausted);
        changes
    }

    fn on_unfulfilled(
        &mut self,
        destination: &D::Current,
        cause: Unfulfilled,
    ) -> DestinationChanges<D::Current> {
        let mut changes = DestinationChanges::default();
        let Some((destination, offsets)) = self.waiting.take_group(destination) else {
            return changes;
        };
        note_changed(&mut changes.pending_changed, destination);
        let mut near = 0;
        for offset in offsets {
            let Some(position) = self.pieces.find(offset, near) else {
                continue;
            };
            near = position;
            let Some((_, piece)) = self.pieces.get_mut(position) else {
                continue;
            };
            let fallback = piece.marker.destination_mut().on_unfulfilled(cause);
            self.apply_fallback(position, fallback, &mut changes);
        }
        changes.exhausted = join_ranges(changes.exhausted);
        changes
    }
}

impl<B, R, P, D> LendingSendBuffer<B, R, SendOptions<P, D>>
    for OffsetMapStreamSendBuffer<B, R, SendOptions<P, D>>
where
    B: Buf + SplitTo + Clone + From<BytesMut>,
    R: ConnectionCreditReservation,
    P: SendUrgency + Clone + PartialEq,
    D: StreamSendDestination + Clone + PartialEq,
    D::Current: Clone + Eq,
{
    type Storage = LentBlocks;

    fn lend(&mut self, wanted: NonZeroUsize) -> LentBlocks {
        let wanted = wanted.get().min(Self::LARGEST_BLOCK);
        let mut room = self.room.take();
        // the whole block again, once nothing else is kept in it, also when
        // that is less than wanted
        let little = room.as_mut().is_none_or(|room| {
            room.capacity() < wanted
                && !room.try_reclaim(wanted)
                && !room.try_reclaim(room.capacity() + 1)
                && room.capacity() < Self::LEAST_ROOM
        });
        let next = NonZeroUsize::new(self.next_block).filter(|_| little);
        LentBlocks::new(room, next)
    }

    fn append_lent(
        &mut self,
        data: CoveredBytes<LentBlocks, R, SendOptions<P, D>>,
    ) -> Result<(), AppendError<LentBlocks, R, SendOptions<P, D>>> {
        self.append_lent_with_spare(data, None)
    }

    fn take_back(&mut self, storage: LentBlocks) {
        let parts = storage.into_parts();
        // the larger room of the two is kept
        if let Some(before) = parts.before {
            self.keep_room(before, None);
        }
        if let Some(last) = parts.last {
            self.keep_room(last, parts.allocated);
        }
    }
}

impl<B, R, P, D> OffsetMapStreamSendBuffer<B, R, SendOptions<P, D>>
where
    B: Buf + SplitTo + Clone + From<BytesMut>,
    R: ConnectionCreditReservation,
    P: SendUrgency + Clone + PartialEq,
    D: StreamSendDestination + Clone + PartialEq,
    D::Current: Clone + Eq,
{
    /// Append a loan using a copy of its marker prepared before filling
    /// if the data spans both blocks. Without a spare, clone on demand.
    ///
    /// # Errors
    /// As for [`LendingSendBuffer::append_lent`].
    pub fn append_lent_with_spare(
        &mut self,
        data: CoveredBytes<LentBlocks, R, SendOptions<P, D>>,
        mut spare: Option<SendOptions<P, D>>,
    ) -> Result<(), AppendError<LentBlocks, R, SendOptions<P, D>>> {
        let mut offset = self.written_end;
        let mut placement = self.placement(data.marker());
        // A successful join leaves this copy unused. Keep it alive until both
        // blocks are indexed, even if its destructor unwinds.
        let mut before_marker = (!data.bytes().before().is_empty()).then(|| {
            spare
                .take_if(|copy| &*copy == data.marker())
                .unwrap_or_else(|| data.marker().clone())
        });
        let two = before_marker.is_some();
        let join = self.pieces.last_mut().is_some_and(|(start, last)| {
            end_of(start, last.bytes.len()) == offset
                && last.state == PieceState::Waiting
                && &last.marker == data.marker()
        });
        let (storage, marker) = self.cover(data)?;
        let parts = storage.into_parts();
        // most loans end in the block they began in
        if let Some(before) = parts.before.filter(|before| !before.is_empty()) {
            let behind = end_of(offset, before.len());
            self.append_extendable(&mut placement, join, offset, before, &mut before_marker);
            offset = behind;
        }
        if let Some(mut last) = parts.last {
            let room = last.split_off(last.len());
            self.keep_room(room, parts.allocated);
            self.append_extendable(
                &mut placement,
                join && !two,
                offset,
                last,
                &mut Some(marker),
            );
        }
        Ok(())
    }

    /// Takes the room of a block a loan leaves, which was of `allocated` bytes
    /// if the loan allocated it. What it holds is not kept.
    fn keep_room(&mut self, mut room: BytesMut, allocated: Option<NonZeroUsize>) {
        if let Some(size) = allocated {
            let next = size.get().saturating_mul(2).min(Self::LARGEST_BLOCK);
            self.next_block = self.next_block.max(next);
        }
        room.clear();
        // Another loan may have left its room meanwhile. A block larger than
        // any lent is one the filling code grew.
        let larger = |kept: &BytesMut| room.capacity() > kept.capacity();
        if self.input == Input::Open
            && room.capacity() <= Self::LARGEST_BLOCK
            && self.room.as_ref().is_none_or(larger)
        {
            self.room = Some(room);
        }
    }

    /// Keeps `bytes`, covered already and written into lent storage, at
    /// `offset`, joined to the data before it where that can be; nothing if
    /// there are none.
    fn append_extendable(
        &mut self,
        placement: &mut waiting::Placement<D::Current>,
        join: bool,
        offset: VarInt,
        bytes: BytesMut,
        marker: &mut Option<SendOptions<P, D>>,
    ) {
        if bytes.is_empty() {
            return;
        }
        let joined = match self.pieces.last_mut() {
            Some((_, last)) if join => match &mut last.bytes {
                PieceBytes::Extendable(kept) => {
                    let len = bytes.len();
                    match kept.try_unsplit(bytes) {
                        Ok(()) => Ok(len),
                        Err(bytes) => Err(bytes),
                    }
                }
                PieceBytes::Whole(_) => Err(bytes),
            },
            _ => Err(bytes),
        };
        match joined {
            Ok(len) => {
                self.count_retained(len);
                if let Some((start, _)) = self.pieces.last_mut() {
                    self.waiting.grown(placement, start, len);
                }
            }
            Err(bytes) => self.insert(
                placement,
                offset,
                PieceBytes::Extendable(bytes),
                marker.take().expect("prepared block marker"),
            ),
        }
    }
}
