//! What the owner of a stream set outside the connection has it do for the
//! holders of its streams ([`HeldEnds`]).
//!
//! The holders reach the set through its owner, one short borrow at a time
//! ([`owner`](super::owner)), and name a stream by its ID; the owner sees to
//! it that a holder names only the parts it holds. The two sets of this
//! crate implement it; it is not named outside the crate, though the bounds
//! of the owner's public items ask for it.

use core::{
    num::NonZeroUsize,
    task::{Context, Poll, Waker},
};

use bytes::{Buf, BufMut};
use sakuya_stream_sets::resets::StreamResets;
use sakuya_stream_v1::{
    connection::LayerEndedError,
    receive::{read::ReadError, stop::StopError},
    send::{
        finish::{CloseError, ResetError},
        write::{FlushError, WriteError, WriteReport},
    },
    send_options::{SendOptions, destination::AnyActiveLinkPath},
    waker_registration::WakerRegistration,
};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode,
    stream_id::{Directionality, StreamId},
};

use super::{
    StreamSet, StreamWaiter, StreamWaiterToken,
    lending::{LoanExchange, LoanOf},
    send::StreamIntent,
    set_state::Deferred,
};
use crate::v1::{
    application_handles::{
        established_layer::TryOpenStreamError,
        stream::{AllAcknowledgedError, RemoteTermination},
    },
    send_planning::{HostSendStrategyTypes, StrategyPublisherForTicket, StrategyPublisherOf},
};

/// The operations of a [`StreamSet`] on the parts it keeps for their
/// holders, each named by the ID of its stream.
///
/// A part is held from when [`open_held`](Self::open_held) or
/// [`poll_accept_held`](Self::poll_accept_held) gives its stream until it is
/// given back once, through [`reclaim_writer`](Self::reclaim_writer) or
/// [`reclaim_reader`](Self::reclaim_reader). An operation on a part that was
/// given back reports the end of a layer whose end is not known, or does
/// nothing where it reports no error.
pub trait HeldEnds<Lc, I: HostSendStrategyTypes, X: StreamResets>: StreamSet<Lc, I, X> {
    /// Install the connection's notification queue before the first operation.
    fn use_writer_queue(&mut self, queue: crate::shared::writer_wakes::Queue);

    /// The reason the termination policy of a sending part gives for a
    /// write limit ([`WriteError`]).
    type WriteLimitReason;

    /// The reason the termination policy of a receiving part gives for a
    /// receive buffer it destroyed ([`ReadError`]).
    type ReceiveTerminationReason;

    /// A block a read of a receiving part gives
    /// ([`poll_read_chunk`](Self::poll_read_chunk)).
    type Chunk: Buf;

    /// Opens the next stream of `directionality` of this side: the set
    /// keeps each part for its holder until it is given back, with its last
    /// result once the stream was reclaimed, which does not wait for the
    /// holders (RFC 9000 §4.6 counts the stream's state, not its holders).
    /// At the peer's limit it has `waiter` wait, if one is given, until the
    /// limit allows it a stream, and has the peer told that this side is
    /// blocked (STREAMS_BLOCKED, RFC 9000 §4.6). Those who wait are woken in
    /// the order they began to; one that finds the stream taken by another
    /// try waits again, behind the others.
    ///
    /// # Errors
    ///
    /// [`TryOpenStreamError::AtLimit`] at the limit,
    /// [`TryOpenStreamError::LayerEnded`] once the layer ended.
    fn open_held<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        directionality: Directionality,
        waiter: Option<StreamWaiter<'_>>,
    ) -> Result<StreamId, TryOpenStreamError<Lc>>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// The next stream of `directionality` the peer opened, in the order of
    /// their IDs, which is the order they open in, its parts kept for their
    /// holders as [`open_held`](Self::open_held) keeps them. A stream that
    /// opened with a higher one (RFC 9000 §3.2) is given before any frame
    /// names it. `Pending` with `waiter` waiting while none is there. One
    /// task is woken for each stream that opens, in the order as for
    /// [`open_held`](Self::open_held).
    ///
    /// # Errors
    ///
    /// [`LayerEndedError`] once the layer ended.
    fn poll_accept_held(
        &mut self,
        directionality: Directionality,
        waiter: StreamWaiter<'_>,
    ) -> Poll<Result<StreamId, LayerEndedError<Lc>>>;

    /// The wait to open or to accept a stream that `wait` is the
    /// registration of is given up before it got one. If it was woken
    /// already and what it was woken for is still there, the waker of the
    /// next task that waits is given, to be woken in its place with no lock
    /// held.
    fn cancel_wait(&mut self, wait: StreamWaiterToken) -> Option<Waker>;

    /// The holder of the sending part of `id` gave it back: the stream's
    /// writer is abandoned, as dropping a writer abandons it, and the part
    /// is reclaimed once it is done. Nothing once the part is not there.
    fn reclaim_writer<Ij, Kp>(&mut self, publish: &mut StrategyPublisherOf<I>, id: StreamId)
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// The holder of the receiving part of `id` gave it back: the stream's
    /// reader is dropped, and the part is reclaimed once it is done, as
    /// [`reclaim_writer`](Self::reclaim_writer) does the sending part.
    fn reclaim_reader<Ij, Kp>(&mut self, publish: &mut StrategyPublisherOf<I>, id: StreamId)
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// Withdraw the borrowed writer’s previous wait.
    fn withdraw_write(&mut self, id: StreamId);

    /// Writes from `input` into the sending part of `id`, with `options`, as
    /// [`nitori_io::Write::poll_write`] does. `back`, a loan of
    /// [`poll_lend`](Self::poll_lend), is given back first. A write that waits
    /// takes the place of the one that waited on the part before.
    ///
    /// # Errors
    ///
    /// As [`nitori_io::Write::poll_write`].
    ///
    #[allow(clippy::too_many_arguments)] // the write's own, and the publisher
    #[allow(clippy::type_complexity)] // the write's result
    fn poll_write<Ij, Kp, B: Buf + ?Sized>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        id: StreamId,
        cx: &mut Context<'_>,
        back: &mut Option<LoanOf<SendOptions<Self::SendParameters, AnyActiveLinkPath>>>,
        input: &mut B,
        options: &SendOptions<Self::SendParameters, AnyActiveLinkPath>,
    ) -> Poll<Result<WriteReport, WriteError<Self::WriteLimitReason, Lc>>>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// Lends storage of the sending part of `id` for at most `wanted` bytes
    /// into `loan`, waiting as a write does. What is in it, a loan of an
    /// earlier call, is given back first, as
    /// [`give_loan_back`](Self::give_loan_back) does; it is empty when nothing
    /// is lent.
    ///
    /// # Errors
    ///
    /// As [`nitori_io::Write::poll_write`].
    ///
    #[allow(clippy::too_many_arguments)] // the write's own, and the publisher
    #[allow(clippy::type_complexity)] // the write's result
    fn poll_lend<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        id: StreamId,
        cx: &mut Context<'_>,
        loan: &mut LoanExchange<'_, SendOptions<Self::SendParameters, AnyActiveLinkPath>>,
        options: &SendOptions<Self::SendParameters, AnyActiveLinkPath>,
        wanted: NonZeroUsize,
    ) -> Poll<Result<(), WriteError<Self::WriteLimitReason, Lc>>>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// The view has finished the write that exchanged loans.
    fn finish_exchange(&mut self, id: StreamId, deferred: Deferred);

    /// Gives `loan` back to the sending part of `id`: what was put into it is
    /// appended with `options`, unless the stream takes no more.
    fn give_loan_back<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        id: StreamId,
        loan: &mut Option<LoanOf<SendOptions<Self::SendParameters, AnyActiveLinkPath>>>,
        options: &SendOptions<Self::SendParameters, AnyActiveLinkPath>,
    ) where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// Closes the sending part of `id`.
    ///
    /// # Errors
    ///
    /// As [`CloseStream::close`](crate::v1::application_handles::stream::CloseStream::close).
    fn close<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        id: StreamId,
    ) -> Result<(), CloseError<Lc>>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// Resets the sending part of `id` with `code`.
    ///
    /// # Errors
    ///
    /// As [`ResetStream::reset`](crate::v1::application_handles::stream::ResetStream::reset).
    fn reset<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        id: StreamId,
        code: ApplicationErrorCode,
    ) -> Result<(), ResetError<Lc>>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// What was written into the sending part of `id` is handed to the
    /// transport: a view hands its writes over as it is dropped, so nothing is
    /// held back. It changes no intent.
    ///
    /// # Errors
    ///
    /// As [`CloseStream::flush`](crate::v1::application_handles::stream::CloseStream::flush).
    fn flush(&mut self, id: StreamId) -> Result<(), FlushError<Lc>>;

    /// Whether every byte and the FIN of the sending part of `id` were
    /// acknowledged; `Pending` while they are not, with the waker of `cx`
    /// registered in `registration`. Withdraw the previous poll's registration
    /// before registering again. Its task defers executor destruction until
    /// the connection borrow ends. This changes no intent.
    ///
    /// # Errors
    ///
    /// As [`CloseStream::all_acknowledged`](crate::v1::application_handles::stream::CloseStream::all_acknowledged).
    fn poll_all_acknowledged(
        &mut self,
        id: StreamId,
        registration: &mut Option<WakerRegistration>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), AllAcknowledgedError<Lc>>>;

    /// Waits for the peer's end of the receiving part of `id` to differ from
    /// `known`, as [`RemoteFinalSize`] says, with the waker of `cx` kept in
    /// the part: the wait goes on once this call returned, until the next such
    /// call or until the half is given up. It changes no intent.
    ///
    /// # Errors
    ///
    /// As [`RemoteFinalSize`].
    ///
    /// [`RemoteFinalSize`]: crate::v1::application_handles::stream::RemoteFinalSize
    fn poll_remote_final_size(
        &mut self,
        id: StreamId,
        cx: &mut Context<'_>,
        known: Option<RemoteTermination>,
    ) -> Poll<Result<RemoteTermination, LayerEndedError<Lc>>>;

    /// The accounted end of the receiving part of `id`.
    ///
    /// # Errors
    ///
    /// How the layer ended, once it did.
    fn accounted_end(&self, id: StreamId) -> Result<VarInt, LayerEndedError<Lc>>;

    /// Waits for the accounted end of the receiving part of `id` to be beyond
    /// `offset`, as [`AccountedEnd`] says, with the waker kept as by
    /// [`poll_remote_final_size`](Self::poll_remote_final_size). It changes no
    /// intent.
    ///
    /// # Errors
    ///
    /// As [`AccountedEnd`].
    ///
    /// [`AccountedEnd`]: crate::v1::application_handles::stream::AccountedEnd
    fn poll_accounted_beyond(
        &mut self,
        id: StreamId,
        cx: &mut Context<'_>,
        offset: VarInt,
    ) -> Poll<Result<VarInt, LayerEndedError<Lc>>>;

    /// Waits for the final size of the sending part of `id`, as
    /// [`LocalFinalSize`] says, with the waker kept as by
    /// [`poll_remote_final_size`](Self::poll_remote_final_size). It changes no
    /// intent.
    ///
    /// # Errors
    ///
    /// As [`LocalFinalSize`].
    ///
    /// [`LocalFinalSize`]: crate::v1::application_handles::stream::LocalFinalSize
    fn poll_local_final_size(
        &mut self,
        id: StreamId,
        cx: &mut Context<'_>,
    ) -> Poll<Result<VarInt, LayerEndedError<Lc>>>;

    /// Reads from the receiving part of `id` into `destination`; `Ok(0)`
    /// at the end of the stream or for no room, as nitori_io's `Read` has
    /// it, and `Pending` while nothing is there to read, with the waker of `cx`
    /// kept in place of the one that waited to read before. What it reads may raise the limits the peer is given.
    ///
    /// # Errors
    ///
    /// The receiving part's [`ReadError`].
    #[allow(clippy::type_complexity)] // the read's result
    fn poll_read_into<Ij, Kp, O: BufMut + ?Sized>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        id: StreamId,
        cx: &mut Context<'_>,
        destination: &mut O,
    ) -> Poll<Result<usize, ReadError<Self::ReceiveTerminationReason, Lc, X::Remote>>>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// Reads a block of at most `maximum` bytes from the receiving part of
    /// `id`; `None` at the end of the stream, and otherwise as
    /// [`poll_read_into`](Self::poll_read_into).
    ///
    /// # Errors
    ///
    /// As [`poll_read_into`](Self::poll_read_into).
    #[allow(clippy::type_complexity)] // the read's result
    fn poll_read_chunk<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        id: StreamId,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<Result<Option<Self::Chunk>, ReadError<Self::ReceiveTerminationReason, Lc, X::Remote>>>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// Asks the peer to stop sending on the receiving part of `id`, with
    /// `code`.
    ///
    /// # Errors
    ///
    /// As [`StopStream::stop`](crate::v1::application_handles::stream::StopStream::stop).
    fn stop<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        id: StreamId,
        code: ApplicationErrorCode,
    ) -> Result<(), StopError<Lc>>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// Abandons reading the receiving part of `id`, with `code`, as
    /// [`AbortReading::abort_reading`](crate::v1::application_handles::stream::AbortReading::abort_reading)
    /// says.
    fn abort_reading<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        id: StreamId,
        code: ApplicationErrorCode,
    ) where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// Whether a STREAM frame of the receiving part of `id` arrived in a
    /// 0-RTT packet and was taken (RFC 9001 §9.2).
    fn received_zero_rtt(&self, id: StreamId) -> bool;
}
