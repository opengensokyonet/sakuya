//! The halves of a selected set's streams, borrowed for their operations.

use crate::v1::application_handles::stream::{
    PeerReceiveResult, PeerReceiveTarget, SendProgress, SendTarget,
};
use crate::v1::streams::held_ends::ReadWait;
use core::{
    fmt,
    future::{Future, poll_fn},
    num::NonZeroUsize,
    task::{Context, Poll},
};
use sakuya_stream_v1::send::local_reset::LocalResetTarget;

use bytes::{Buf, BufMut, BytesMut};

use sakuya_stream_sets::resets::StreamResets;
use sakuya_stream_v1::{
    connection::LayerEndedError,
    receive::{read::LiveReadError as ReadError, stop::StopError},
    send::{
        finish::{CloseError, ResetError},
        write::{FlushError, WriteError, WriteReport},
    },
    send_options::{SendOptions, destination::AnyActiveLinkPath},
};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::{application_error::ApplicationErrorCode, stream_id::StreamId};

use super::SelectedSetOf;
use crate::{
    error::ConnectionErrorsOf,
    protocol::StreamResetsOfParts,
    v1::{
        Choices, CloseCauseOf, SendParametersOf, ServerSide,
        application_handles::{
            capabilities::ConnectionCloseCause,
            stream::{
                AbortReading, CloseStream, LocalSend, PeerReceive, ReadProgress, ResetStream,
                StopStream, StreamIdAccess, StreamSendOptions,
            },
        },
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, StrategyPublisherFor,
        },
        streams::{
            StreamSetFamily,
            held_ends::HeldEnds,
            lending::{LentStorageView, LoanExchange, LoanOf, StorageLender},
            native_set::StreamSetPositions,
            send::StreamIntent,
            set_state::Deferred,
        },
    },
};

type WriteLimitReasonOf<T, P, F> = <SelectedSetOf<T, P, F> as HeldEnds<
    CloseCauseOf<T, P>,
    SendTypes<T, P>,
    StreamResetsOfParts<P>,
>>::WriteLimitReason;

type ReadErrorOf<T, P, F> = ReadError<
    <SelectedSetOf<T, P, F> as HeldEnds<
        CloseCauseOf<T, P>,
        SendTypes<T, P>,
        StreamResetsOfParts<P>,
    >>::ReceiveTerminationReason,
    CloseCauseOf<T, P>,
    <StreamResetsOfParts<P> as StreamResets>::Remote,
>;

type ChunkOf<T, P, F> = <SelectedSetOf<T, P, F> as HeldEnds<
    CloseCauseOf<T, P>,
    SendTypes<T, P>,
    StreamResetsOfParts<P>,
>>::Chunk;

macro_rules! borrowed_half {
    ($name:ident, $tasks:ident, $doc:literal) => {
        #[doc = $doc]
        ///
        /// It borrows the holder, the set and the layer's publisher, and does
        /// not end the hold on the half when it is dropped. The set is one of
        /// this crate's, as
        /// [`UseStreams`](crate::v1::continuation::UseStreams) says.
        pub struct $name<'a, T, P, F>
        where
            T: Choices,
            P: ConnectionErrorsOf,
            SendTypes<T, P>: HostSendStrategyTypes,
            F: StreamSetFamily<SendParameters = SendParametersOf<T>>
                + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
        {
            streams: &'a mut SelectedSetOf<T, P, F>,
            publisher: &'a mut PublisherOf<T, P>,
            id: StreamId,
            tasks: &'a super::tasks::$tasks,
            queue: &'a crate::shared::writer_wakes::Queue,
        }

        impl<'a, T, P, F> $name<'a, T, P, F>
        where
            T: Choices,
            P: ConnectionErrorsOf,
            SendTypes<T, P>: HostSendStrategyTypes,
            F: StreamSetFamily<SendParameters = SendParametersOf<T>>
                + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
        {
            /// The half of `id`, which its holder holds in `streams`.
            pub(super) fn new(
                streams: &'a mut SelectedSetOf<T, P, F>,
                publisher: &'a mut PublisherOf<T, P>,
                id: StreamId,
                tasks: &'a super::tasks::$tasks,
                queue: &'a crate::shared::writer_wakes::Queue,
            ) -> Self {
                Self {
                    streams,
                    publisher,
                    id,
                    tasks,
                    queue,
                }
            }
        }

        impl<T, P, F> StreamIdAccess for $name<'_, T, P, F>
        where
            T: Choices,
            P: ConnectionErrorsOf,
            SendTypes<T, P>: HostSendStrategyTypes,
            F: StreamSetFamily<SendParameters = SendParametersOf<T>>
                + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
        {
            fn stream_id(&self) -> StreamId {
                self.id
            }
        }

        impl<T, P, F> ConnectionCloseCause for $name<'_, T, P, F>
        where
            T: Choices,
            P: ConnectionErrorsOf,
            SendTypes<T, P>: HostSendStrategyTypes,
            F: StreamSetFamily<SendParameters = SendParametersOf<T>>
                + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
        {
            type CloseCause = CloseCauseOf<T, P>;
        }

        impl<T, P, F> fmt::Debug for $name<'_, T, P, F>
        where
            T: Choices,
            P: ConnectionErrorsOf,
            SendTypes<T, P>: HostSendStrategyTypes,
            F: StreamSetFamily<SendParameters = SendParametersOf<T>>
                + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
        {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name))
                    .field("stream_id", &self.id)
                    .finish_non_exhaustive()
            }
        }
    };
}

borrowed_half!(
    SelectedWriter,
    WriterTasks,
    "The sending half of a [`HeldWriter`](super::HeldWriter), borrowed for its operations."
);
borrowed_half!(
    SelectedReader,
    ReaderTasks,
    "The receiving half of a [`HeldReader`](super::HeldReader), borrowed for its operations."
);

/// Use [`LocalSend::poll_confirmed`] across borrows. The holder keeps the wait.
impl<T, P, F> CloseStream for SelectedWriter<'_, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    type Flush<'a>
        = impl Future<Output = Result<(), FlushError<CloseCauseOf<T, P>>>> + 'a
    where
        Self: 'a;

    fn close(&mut self) -> Result<(), CloseError<CloseCauseOf<T, P>>> {
        self.streams.close::<P::Intent, _>(self.publisher, self.id)
    }

    fn flush(&mut self) -> Self::Flush<'_> {
        poll_fn(move |_| Poll::Ready(self.streams.flush(self.id)))
    }
}

impl<T, P, F> nitori_io::Flush for SelectedWriter<'_, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    type Error = FlushError<CloseCauseOf<T, P>>;

    fn poll_flush<'v>(
        host: core::pin::Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>>
    where
        Self: 'v,
    {
        let writer = host.get_mut().release_for_flush();
        Poll::Ready(writer.streams.flush(writer.id))
    }
}

impl<T, P, F> StreamSendOptions for SelectedWriter<'_, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    type Parameters = SendParametersOf<T>;
    type Destination = AnyActiveLinkPath;

    crate::v1::application_handles::stream::reuse_default_markers!();
}

impl<T, P, F> nitori_call::ReceiverFamily for SelectedWriter<'_, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    type ReceiverView<'v>
        = LentStorageView<'v, Self>
    where
        Self: 'v;
}
impl<T, P, F> nitori_call::Receiver for SelectedWriter<'_, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    type Family = Self;
    fn view<'v>(self: core::pin::Pin<&'v mut Self>) -> LentStorageView<'v, Self>
    where
        Self: 'v,
    {
        LentStorageView::new(self.get_mut())
    }
}
impl<T, P, F>
    nitori_io::Write<
        sakuya_stream_v1::send_options::SendOptions<SendParametersOf<T>, AnyActiveLinkPath>,
    > for SelectedWriter<'_, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    type Error = WriteError<WriteLimitReasonOf<T, P, F>, CloseCauseOf<T, P>>;
    type Report = ();
    fn poll_write<'v, B: Buf + ?Sized>(
        host: core::pin::Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        input: &mut B,
        options: &sakuya_stream_v1::send_options::SendOptions<
            SendParametersOf<T>,
            AnyActiveLinkPath,
        >,
    ) -> Poll<
        nitori_io::WriteResult<
            Self,
            sakuya_stream_v1::send_options::SendOptions<SendParametersOf<T>, AnyActiveLinkPath>,
        >,
    >
    where
        Self: 'v,
    {
        host.get_mut()
            .poll_write(cx, input, options)
            .map_ok(|report| {
                NonZeroUsize::new(usize::try_from(report.new_bytes.get()).expect("an input prefix"))
                    .map(|count| nitori_io::WriteSegment { count, report: () })
            })
    }
}

/// The connection stays borrowed all along, as it is by this half.
impl<T, P, F> StorageLender for SelectedWriter<'_, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    fn poll_lend(
        &mut self,
        cx: &mut Context<'_>,
        loan: &mut LoanExchange<'_, SendOptions<SendParametersOf<T>, AnyActiveLinkPath>>,
        options: &SendOptions<SendParametersOf<T>, AnyActiveLinkPath>,
        wanted: NonZeroUsize,
        _retry: &mut Option<Self::Retry>,
    ) -> Poll<Result<(), WriteError<WriteLimitReasonOf<T, P, F>, CloseCauseOf<T, P>>>> {
        let task = self.tasks.io.prepare(cx.waker(), self.queue);
        let cx = &mut Context::from_waker(&task);
        self.streams
            .poll_lend::<P::Intent, _>(self.publisher, self.id, cx, loan, options, wanted)
    }

    fn withdraw_write(&mut self) {
        self.streams.withdraw_write(self.id);
    }

    fn poll_write_after<B: Buf + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        back: &mut Option<LoanOf<SendOptions<SendParametersOf<T>, AnyActiveLinkPath>>>,
        options: &SendOptions<SendParametersOf<T>, AnyActiveLinkPath>,
        len: usize,
        input: &mut B,
    ) -> Poll<Result<WriteReport, WriteError<WriteLimitReasonOf<T, P, F>, CloseCauseOf<T, P>>>>
    {
        // A successful empty write leaves the old registration intact.
        // Its proxy must still own the original task when credit returns.
        let task = if len != 0 {
            self.tasks.io.prepare(cx.waker(), self.queue)
        } else {
            core::task::Waker::noop().clone()
        };
        let cx = &mut Context::from_waker(&task);
        self.streams.poll_write::<P::Intent, _, _>(
            self.publisher,
            self.id,
            cx,
            back,
            input,
            options,
        )
    }

    fn finish_exchange(&mut self, deferred: Deferred) {
        self.streams.finish_exchange(self.id, deferred);
    }

    fn give_back(
        &mut self,
        loan: &mut Option<LoanOf<SendOptions<SendParametersOf<T>, AnyActiveLinkPath>>>,
        options: &SendOptions<SendParametersOf<T>, AnyActiveLinkPath>,
    ) {
        self.streams
            .give_loan_back::<P::Intent, _>(self.publisher, self.id, loan, options);
    }
}

/// The connection stays borrowed while `fill` runs, as it is by this half:
/// `fill` cannot use it.
impl<T, P, F>
    nitori_io::WriteLent<
        sakuya_stream_v1::send_options::SendOptions<SendParametersOf<T>, AnyActiveLinkPath>,
    > for SelectedWriter<'_, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    type Buffer<'l> = &'l mut BytesMut;
    fn poll_write_lent<'v, Value, Abort, Fill>(
        host: core::pin::Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        wanted: NonZeroUsize,
        fill: Fill,
    ) -> Poll<
        nitori_io::WriteLentResult<
            Self,
            sakuya_stream_v1::send_options::SendOptions<SendParametersOf<T>, AnyActiveLinkPath>,
            Value,
            Abort,
        >,
    >
    where
        Self: 'v,
        Fill: for<'l> FnOnce(
            &mut nitori_io::LentBuffer<Self::Buffer<'l>>,
        ) -> Result<
            nitori_io::Filled<
                Value,
                sakuya_stream_v1::send_options::SendOptions<SendParametersOf<T>, AnyActiveLinkPath>,
            >,
            Abort,
        >,
    {
        host.get_mut()
            .poll_write_lent(cx, wanted, fill)
            .map_ok(Some)
    }
}

impl<T, P, F> ResetStream for SelectedWriter<'_, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    fn reset(&mut self, code: ApplicationErrorCode) -> Result<(), ResetError<CloseCauseOf<T, P>>> {
        self.streams
            .reset::<P::Intent, _>(self.publisher, self.id, code)
    }
}

impl<T, P, F> nitori_call::ReceiverFamily for SelectedReader<'_, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    type ReceiverView<'v>
        = nitori_call::DirectView<'v, Self>
    where
        Self: 'v;
}
impl<T, P, F> nitori_call::Receiver for SelectedReader<'_, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    type Family = Self;
    fn view<'v>(self: core::pin::Pin<&'v mut Self>) -> nitori_call::DirectView<'v, Self>
    where
        Self: 'v,
    {
        nitori_call::DirectView(self)
    }
}
impl<T, P, F> nitori_io::Read for SelectedReader<'_, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    type Error = ReadErrorOf<T, P, F>;
    type Metadata = ();
    fn poll_read<'v, O: BufMut + ?Sized>(
        host: core::pin::Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        destination: &mut O,
    ) -> Poll<nitori_io::ReadResult<Self>>
    where
        Self: 'v,
    {
        let this = host.get_pin_mut().get_mut();
        let task = if destination.remaining_mut() == 0 {
            core::task::Waker::noop().clone()
        } else {
            this.tasks.io.prepare(cx.waker(), this.queue)
        };
        let cx = &mut Context::from_waker(&task);
        this.streams
            .poll_read_into::<P::Intent, _, _>(this.publisher, this.id, cx, destination)
            .map_ok(|n| {
                NonZeroUsize::new(n).map(|count| nitori_io::ReadSegment {
                    count,
                    metadata: (),
                })
            })
    }
}

impl<T, P, F> nitori_io::AtEnd for SelectedReader<'_, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    type RemainderError = ReadErrorOf<T, P, F>;
    fn poll_at_end<'v>(
        host: core::pin::Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<bool, Self::RemainderError>>
    where
        Self: 'v,
    {
        let this = host.get_pin_mut().get_mut();
        let mut wait = ReadWait::new(this.tasks.io.prepare(cx.waker(), this.queue));
        this.streams.poll_at_end(this.id, &mut wait)
    }
}

impl<T, P, F> nitori_io::ExactLen for SelectedReader<'_, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    type Length = u64;
    fn poll_remaining_len<'v>(
        host: core::pin::Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<u64, Self::RemainderError>>
    where
        Self: 'v,
    {
        let this = host.get_pin_mut().get_mut();
        let mut wait = ReadWait::new(this.tasks.io.prepare(cx.waker(), this.queue));
        this.streams.poll_remaining_len(this.id, &mut wait)
    }
}
impl<T, P, F> nitori_io::ReadChunk for SelectedReader<'_, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    type Chunk = ChunkOf<T, P, F>;
    fn poll_read_chunk<'v>(
        host: core::pin::Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<nitori_io::ChunkResult<Self>>
    where
        Self: 'v,
    {
        let this = host.get_pin_mut().get_mut();
        let task = this.tasks.io.prepare(cx.waker(), this.queue);
        let cx = &mut Context::from_waker(&task);
        this.streams
            .poll_read_chunk::<P::Intent, _>(this.publisher, this.id, cx, maximum)
            .map_ok(|chunk| {
                chunk.map(|chunk| nitori_io::ChunkSegment {
                    chunk,
                    metadata: (),
                })
            })
    }
}
impl<T, P, F> nitori_io::Skip for SelectedReader<'_, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    fn poll_skip<'v>(
        host: core::pin::Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        maximum: usize,
    ) -> Poll<Result<Option<usize>, Self::Error>>
    where
        Self: 'v,
    {
        let Some(maximum) = NonZeroUsize::new(maximum) else {
            let mut nothing: &mut [u8] = &mut [];
            core::task::ready!(<Self as nitori_io::Read>::poll_read(host, cx, &mut nothing))?;
            return Poll::Ready(Ok(Some(0)));
        };
        <Self as nitori_io::ReadChunk>::poll_read_chunk(host, cx, maximum)
            .map_ok(|chunk| chunk.map(|s| bytes::Buf::remaining(&s.chunk)))
    }
}

/// Only a server receives data in 0-RTT packets (RFC 9001 §5.6): the reader
/// of a client has no such method.
impl<T, P, F> SelectedReader<'_, T, P, F>
where
    T: Choices<Side: ServerSide>,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    /// Whether a STREAM frame of the stream arrived in a 0-RTT packet and was
    /// taken: data the client sent in 0-RTT, which an attacker may replay
    /// (RFC 9001 §9.2).
    pub fn received_zero_rtt(&self) -> bool {
        self.streams.received_zero_rtt(self.id)
    }
}

impl<T, P, F> StopStream for SelectedReader<'_, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    fn stop(&mut self, code: ApplicationErrorCode) -> Result<(), StopError<CloseCauseOf<T, P>>> {
        self.streams
            .stop::<P::Intent, _>(self.publisher, self.id, code)
    }
}

impl<T, P, F> AbortReading for SelectedReader<'_, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    fn abort_reading(&mut self, code: ApplicationErrorCode) {
        self.streams
            .abort_reading::<P::Intent, _>(self.publisher, self.id, code);
    }
}

mod observations;
