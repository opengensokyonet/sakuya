//! The halves of a selected set's streams, borrowed for their operations.

use core::{
    fmt,
    future::{Future, poll_fn},
    num::NonZeroUsize,
    task::{Context, Poll},
};

use bytes::{Buf, BufMut, BytesMut};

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
                AbortReading, AccountedEnd, AllAcknowledgedError, CloseStream, LocalFinalSize,
                RemoteFinalSize, RemoteTermination, ResetStream, StopStream, StreamIdAccess,
                StreamSendOptions,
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
    ($name:ident, $doc:literal) => {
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
            ) -> Self {
                Self {
                    streams,
                    publisher,
                    id,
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
    "The sending half of a [`HeldWriter`](super::HeldWriter), borrowed for its operations."
);
borrowed_half!(
    SelectedReader,
    "The receiving half of a [`HeldReader`](super::HeldReader), borrowed for its operations."
);

impl<T, P, F> SelectedWriter<'_, T, P, F>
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
    /// One poll of [`all_acknowledged`](CloseStream::all_acknowledged), for a
    /// wait that outlasts this borrow: while it is `Pending`, `registration`
    /// holds the wait, until it is dropped; once it is `Ready`, it is empty.
    ///
    /// Each poll withdraws its previous registration. The connection
    /// releases the executor's waker after the borrow ends.
    ///
    /// # Errors
    ///
    /// As [`all_acknowledged`](CloseStream::all_acknowledged).
    pub fn poll_all_acknowledged(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), AllAcknowledgedError<CloseCauseOf<T, P>>>> {
        self.streams
            .poll_all_acknowledged(self.id, registration, cx)
    }
}

/// The future of [`all_acknowledged`](CloseStream::all_acknowledged) waits no
/// longer than the borrow: once it is dropped, nothing wakes its task. A wait
/// over several borrows is
/// [`poll_all_acknowledged`](SelectedWriter::poll_all_acknowledged).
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
    type AllAcknowledged<'a>
        = impl Future<Output = Result<(), AllAcknowledgedError<CloseCauseOf<T, P>>>> + 'a
    where
        Self: 'a;

    fn close(&mut self) -> Result<(), CloseError<CloseCauseOf<T, P>>> {
        self.streams.close::<P::Intent, _>(self.publisher, self.id)
    }

    fn flush(&mut self) -> Self::Flush<'_> {
        poll_fn(move |_| Poll::Ready(self.streams.flush(self.id)))
    }

    fn all_acknowledged(&mut self) -> Self::AllAcknowledged<'_> {
        let mut registration = None;
        poll_fn(move |cx| self.poll_all_acknowledged(&mut registration, cx))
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
        input: &mut B,
    ) -> Poll<Result<WriteReport, WriteError<WriteLimitReasonOf<T, P, F>, CloseCauseOf<T, P>>>>
    {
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
    type Count = usize;
    fn poll_skip<'v, M: nitori_io::Min<usize, Output = usize> + Clone>(
        host: core::pin::Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        maximum: M,
    ) -> Poll<Result<Option<usize>, Self::Error>>
    where
        Self: 'v,
    {
        let Some(maximum) = NonZeroUsize::new(maximum.min(usize::MAX)) else {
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

/// The waker stays with the stream once the borrow ends, as that of a read
/// does, until the holder polls again or its
/// [`HeldReader`](super::HeldReader) is dropped.
impl<T, P, F> RemoteFinalSize for SelectedReader<'_, T, P, F>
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
    fn poll_final_size(
        &mut self,
        cx: &mut Context<'_>,
        known: Option<RemoteTermination>,
    ) -> Poll<Result<RemoteTermination, LayerEndedError<CloseCauseOf<T, P>>>> {
        self.streams.poll_remote_final_size(self.id, cx, known)
    }
}

/// The waker stays with the stream once the borrow ends, as that of a read
/// does, until the holder polls again or its
/// [`HeldReader`](super::HeldReader) is dropped.
impl<T, P, F> AccountedEnd for SelectedReader<'_, T, P, F>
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
    fn accounted_end(&self) -> Result<VarInt, LayerEndedError<CloseCauseOf<T, P>>> {
        HeldEnds::accounted_end(&*self.streams, self.id)
    }

    fn poll_accounted_beyond(
        &mut self,
        cx: &mut Context<'_>,
        offset: VarInt,
    ) -> Poll<Result<VarInt, LayerEndedError<CloseCauseOf<T, P>>>> {
        self.streams.poll_accounted_beyond(self.id, cx, offset)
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

/// The waker stays with the stream once the borrow ends, as that of a write
/// does, until the holder polls again or its
/// [`HeldWriter`](super::HeldWriter) is dropped.
impl<T, P, F> LocalFinalSize for SelectedWriter<'_, T, P, F>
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
    fn poll_final_size(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<VarInt, LayerEndedError<CloseCauseOf<T, P>>>> {
        self.streams.poll_local_final_size(self.id, cx)
    }
}
