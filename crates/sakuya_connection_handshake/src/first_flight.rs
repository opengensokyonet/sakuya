//! Preread the first ClientHello before creating a server handshake.
//!
//! The transport [lends the ordered bytes](read_initial_with_for) without
//! granting access to its keys or to any other encryption level.

use bytes::BufMut;
use core::{
    marker::PhantomData,
    num::NonZeroUsize,
    pin::{Pin, pin},
    task::{Context, Poll},
};
use kasen_handshake::{
    crypto_stream::{CryptoInput, CryptoLevel},
    message::MessageLimits,
    server::hello::ReadFirstClientHello,
};
use nitori_call::{LentCall, ReceiverFamily};
use nitori_io::{Read, ReadSegment};
use sakuya_connection::{
    dispatch::FrameFieldsErrors,
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    protocol::StreamResetsOf,
    v1::{
        Choices, CryptoReceiveBufferOf, ServerSide,
        crypto::CryptoReceiveBuffer,
        error::V1ConnectionErrorOf,
        first_flight::{
            FirstFlightReadState, InitialReader, ReadFirstFlightError, read_initial_with_for,
        },
    },
};
use sakuya_link::{CopiedPayload, ReceivedDatagram};
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_wire::parts::Alternative;
use sakuya_wire_v1::{
    frame::{FrameRun, set::FrameSet},
    header::{V1, VersionRecognizer},
};

type DatagramOf<L> = ReceivedDatagram<CopiedPayload, L>;

/// Read the first ClientHello of a version 1 connection into `state`.
/// The server handshake receives this message with the consumed position
/// when the host starts the connection. Nothing is sent.
///
/// As in [`read_initial_with_for`], all `taken` datagrams are processed
/// before reading from `receiver`. If `state` already holds the message,
/// the operation leaves subsequent bytes and queued datagrams untouched.
/// Dropping the future releases the parser. Consumed bytes are not rewound.
///
/// # Errors
///
/// [`ReadFirstFlightError`] for a packet error, peer close, or a failure
/// to collect and parse the ClientHello under `limits`.
pub async fn read_first_flight<T, L, Ie, Iv>(
    state: &mut FirstFlightReadState<T, V1>,
    taken: impl IntoIterator<Item = DatagramOf<T::Link>>,
    receiver: &mut T::Receiver,
    limits: MessageLimits,
) -> Result<(), ReadFirstFlightError<ConnectionErrorOf<L>>>
where
    T: Choices<Side: ServerSide>,
    CryptoReceiveBufferOf<T>: Unpin,
    L: FrameFieldsErrors<L> + StreamResetsOf,
    <L as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<L>, Ie>,
    for<'f> <L as FrameSet>::Run<&'f [u8]>: Alternative<FrameRun<&'f [u8]>, Iv>,
{
    read_first_flight_for::<T, L, Ie, Iv, V1, V1>(state, V1, taken, receiver, limits).await
}

/// Read the first flight using `recognizer` for long headers and `V` for
/// Initial packet protection.
///
/// # Errors
///
/// [`ReadFirstFlightError`], as documented on [`read_first_flight`].
pub async fn read_first_flight_for<T, L, Ie, Iv, V, R>(
    state: &mut FirstFlightReadState<T, V>,
    recognizer: R,
    taken: impl IntoIterator<Item = DatagramOf<T::Link>>,
    receiver: &mut T::Receiver,
    limits: MessageLimits,
) -> Result<(), ReadFirstFlightError<ConnectionErrorOf<L>>>
where
    T: Choices<Side: ServerSide>,
    CryptoReceiveBufferOf<T>: Unpin,
    L: FrameFieldsErrors<L> + StreamResetsOf,
    <L as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<L>, Ie>,
    for<'f> <L as FrameSet>::Run<&'f [u8]>: Alternative<FrameRun<&'f [u8]>, Iv>,
    V: VersionProtection<T::Crypto>,
    R: VersionRecognizer<Version = V> + Copy,
{
    let recorded = state.first_client_hello().is_some();
    let mut reading = pin!(
        LentCall::<ReadOnly<Ordered<CryptoReceiveBufferOf<T>>>, _>::new(ReadFirstClientHello::new(
            limits
        ),)
    );
    let first = read_initial_with_for::<T, L, Ie, Iv, V, R, _>(
        state,
        recognizer,
        taken,
        receiver,
        |input, cx| {
            if recorded {
                return Poll::Ready(None);
            }
            reading
                .as_mut()
                .poll_return_with_views(pin!(input), cx)
                .map(Some)
        },
    )
    .await?;
    if let Some(first) = first {
        let first = first.map_err(|source| ReadFirstFlightError::ClientHello { source })?;
        state.record_first_client_hello(first);
    }
    Ok(())
}

struct Ordered<B>(PhantomData<fn() -> B>);

impl<B: 'static> ReceiverFamily for Ordered<B> {
    type ReceiverView<'v> = InitialReader<'v, B>;
}

impl<B: CryptoReceiveBuffer + 'static> Read for Ordered<B> {
    type Metadata = ();
    type Error = !;

    fn poll_read<'v, O: BufMut + ?Sized>(
        view: Pin<&mut InitialReader<'v, B>>,
        cx: &mut Context<'_>,
        output: &mut O,
    ) -> Poll<Result<Option<ReadSegment<()>>, !>>
    where
        Self: 'v,
    {
        view.get_mut().poll_read(cx, output).map(|count| {
            Ok(NonZeroUsize::new(count).map(|count| ReadSegment {
                count,
                metadata: (),
            }))
        })
    }
}

// The kasen operation requires CryptoInput. A prereader has only Read,
// so it cannot switch encryption levels or modify the transport.
struct ReadOnly<R>(PhantomData<R>);

impl<R: Read + 'static> ReceiverFamily for ReadOnly<R> {
    type ReceiverView<'v> = R::ReceiverView<'v>;
}

impl<R: Read<Metadata = ()> + 'static> Read for ReadOnly<R> {
    type Metadata = ();
    type Error = R::Error;

    fn poll_read<'v, B: BufMut + ?Sized>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        output: &mut B,
    ) -> Poll<Result<Option<ReadSegment<()>>, Self::Error>>
    where
        Self: 'v,
    {
        R::poll_read(view, cx, output)
    }
}

#[derive(Debug, snafu::Snafu)]
#[snafu(display("the first ClientHello can only be read at Initial"))]
struct LevelChangeDuringPrereadError;

impl<R: Read<Metadata = ()> + 'static> CryptoInput for ReadOnly<R> {
    type LevelError = LevelChangeDuringPrereadError;

    fn move_input_to<'v>(
        _: Pin<&mut Self::ReceiverView<'v>>,
        _: CryptoLevel,
    ) -> Result<(), Self::LevelError>
    where
        Self: 'v,
    {
        Err(LevelChangeDuringPrereadError)
    }
}
