//! Receiving CRYPTO data: the bytes of the TLS handshake, kept for each
//! encryption level until the handshake reads them.
//!
//! The CRYPTO frames of each encryption level form a byte stream of their
//! own, with offsets counted from 0 (RFC 9000 §19.6). They arrive in any
//! order and more than once, and nothing limits how much of them the peer can
//! send (RFC 9000 §7.5): the component keeps the bytes of the level being
//! read in a [`CryptoReceiveBuffer`] of bounded size and hands them out in
//! order, each byte once.
//!
//! [`CryptoReceiver`] spans the three levels, Initial, Handshake and 1-RTT,
//! because a level is left in a step of its own, after the keys of the
//! level may already be gone. Each level has one of the following states:
//!
//! - pending: this endpoint receives at the level but the host has yet
//!   to supply a checked window. Do so before enabling packet reception
//!   at the level. Passing a frame too soon is a local configuration error.
//!
//! - open: the handshake has not left the level. Frames are stored in
//!   the level's buffer, as long as they end within its capacity past the
//!   read position, and are read in order.
//! - left: the handshake moved on. Only the end of the data received is kept. A
//!   frame that ends within it is a retransmission and is ignored; one that
//!   passes it is a violation (RFC 9001 §4.1.3).
//! - refused: this endpoint's role receives no handshake messages at the
//!   level. A server receives none at 1-RTT, since a client has nothing to
//!   send there (RFC 9001 §6, §4.4). A frame with data is an error; an empty
//!   one is ignored.
//!
//! Moving to a later level fails if the level being left still holds bytes
//! the handshake has not read, also bytes stored ahead of a gap (RFC 9001
//! §4.1.3). Frames of the level after the one being read are stored and wait
//! until the handshake moves there.
//!
//! Each window must cover at least 4096 bytes (RFC 9000 §7.5) and the
//! reader's declared requirement. Supply all [`CryptoReceiveCapacities`]
//! together or start with [`InitialWindow`] and give the later windows to
//! [`CryptoReceiver::enable_handshake`] and [`CryptoReceiver::enable_one_rtt`].
//! Until the handshake leaves a level, its window can be raised, never lowered.
//! What was received stays in the same buffer. QUIC does not tell the peer how
//! large a window is, and a frame that exceeds one closes the connection, so
//! raise a window before the peer sends more than it holds.
//!
//! The component keeps no packet protection state and does not decide when
//! the handshake moves to a level.
//!
//! What this endpoint's handshake writes is kept apart, in the
//! [`CryptoSender`](send::CryptoSender) of [`send`]: the two directions
//! move between levels on their own.

use core::{
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll, Waker},
};

use bytes::{BufMut, Bytes};
use kasen_handshake::{
    crypto_stream::{CryptoInput, CryptoLevel},
    message::{MessageLimits, ReceivedMessageType},
};
use nitori_buffer::reassembly::ReassemblyBuffer;
use nitori_call::{BorrowedReceiver, family_receiver};
use nitori_io::{Read, ReadSegment};
use sakuya_receive_buffer_paged::ReassemblyReceiveBuffer;
use sakuya_stream_receive_buffer_fragmented::FragmentedStreamReceiveBuffer;
use sakuya_stream_v1::receive_buffer::{StreamDataInput, StreamReceiveBuffer};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::transport_error::TransportErrorCode;
use snafu::{Snafu, ensure};

pub mod send;
mod windows;

pub use windows::{
    CryptoCapacityError, CryptoReceiveCapacities, CryptoWindowError, CryptoWindowNotEnabledError,
    CryptoWindowState, HandshakeWindow, InitialWindow, OneRttWindow,
};

family_receiver!(impl [B: CryptoReceiveBuffer + Unpin + 'static] for CryptoReceiver<B>);

/// The handshake reads the level being read. Nothing is ready when no
/// contiguous bytes are: the reader is woken when the next frame at that
/// level is received.
impl<B: CryptoReceiveBuffer + Unpin + 'static> Read for CryptoReceiver<B> {
    type Error = !;
    type Metadata = ();

    fn poll_read<'v, Output: BufMut + ?Sized>(
        host: Pin<&mut BorrowedReceiver<'v, Self>>,
        cx: &mut Context<'_>,
        destination: &mut Output,
    ) -> Poll<Result<Option<ReadSegment<()>>, !>>
    where
        Self: 'v,
    {
        host.get_pin_mut()
            .get_mut()
            .poll_read(cx, destination)
            .map(|count| {
                Ok(NonZeroUsize::new(count).map(|count| ReadSegment {
                    count,
                    metadata: (),
                }))
            })
    }
}

/// The handshake moves the level it reads as
/// [`CryptoReceiver::move_input_to`] does.
impl<B: CryptoReceiveBuffer + Unpin + 'static> CryptoInput for CryptoReceiver<B> {
    type LevelError = CryptoLevelMoveError;

    fn move_input_to<'v>(
        view: Pin<&mut BorrowedReceiver<'v, Self>>,
        level: CryptoLevel,
    ) -> Result<(), CryptoLevelMoveError>
    where
        Self: 'v,
    {
        view.get_pin_mut().get_mut().move_input_to(level)
    }
}

#[cfg(test)]
mod tests;

/// The size of the header of a handshake message, in bytes: a one-byte type
/// and a three-byte length (RFC 9846 §4).
const MESSAGE_HEADER_LEN: usize = 4;

/// The body length of a Finished message when the hash of the cipher suite is
/// not known yet: that of SHA-384, the longest hash a TLS 1.3 cipher suite
/// uses for QUIC.
const UNKNOWN_HASH_FINISHED_LEN: u32 = 48;

/// The reassembly store of the CRYPTO data of one encryption level.
///
/// It takes the data of CRYPTO frames at their offsets, in any order and
/// repeated, and hands it out in order. It stores whatever it is given; the
/// bound on how much that may be is kept by [`CryptoReceiver`].
///
/// The data is borrowed for the call only: the buffer type does not mention
/// the lifetime, so it copies what it stores into storage of its own.
///
/// # Contract
///
/// - Data at offsets already read, or already held, is ignored; shorter
///   data never replaces longer held data.
/// - [`received_end`](Self::received_end) is the largest end offset of any
///   data received, whether or not it was kept. It never decreases.
/// - [`read_chunk`](Self::read_chunk) and [`read_into`](Self::read_into)
///   hand out the contiguous data starting at
///   [`read_end`](Self::read_end), never data at or beyond the offset
///   `limit` they are given, and each byte at most once. Both move the same
///   read position: it advances by exactly the number of bytes handed out.
///   A chunk handed out is never empty.
/// - The offset of the end of data passed to [`receive`](Self::receive) is
///   at most [`VarInt::MAX`], which the reader of CRYPTO frames guarantees.
///   An implementation does not panic if it is not.
pub trait CryptoReceiveBuffer {
    /// The block type handed out by [`read_chunk`](Self::read_chunk).
    type Chunk;

    /// Takes the data of one CRYPTO frame at `offset`.
    fn receive(&mut self, offset: VarInt, data: &[u8]);

    /// The largest end offset of any data received.
    fn received_end(&self) -> VarInt;

    /// How far data has been handed out: every byte below this offset has
    /// been, none at or above it.
    fn read_end(&self) -> VarInt;

    /// Hands out the next contiguous block below the offset `limit`, if one
    /// is held at [`read_end`](Self::read_end).
    fn read_chunk(&mut self, limit: VarInt) -> Option<Self::Chunk>;

    /// Copies contiguous data below the offset `limit` into `target`, as much
    /// as fits, and returns the number of bytes copied.
    fn read_into<T: BufMut + ?Sized>(&mut self, limit: VarInt, target: &mut T) -> usize;
}

/// A [`CryptoReceiveBuffer`] that holds the data as fragments keyed by
/// offset, in a [`FragmentedStreamReceiveBuffer`].
#[derive(Debug, Default)]
pub struct FragmentedCryptoReceiveBuffer {
    buffer: FragmentedStreamReceiveBuffer,
}

impl FragmentedCryptoReceiveBuffer {
    /// Creates an empty buffer.
    pub fn new() -> Self {
        Self::default()
    }
}

impl CryptoReceiveBuffer for FragmentedCryptoReceiveBuffer {
    type Chunk = Bytes;

    fn receive(&mut self, offset: VarInt, data: &[u8]) {
        let end = VarInt::try_from(data.len())
            .ok()
            .and_then(|len| offset.checked_add(len));
        // A frame that ends beyond the largest offset is rejected when the
        // frame is read, so it does not get here; ignoring it keeps the
        // buffer from panicking if it does.
        let Some(end) = end else {
            return;
        };
        // invariant: `end` is not below `offset`, and the payload ends at
        // `end`, so the input is consistent.
        let input = StreamDataInput::new(offset, end, false, data)
            .expect("the payload spans exactly [offset, end)");
        self.buffer.receive_data(input);
    }

    fn received_end(&self) -> VarInt {
        self.buffer.accounted_end()
    }

    fn read_end(&self) -> VarInt {
        self.buffer.delivered_end()
    }

    fn read_chunk(&mut self, limit: VarInt) -> Option<Bytes> {
        self.buffer.read_chunk(limit)
    }

    fn read_into<T: BufMut + ?Sized>(&mut self, limit: VarInt, target: &mut T) -> usize {
        self.buffer.read_into(limit, target)
    }
}

/// The CRYPTO data of one level kept in a [`ReassemblyBuffer`], as the data
/// of a stream is; the read position and the received end are the stream's
/// delivered end and accounted end.
///
/// With the paged storage (`PagedReceiveBuffer`), since a level's frames end
/// within its capacity past the read position, a level holds at most the
/// capacity rounded out to whole pages, plus one page where that window
/// straddles a page boundary.
impl<R: ReassemblyBuffer<VarInt>> CryptoReceiveBuffer for ReassemblyReceiveBuffer<R> {
    type Chunk = R::Chunk;

    fn receive(&mut self, offset: VarInt, data: &[u8]) {
        let end = VarInt::try_from(data.len())
            .ok()
            .and_then(|len| offset.checked_add(len));
        // A frame that ends beyond the largest offset is rejected when the
        // frame is read, so it does not get here; ignoring it keeps the
        // buffer from panicking if it does.
        let Some(end) = end else {
            return;
        };
        // The payload spans exactly `[offset, end)`, so the input is always
        // made.
        if let Ok(input) = StreamDataInput::new(offset, end, false, data) {
            self.receive_data(input);
        }
    }

    fn received_end(&self) -> VarInt {
        self.accounted_end()
    }

    fn read_end(&self) -> VarInt {
        self.delivered_end()
    }

    fn read_chunk(&mut self, limit: VarInt) -> Option<R::Chunk> {
        StreamReceiveBuffer::read_chunk(self, limit)
    }

    fn read_into<T: BufMut + ?Sized>(&mut self, limit: VarInt, target: &mut T) -> usize {
        StreamReceiveBuffer::read_into(self, limit, target)
    }
}

impl InitialWindow {
    /// Bytes a kasen client may need for a ServerHello or HelloRetryRequest.
    pub fn client_message_requirement(limits: &MessageLimits) -> usize {
        message_requirement(limits, &[ReceivedMessageType::ServerHello])
    }

    /// Bytes a kasen server may need for a ClientHello.
    pub fn server_message_requirement(limits: &MessageLimits) -> usize {
        message_requirement(limits, &[ReceivedMessageType::ClientHello])
    }
}

impl HandshakeWindow {
    /// Largest framed Handshake message a kasen client may receive.
    pub fn client_message_requirement(limits: &MessageLimits) -> usize {
        use ReceivedMessageType::*;
        message_requirement(
            limits,
            &[
                EncryptedExtensions,
                CertificateRequest,
                Certificate,
                CertificateVerify,
                Finished,
            ],
        )
    }

    /// Largest framed Handshake message a kasen server may receive.
    /// Requesting even an optional certificate permits a client certificate chain.
    pub fn server_message_requirement(
        limits: &MessageLimits,
        requests_client_certificate: bool,
    ) -> usize {
        use ReceivedMessageType::*;
        let messages: &[ReceivedMessageType] = if requests_client_certificate {
            &[Certificate, CertificateVerify, Finished]
        } else {
            &[Finished]
        };
        message_requirement(limits, messages)
    }
}

impl OneRttWindow {
    /// Bytes a kasen client may need for a NewSessionTicket.
    pub fn client_message_requirement(limits: &MessageLimits) -> usize {
        message_requirement(limits, &[ReceivedMessageType::NewSessionTicket])
    }
}

impl CryptoReceiveCapacities {
    /// The capacities of a server: Initial receives the ClientHello and
    /// Handshake the client's Finished, preceded by its Certificate and
    /// CertificateVerify if `requires_client_certificate`; 1-RTT receives
    /// none.
    ///
    /// # Errors
    ///
    /// [`CryptoCapacityError`] if the capacity of a level is below what the
    /// level needs for messages within `limits`.
    pub fn server(
        limits: MessageLimits,
        requires_client_certificate: bool,
        initial: usize,
        handshake: usize,
    ) -> Result<Self, CryptoCapacityError> {
        Ok(Self::server_windows(
            InitialWindow::check(initial, InitialWindow::server_message_requirement(&limits))?,
            HandshakeWindow::check(
                handshake,
                HandshakeWindow::server_message_requirement(&limits, requires_client_certificate),
            )?,
        ))
    }

    /// The capacities of a client: Initial receives the ServerHello (or
    /// HelloRetryRequest), Handshake the EncryptedExtensions,
    /// CertificateRequest, Certificate, CertificateVerify and Finished, and
    /// 1-RTT the NewSessionTicket.
    ///
    /// # Errors
    ///
    /// [`CryptoCapacityError`] if the capacity of a level is below what the
    /// level needs for messages within `limits`.
    pub fn client(
        limits: MessageLimits,
        initial: usize,
        handshake: usize,
        one_rtt: usize,
    ) -> Result<Self, CryptoCapacityError> {
        Ok(Self::client_windows(
            InitialWindow::check(initial, InitialWindow::client_message_requirement(&limits))?,
            HandshakeWindow::check(
                handshake,
                HandshakeWindow::client_message_requirement(&limits),
            )?,
            OneRttWindow::check(one_rtt, OneRttWindow::client_message_requirement(&limits))?,
        ))
    }
}

/// A CRYPTO frame that cannot be taken.
///
/// Each variant says which transport error code ends the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
pub enum CryptoFrameError {
    /// The host has not enabled reception at a required level.
    /// This is a local setup error, not a violation by the peer.
    #[snafu(transparent)]
    NotEnabled {
        /// The missing receive window.
        source: CryptoWindowNotEnabledError,
    },
    /// The frame ends beyond what the level can hold past its read
    /// position: CRYPTO_BUFFER_EXCEEDED (0x0d), RFC 9000 §7.5.
    #[snafu(display("CRYPTO data at the {level:?} level exceeds the buffer"))]
    BufferExceeded {
        /// The level of the frame.
        level: CryptoLevel,
    },
    /// The frame is for a level the handshake has left and passes the end of
    /// the data received there: PROTOCOL_VIOLATION (0x0a), RFC 9001 §4.1.3.
    #[snafu(display("CRYPTO data at the {level:?} level passes the end of the data received"))]
    BeyondReceivedEnd {
        /// The level of the frame.
        level: CryptoLevel,
    },
    /// The frame has data at a level where this endpoint receives none:
    /// crypto error unexpected_message (0x010a), RFC 9001 §6.
    #[snafu(display("CRYPTO data at a level that receives none"))]
    Refused,
}

impl CryptoFrameError {
    /// The QUIC transport error code for this failure.
    pub fn transport_error_code(&self) -> TransportErrorCode {
        /// The TLS alert unexpected_message (RFC 9846 §6.2).
        const UNEXPECTED_MESSAGE: u8 = 10;

        match self {
            Self::NotEnabled { .. } => TransportErrorCode::INTERNAL_ERROR,
            Self::BufferExceeded { .. } => TransportErrorCode::CRYPTO_BUFFER_EXCEEDED,
            Self::BeyondReceivedEnd { .. } => TransportErrorCode::PROTOCOL_VIOLATION,
            Self::Refused => TransportErrorCode::crypto_error(UNEXPECTED_MESSAGE),
        }
    }
}

/// A move to a level that cannot be made.
///
/// Each variant says which transport error code ends the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
pub enum CryptoLevelMoveError {
    /// The host has not enabled reception at a required level.
    /// This is a local setup error, not a violation by the peer.
    #[snafu(transparent)]
    NotEnabled {
        /// The missing receive window.
        source: CryptoWindowNotEnabledError,
    },
    /// The level being left has bytes the handshake has not read, also bytes
    /// stored ahead of a gap: PROTOCOL_VIOLATION (0x0a), RFC 9001 §4.1.3.
    #[snafu(display("the {level:?} level has CRYPTO bytes that were not read"))]
    UnreadBytes {
        /// The level being left.
        level: CryptoLevel,
    },
    /// The level to move to is not after the one being read: the handshake broke
    /// its contract, INTERNAL_ERROR (0x01).
    #[snafu(display("cannot move CRYPTO input from {from:?} to {to:?}"))]
    NotForward {
        /// The level being read.
        from: CryptoLevel,
        /// The level asked for.
        to: CryptoLevel,
    },
}

impl CryptoLevelMoveError {
    /// The QUIC transport error code for this failure.
    pub const fn transport_error_code(&self) -> TransportErrorCode {
        match self {
            Self::UnreadBytes { .. } => TransportErrorCode::PROTOCOL_VIOLATION,
            Self::NotEnabled { .. } | Self::NotForward { .. } => TransportErrorCode::INTERNAL_ERROR,
        }
    }
}

/// The state of the input at one encryption level.
#[derive(Debug)]
enum LevelInput<B> {
    /// No local budget has been installed yet. No buffer exists.
    Pending { minimum: usize },
    /// The handshake has not left the level: frames are stored in `buffer`, up
    /// to `capacity` bytes past its read position.
    Open { buffer: B, capacity: NonZeroUsize },
    /// The handshake left the level: only the end of the data received stays.
    Left { received_end: VarInt },
    /// This endpoint's role receives no handshake messages at the level.
    Refused,
}

/// The CRYPTO input of a connection at all three encryption levels.
///
/// See the [module documentation](self) for the states of a level.
#[derive(Debug)]
pub struct CryptoReceiver<B> {
    reading: CryptoLevel,
    initial: LevelInput<B>,
    handshake: LevelInput<B>,
    one_rtt: LevelInput<B>,
    /// What waits to read, woken when a frame comes at the level read.
    reader: Option<Waker>,
}

/// Only Initial is enabled. A server can stay here while prereading.
pub(super) struct FirstFlightCrypto<B> {
    receiver: CryptoReceiver<B>,
    unread: send::RangeSet,
    unread_bytes: usize,
}

impl<B: CryptoReceiveBuffer + Default> FirstFlightCrypto<B> {
    pub(super) fn new(capacities: &CryptoReceiveCapacities) -> Self {
        Self::start(capacities.initial)
    }

    fn start(initial: InitialWindow) -> Self {
        Self {
            receiver: CryptoReceiver::new(&CryptoReceiveCapacities::server_initial(initial)),
            unread: send::RangeSet::default(),
            unread_bytes: 0,
        }
    }

    pub(super) fn ensure_initial_window(
        &mut self,
        window: InitialWindow,
    ) -> Result<bool, CryptoWindowError> {
        self.receiver.ensure_initial_window(window)
    }

    pub(super) fn receive_frame(
        &mut self,
        offset: VarInt,
        data: &[u8],
    ) -> Result<(), CryptoFrameError> {
        self.receiver
            .receive_frame(CryptoLevel::Initial, offset, data)?;
        let start = offset.get().max(self.offset());
        let end = offset.get() + data.len() as u64;
        self.unread_bytes += self.unread.insert(start..end) as usize;
        Ok(())
    }

    /// Only this task feeds the receiver. Between polls it waits on the
    /// datagram queue, so the CRYPTO buffer need not retain its waker.
    pub(super) fn with_reader<R>(&mut self, read: impl FnOnce(&mut CryptoReceiver<B>) -> R) -> R {
        // The host can catch a reader panic and resume this flight.
        // Account for bytes already consumed even if the loan unwinds.
        struct ReadGuard<'a, B: CryptoReceiveBuffer + Default> {
            crypto: &'a mut FirstFlightCrypto<B>,
            before: u64,
        }

        impl<B: CryptoReceiveBuffer + Default> Drop for ReadGuard<'_, B> {
            fn drop(&mut self) {
                let after = self.crypto.offset();
                if after > self.before {
                    self.crypto.unread.remove(self.before..after);
                    self.crypto.unread_bytes -= (after - self.before) as usize;
                }
                self.crypto.receiver.reader = None;
            }
        }

        let guard = ReadGuard {
            before: self.offset(),
            crypto: self,
        };
        read(&mut guard.crypto.receiver)
    }

    pub(super) fn offset(&self) -> u64 {
        match &self.receiver.initial {
            LevelInput::Open { buffer, .. } => buffer.read_end().get(),
            _ => unreachable!("prereading never leaves Initial"),
        }
    }

    pub(super) fn clear(&mut self) {
        let LevelInput::Open { capacity, .. } = self.receiver.initial else {
            unreachable!("prereading never leaves Initial")
        };
        *self = Self::start(InitialWindow(capacity));
    }

    /// Until the strict history has a complete first message it may
    /// have to read the consumed prefix again, starting at zero.
    pub(super) fn check_from_zero(&self, end: u64) -> Result<(), CryptoFrameError> {
        let LevelInput::Open { buffer, capacity } = &self.receiver.initial else {
            unreachable!("prereading never leaves Initial")
        };
        ensure!(
            buffer.received_end().get().max(end) <= capacity.get() as u64,
            BufferExceededSnafu {
                level: CryptoLevel::Initial
            }
        );
        Ok(())
    }

    /// Fork only after authenticating a clear Initial. Host buffers need
    /// not be Clone. Drain each unread run once, skipping holes in the
    /// source without introducing those bytes in either destination.
    /// When matching a recorded hello, restore its shared set-only
    /// prefix in the original while the copy tries to consume the rest.
    pub(super) fn fork(&mut self, restore: Option<&[u8]>) -> Self {
        fn advance<B: CryptoReceiveBuffer>(buffer: &mut B, end: u64) {
            let mut scratch = [0; 4096];
            while buffer.read_end().get() < end {
                let start = buffer.read_end();
                let n = (end - start.get()).min(scratch.len() as u64) as usize;
                buffer.receive(start, &scratch[..n]);
                buffer.read_into(
                    VarInt::new(end).expect("bounded CRYPTO offset"),
                    &mut &mut scratch[..n],
                );
            }
        }
        let offset = self.offset();
        let LevelInput::Open { buffer, capacity } = &mut self.receiver.initial else {
            unreachable!("prereading never leaves Initial")
        };
        let mut other = Self::start(InitialWindow(*capacity));
        let LevelInput::Open { buffer: second, .. } = &mut other.receiver.initial else {
            unreachable!("Initial opens at construction")
        };
        let mut source = core::mem::take(buffer);
        let received_end = source.received_end();
        if let Some(prefix) = restore {
            debug_assert_eq!(prefix.len() as u64, offset);
            buffer.receive(VarInt::from_u32(0), prefix);
        } else {
            advance(buffer, offset);
        }
        advance(second, offset);
        let mut scratch = [0; 4096];
        for range in self.unread.ranges() {
            let (start, end) = (range.start, range.end);
            advance(&mut source, start);
            let end = VarInt::new(end).expect("bounded CRYPTO offset");
            while source.read_end() < end {
                let at = source.read_end();
                let n = source.read_into(end, &mut &mut scratch[..]);
                assert_ne!(n, 0, "a recorded CRYPTO range is present");
                buffer.receive(at, &scratch[..n]);
                second.receive(at, &scratch[..n]);
            }
        }
        // Empty frames can extend the accounted end without adding a run.
        buffer.receive(received_end, &[]);
        second.receive(received_end, &[]);
        other.unread = self.unread.clone();
        other.unread_bytes = self.unread_bytes;
        if restore.is_some() {
            self.unread_bytes += self.unread.insert(0..offset) as usize;
        }
        other
    }

    pub(super) fn retained(&self) -> usize {
        // Estimate a BTreeMap entry as the two u64 offsets plus the
        // same space again for links, node headers and unfilled slots.
        const RANGE_BYTES: usize = 2 * size_of::<(u64, u64)>();
        self.unread_bytes + self.unread.len() * RANGE_BYTES
    }

    pub(super) fn install(self, receiver: &mut CryptoReceiver<B>) {
        if let (LevelInput::Open { buffer, .. }, LevelInput::Open { buffer: strict, .. }) =
            (&mut receiver.initial, self.receiver.initial)
        {
            *buffer = strict;
        }
    }

    /// Whether a reader took any byte of the stream.
    pub(super) fn was_read(&self) -> bool {
        match &self.receiver.initial {
            LevelInput::Open { buffer, .. } => buffer.read_end() != VarInt::from_u32(0),
            // This stream never leaves Initial.
            _ => false,
        }
    }

    /// Enlarge the active Initial window when the host supplies a larger
    /// bound. Keep the same read position and out-of-order data. The
    /// driver's settings must describe the bound actually in force.
    pub(super) fn into_receiver(
        self,
        capacities: &mut CryptoReceiveCapacities,
    ) -> CryptoReceiver<B> {
        capacities.resume_server(self.receiver.initial)
    }
}

impl<B: CryptoReceiveBuffer> CryptoReceiver<B> {
    /// Start at Initial with an empty buffer for each configured level.
    /// Pending and refused levels allocate no receive buffer.
    pub fn new(capacities: &CryptoReceiveCapacities) -> Self
    where
        B: Default,
    {
        capacities.with_initial(LevelInput::open(capacities.initial.0))
    }

    /// The level the handshake reads.
    pub fn reading(&self) -> CryptoLevel {
        self.reading
    }

    /// Takes the data of a CRYPTO frame at `level`.
    ///
    /// # Errors
    ///
    /// [`CryptoFrameError`], as its variants document, if the frame must end
    /// the connection.
    pub fn receive_frame(
        &mut self,
        level: CryptoLevel,
        offset: VarInt,
        data: &[u8],
    ) -> Result<(), CryptoFrameError> {
        let input = self.input_mut(level);
        // A length that is not a `VarInt`, or an end beyond `VarInt::MAX`,
        // is beyond any capacity.
        let end = VarInt::try_from(data.len())
            .ok()
            .and_then(|len| offset.checked_add(len));
        match input {
            LevelInput::Pending { .. } => Err(CryptoWindowNotEnabledError { level }.into()),
            LevelInput::Open { buffer, capacity } => {
                let window_end = VarInt::try_from(capacity.get()).map_or(VarInt::MAX, |capacity| {
                    buffer.read_end().saturating_add(capacity)
                });
                ensure!(
                    end.is_some_and(|end| end <= window_end),
                    BufferExceededSnafu { level }
                );
                buffer.receive(offset, data);
                if level == self.reading
                    && let Some(reader) = self.reader.take()
                {
                    reader.wake();
                }
                Ok(())
            }
            LevelInput::Left { received_end } => {
                ensure!(
                    end.is_some_and(|end| end <= *received_end),
                    BeyondReceivedEndSnafu { level }
                );
                Ok(())
            }
            LevelInput::Refused => {
                ensure!(data.is_empty(), RefusedSnafu);
                Ok(())
            }
        }
    }

    /// Copies the next contiguous bytes of the level being read into
    /// `destination`, as much as fits, and returns how many; `Pending`
    /// while none are ready, the waker of `cx` being woken when the next
    /// frame at the level is received.
    #[doc(hidden)]
    pub fn poll_read<T: BufMut + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        destination: &mut T,
    ) -> Poll<usize> {
        if !destination.has_remaining_mut() {
            return Poll::Ready(0);
        }
        match self.read_into(destination) {
            0 => {
                self.reader = Some(cx.waker().clone());
                Poll::Pending
            }
            read => Poll::Ready(read),
        }
    }

    /// Copies the next contiguous bytes of the level being read into
    /// `target`, as much as fits, and returns how many; zero if none are
    /// ready or the level takes no input.
    pub fn read_into<T: BufMut + ?Sized>(&mut self, target: &mut T) -> usize {
        match self.input_mut(self.reading) {
            LevelInput::Open { buffer, .. } => buffer.read_into(VarInt::MAX, target),
            LevelInput::Pending { .. } | LevelInput::Left { .. } | LevelInput::Refused => 0,
        }
    }

    /// Moves the handshake's reading to `level`, leaving the level being read.
    ///
    /// Supply any pending windows through the destination first. Only
    /// the level being left is checked for unread bytes. A level skipped
    /// over keeps its state: the handshake never read it, and frames for it
    /// are still stored or checked as before.
    ///
    /// # Errors
    ///
    /// [`CryptoLevelMoveError`], as its variants document. The component is
    /// unchanged.
    pub fn move_input_to(&mut self, level: CryptoLevel) -> Result<(), CryptoLevelMoveError> {
        let from = self.reading;
        ensure!(level > from, NotForwardSnafu { from, to: level });
        if matches!(self.handshake, LevelInput::Pending { .. }) {
            return Err(CryptoWindowNotEnabledError {
                level: CryptoLevel::Handshake,
            }
            .into());
        }
        if matches!(self.input(level), LevelInput::Pending { .. }) {
            return Err(CryptoWindowNotEnabledError { level }.into());
        }
        let input = self.input_mut(from);
        if let LevelInput::Open { buffer, .. } = input {
            let received_end = buffer.received_end();
            ensure!(
                received_end <= buffer.read_end(),
                UnreadBytesSnafu { level: from }
            );
            *input = LevelInput::Left { received_end };
        }
        self.reading = level;
        Ok(())
    }

    /// Whether every one of the `len` bytes from `offset` at `level` was
    /// received before: below what the handshake read, or below the received
    /// end of a level it left; `false` for no bytes, and at a level that
    /// refuses CRYPTO data. Bytes received but not read yet do not count.
    pub(crate) fn already_received(&self, level: CryptoLevel, offset: VarInt, len: usize) -> bool {
        let Some(end) = VarInt::try_from(len)
            .ok()
            .filter(|len| len.get() > 0)
            .and_then(|len| offset.checked_add(len))
        else {
            return false;
        };
        match self.input(level) {
            LevelInput::Open { buffer, .. } => end <= buffer.read_end(),
            LevelInput::Left { received_end } => end <= *received_end,
            LevelInput::Pending { .. } | LevelInput::Refused => false,
        }
    }

    fn input(&self, level: CryptoLevel) -> &LevelInput<B> {
        match level {
            CryptoLevel::Initial => &self.initial,
            CryptoLevel::Handshake => &self.handshake,
            CryptoLevel::OneRtt => &self.one_rtt,
        }
    }

    fn input_mut(&mut self, level: CryptoLevel) -> &mut LevelInput<B> {
        match level {
            CryptoLevel::Initial => &mut self.initial,
            CryptoLevel::Handshake => &mut self.handshake,
            CryptoLevel::OneRtt => &mut self.one_rtt,
        }
    }
}

/// The handshake reader's requirement alone, including the message header.
/// The transport minimum is checked separately when granting a window.
fn message_requirement(limits: &MessageLimits, messages: &[ReceivedMessageType]) -> usize {
    messages
        .iter()
        .map(|&message| {
            // Finished is as long as the hash of the cipher suite, unknown
            // before the suite is chosen: use the longest hash.
            let body = limits
                .limit(message, None)
                .unwrap_or(UNKNOWN_HASH_FINISHED_LEN);
            body as usize + MESSAGE_HEADER_LEN
        })
        .fold(0, usize::max)
}
