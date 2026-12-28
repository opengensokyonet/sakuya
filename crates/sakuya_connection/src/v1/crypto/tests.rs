use bytes::{Buf, Bytes};
use kasen_handshake::{crypto_stream::CryptoLevel, message::MessageLimits};
use sakuya_receive_buffer_paged::PagedReceiveBuffer;
use sakuya_var_int::VarInt;

use super::{
    CryptoCapacityError, CryptoFrameError, CryptoLevelMoveError, CryptoReceiveBuffer,
    CryptoReceiveCapacities, CryptoReceiver, FragmentedCryptoReceiveBuffer,
};

fn v(n: u64) -> VarInt {
    VarInt::new(n).unwrap()
}

fn server() -> CryptoReceiver<FragmentedCryptoReceiveBuffer> {
    let capacities =
        CryptoReceiveCapacities::server(MessageLimits::default(), false, 20_000, 4096).unwrap();
    CryptoReceiver::new(&capacities)
}

fn client() -> CryptoReceiver<FragmentedCryptoReceiveBuffer> {
    let capacities =
        CryptoReceiveCapacities::client(MessageLimits::default(), 20_000, 70_000, 20_000).unwrap();
    CryptoReceiver::new(&capacities)
}

fn read_all(receiver: &mut CryptoReceiver<FragmentedCryptoReceiveBuffer>) -> Vec<u8> {
    let mut out = Vec::new();
    receiver.read_into(&mut out);
    out
}

#[test]
fn preread_consumes_only_the_ordered_bytes_requested_each_time() {
    use core::task::{Context, Poll, Waker};

    let capacities =
        CryptoReceiveCapacities::server(MessageLimits::default(), false, 20_000, 4096).unwrap();
    let mut first = super::FirstFlightCrypto::<FragmentedCryptoReceiveBuffer>::new(&capacities);
    let mut cx = Context::from_waker(Waker::noop());
    let mut bytes = [0; 7];
    first.receive_frame(v(5), b"fg").unwrap();
    first.receive_frame(v(0), b"abc").unwrap();
    let mut read = |first: &mut super::FirstFlightCrypto<FragmentedCryptoReceiveBuffer>,
                    mut into: &mut [u8]| {
        let result = first.with_reader(|input| input.poll_read(&mut cx, &mut into));
        assert!(first.receiver.reader.is_none());
        result
    };
    assert_eq!(read(&mut first, &mut bytes[..1]), Poll::Ready(1));
    first.receive_frame(v(0), b"abc").unwrap();
    assert_eq!(read(&mut first, &mut bytes[1..]), Poll::Ready(2));
    assert_eq!(read(&mut first, &mut bytes[3..]), Poll::Pending);
    first.receive_frame(v(3), b"de").unwrap();
    assert_eq!(read(&mut first, &mut bytes[3..6]), Poll::Ready(3));
    assert_eq!(read(&mut first, &mut bytes[6..]), Poll::Ready(1));
    assert_eq!(&bytes, b"abcdefg");
    first.receive_frame(v(0), b"abcdefg").unwrap();
    assert_eq!(read(&mut first, &mut bytes), Poll::Pending);
}

#[test]
fn first_flight_grows_initial_in_place_and_opens_handshake_at_acceptance() {
    use core::task::{Context, Poll, Waker};

    let before =
        CryptoReceiveCapacities::server(MessageLimits::default(), false, 20_000, 4096).unwrap();
    let mut accepted =
        CryptoReceiveCapacities::server(MessageLimits::default(), false, 32_000, 8192).unwrap();
    let mut first = super::FirstFlightCrypto::<FragmentedCryptoReceiveBuffer>::new(&before);
    assert!(matches!(
        first.receiver.handshake,
        super::LevelInput::Pending { .. }
    ));
    assert!(matches!(first.receiver.one_rtt, super::LevelInput::Refused));
    first.receive_frame(v(0), b"abc").unwrap();
    first.receive_frame(v(5), b"fg").unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    let mut out = Vec::new();
    first.with_reader(|receiver| {
        assert_eq!(receiver.poll_read(&mut cx, &mut out), Poll::Ready(3));
        assert_eq!(receiver.poll_read(&mut cx, &mut out), Poll::Pending);
    });
    assert_eq!(out, b"abc");
    assert!(first.receiver.reader.is_none());

    // A peer cannot enlarge the window by sending a faraway byte.
    assert_eq!(
        first.receive_frame(v(20_003), b"x"),
        Err(CryptoFrameError::BufferExceeded {
            level: CryptoLevel::Initial
        })
    );
    let mut r = first.into_receiver(&mut accepted);
    assert!(r.reader.is_none());
    let level = CryptoLevel::Initial;
    assert_eq!(r.reading(), level);
    assert!(r.already_received(level, v(0), 3));
    // The host grew the window to 32,000 bytes past the same offset 3.
    assert_eq!(accepted.capacity(level), Some(32_000));
    r.receive_frame(level, v(20_003), b"x").unwrap();
    r.receive_frame(level, v(32_002), b"x").unwrap();
    assert_eq!(
        r.receive_frame(level, v(32_003), b"y"),
        Err(CryptoFrameError::BufferExceeded { level })
    );
    r.receive_frame(level, v(3), b"de").unwrap();
    assert_eq!(read_all(&mut r), b"defg");

    let level = CryptoLevel::Handshake;
    r.receive_frame(level, v(8191), b"x").unwrap();
    assert_eq!(
        r.receive_frame(level, v(8192), b"y"),
        Err(CryptoFrameError::BufferExceeded { level })
    );
    assert_eq!(
        r.receive_frame(CryptoLevel::OneRtt, v(0), b"x"),
        Err(CryptoFrameError::Refused)
    );
}

#[test]
fn acceptance_does_not_discard_the_existing_initial_window() {
    let before =
        CryptoReceiveCapacities::server(MessageLimits::default(), false, 32_000, 4096).unwrap();
    let mut accepted =
        CryptoReceiveCapacities::server(MessageLimits::default(), false, 20_000, 8192).unwrap();
    let mut first = super::FirstFlightCrypto::<FragmentedCryptoReceiveBuffer>::new(&before);
    first.receive_frame(v(31_999), b"z").unwrap();
    let mut receiver = first.into_receiver(&mut accepted);
    let level = CryptoLevel::Initial;
    assert_eq!(accepted.capacity(level), Some(32_000));
    assert_eq!(accepted.capacity(CryptoLevel::Handshake), Some(8192));
    receiver.receive_frame(level, v(31_998), b"y").unwrap();
    receiver
        .receive_frame(level, v(0), &vec![0; 31_998])
        .unwrap();
    let bytes = read_all(&mut receiver);
    assert_eq!(bytes.len(), 32_000);
    assert_eq!(&bytes[31_998..], b"yz");
}

#[test]
fn open_stores_and_reads_in_order() {
    let mut r = server();
    r.receive_frame(CryptoLevel::Initial, v(0), b"abc").unwrap();
    assert_eq!(read_all(&mut r), b"abc");
    assert_eq!(read_all(&mut r), b"");
}

#[test]
fn out_of_order_data_waits_for_the_gap() {
    let mut r = server();
    r.receive_frame(CryptoLevel::Initial, v(3), b"def").unwrap();
    assert_eq!(read_all(&mut r), b"");
    r.receive_frame(CryptoLevel::Initial, v(0), b"abc").unwrap();
    assert_eq!(read_all(&mut r), b"abcdef");
}

#[test]
fn open_frame_past_capacity_exceeds_buffer() {
    let mut r = server();
    let level = CryptoLevel::Handshake;
    // Capacity is 4096 past the read position, 0.
    r.receive_frame(level, v(0), &[0; 4096]).unwrap();
    assert_eq!(
        r.receive_frame(level, v(4095), b"ab"),
        Err(CryptoFrameError::BufferExceeded { level })
    );
    assert_eq!(
        r.receive_frame(level, v(VarInt::MAX.get()), b"a"),
        Err(CryptoFrameError::BufferExceeded { level })
    );
}

#[test]
fn capacity_window_moves_with_the_read_position() {
    let mut r = server();
    r.move_input_to(CryptoLevel::Handshake).unwrap();
    let level = CryptoLevel::Handshake;
    r.receive_frame(level, v(0), &[0; 4096]).unwrap();
    assert!(r.receive_frame(level, v(4096), b"x").is_err());
    assert_eq!(read_all(&mut r).len(), 4096);
    r.receive_frame(level, v(4096), b"x").unwrap();
}

#[test]
fn left_level_ignores_retransmission_and_rejects_beyond() {
    let mut r = server();
    let level = CryptoLevel::Initial;
    r.receive_frame(level, v(0), b"abcdef").unwrap();
    assert_eq!(read_all(&mut r), b"abcdef");
    r.move_input_to(CryptoLevel::Handshake).unwrap();
    assert_eq!(r.reading(), CryptoLevel::Handshake);
    r.receive_frame(level, v(0), b"abc").unwrap();
    r.receive_frame(level, v(2), b"cdef").unwrap();
    r.receive_frame(level, v(6), &[]).unwrap();
    assert_eq!(
        r.receive_frame(level, v(4), b"efg"),
        Err(CryptoFrameError::BeyondReceivedEnd { level })
    );
    assert_eq!(
        r.receive_frame(level, v(7), &[]),
        Err(CryptoFrameError::BeyondReceivedEnd { level })
    );
}

#[test]
fn refused_level_errors_on_data_and_ignores_empty() {
    let mut r = server();
    r.receive_frame(CryptoLevel::OneRtt, v(0), &[]).unwrap();
    assert_eq!(
        r.receive_frame(CryptoLevel::OneRtt, v(0), b"x"),
        Err(CryptoFrameError::Refused)
    );
}

#[test]
fn later_level_data_waits_until_the_handshake_moves() {
    let mut r = client();
    r.receive_frame(CryptoLevel::Handshake, v(0), b"hs")
        .unwrap();
    assert_eq!(read_all(&mut r), b"");
    r.move_input_to(CryptoLevel::Handshake).unwrap();
    assert_eq!(read_all(&mut r), b"hs");
}

#[test]
fn move_with_unread_bytes_fails_and_changes_nothing() {
    let mut r = server();
    r.receive_frame(CryptoLevel::Initial, v(0), b"abc").unwrap();
    assert_eq!(
        r.move_input_to(CryptoLevel::Handshake),
        Err(CryptoLevelMoveError::UnreadBytes {
            level: CryptoLevel::Initial
        })
    );
    assert_eq!(r.reading(), CryptoLevel::Initial);
    assert_eq!(read_all(&mut r), b"abc");
    r.move_input_to(CryptoLevel::Handshake).unwrap();
}

#[test]
fn move_with_data_stored_ahead_of_a_gap_fails() {
    let mut r = server();
    r.receive_frame(CryptoLevel::Initial, v(5), b"zz").unwrap();
    assert_eq!(
        r.move_input_to(CryptoLevel::Handshake),
        Err(CryptoLevelMoveError::UnreadBytes {
            level: CryptoLevel::Initial
        })
    );
}

#[test]
fn move_backward_or_in_place_is_not_forward() {
    let mut r = server();
    assert_eq!(
        r.move_input_to(CryptoLevel::Initial),
        Err(CryptoLevelMoveError::NotForward {
            from: CryptoLevel::Initial,
            to: CryptoLevel::Initial
        })
    );
    r.move_input_to(CryptoLevel::Handshake).unwrap();
    assert_eq!(
        r.move_input_to(CryptoLevel::Initial),
        Err(CryptoLevelMoveError::NotForward {
            from: CryptoLevel::Handshake,
            to: CryptoLevel::Initial
        })
    );
    assert_eq!(r.reading(), CryptoLevel::Handshake);
}

#[test]
fn skipping_a_level_leaves_it_unchanged() {
    let mut r = client();
    r.move_input_to(CryptoLevel::OneRtt).unwrap();
    // Handshake stayed open.
    r.receive_frame(CryptoLevel::Handshake, v(0), b"x").unwrap();
    assert_eq!(read_all(&mut r), b"");
}

#[test]
fn reading_a_refused_level_returns_zero() {
    let mut r = server();
    r.move_input_to(CryptoLevel::OneRtt).unwrap();
    assert_eq!(read_all(&mut r), b"");
}

#[test]
fn capacity_at_the_minimum_passes_and_below_fails() {
    let limits = MessageLimits::default();
    // Server Initial: ClientHello, 16 KiB plus the 4-byte header.
    let minimum = 16 * 1024 + 4;
    assert!(CryptoReceiveCapacities::server(limits, false, minimum, 4096).is_ok());
    assert_eq!(
        CryptoReceiveCapacities::server(limits, false, minimum - 1, 4096).unwrap_err(),
        CryptoCapacityError {
            level: CryptoLevel::Initial,
            capacity: minimum - 1,
            minimum
        }
    );
}

#[test]
fn handshake_minimum_depends_on_client_certificate() {
    let limits = MessageLimits::default();
    // Without a client certificate only Finished counts: the 4096 floor.
    assert!(CryptoReceiveCapacities::server(limits, false, 20_000, 4096).is_ok());
    // With one, Certificate is 64 KiB plus the header.
    let minimum = 64 * 1024 + 4;
    assert_eq!(
        CryptoReceiveCapacities::server(limits, true, 20_000, 4096).unwrap_err(),
        CryptoCapacityError {
            level: CryptoLevel::Handshake,
            capacity: 4096,
            minimum
        }
    );
    assert!(CryptoReceiveCapacities::server(limits, true, 20_000, minimum).is_ok());
}

#[test]
fn client_levels_are_checked() {
    let limits = MessageLimits::default();
    let err = CryptoReceiveCapacities::client(limits, 20_000, 20_000, 20_000).unwrap_err();
    assert_eq!(err.level, CryptoLevel::Handshake);
    assert_eq!(err.minimum, 64 * 1024 + 4);
    let err = CryptoReceiveCapacities::client(limits, 20_000, 70_000, 4096).unwrap_err();
    assert_eq!(err.level, CryptoLevel::OneRtt);
    let err = CryptoReceiveCapacities::client(limits, 100, 70_000, 20_000).unwrap_err();
    assert_eq!(err.level, CryptoLevel::Initial);
}

#[test]
fn capacities_tell_each_level() {
    let limits = MessageLimits::default();
    let server = CryptoReceiveCapacities::server(limits, false, 20_000, 4096).unwrap();
    assert_eq!(server.capacity(CryptoLevel::Initial), Some(20_000));
    assert_eq!(server.capacity(CryptoLevel::Handshake), Some(4096));
    assert_eq!(server.capacity(CryptoLevel::OneRtt), None);
    let client = CryptoReceiveCapacities::client(limits, 20_000, 70_000, 30_000).unwrap();
    assert_eq!(client.capacity(CryptoLevel::Initial), Some(20_000));
    assert_eq!(client.capacity(CryptoLevel::Handshake), Some(70_000));
    assert_eq!(client.capacity(CryptoLevel::OneRtt), Some(30_000));
}

#[test]
fn bytes_read_or_left_behind_were_received_already() {
    let mut r = server();
    let level = CryptoLevel::Initial;
    r.receive_frame(level, v(0), b"abc").unwrap();
    r.receive_frame(level, v(6), b"gh").unwrap();
    // nothing read yet
    assert!(!r.already_received(level, v(0), 3));
    assert_eq!(read_all(&mut r), b"abc");
    assert!(r.already_received(level, v(0), 3));
    assert!(r.already_received(level, v(1), 2));
    // past what was read, though stored
    assert!(!r.already_received(level, v(2), 2));
    assert!(!r.already_received(level, v(6), 2));
    // no bytes
    assert!(!r.already_received(level, v(0), 0));
    // a level left: below the received end
    r.receive_frame(level, v(3), b"def").unwrap();
    assert_eq!(read_all(&mut r), b"defgh");
    r.move_input_to(CryptoLevel::Handshake).unwrap();
    assert!(r.already_received(level, v(0), 8));
    assert!(!r.already_received(level, v(4), 5));
    // a level refused
    assert!(!r.already_received(CryptoLevel::OneRtt, v(0), 1));
}

/// The default buffer: pages of 4 KiB.
type Paged = PagedReceiveBuffer<4096>;

fn paged_server() -> CryptoReceiver<Paged> {
    let capacities =
        CryptoReceiveCapacities::server(MessageLimits::default(), false, 20_000, 4096).unwrap();
    CryptoReceiver::new(&capacities)
}

/// `len` bytes whose values are their offsets modulo 251.
fn numbered(offset: usize, len: usize) -> Bytes {
    (offset..offset + len)
        .map(|at| u8::try_from(at % 251).unwrap())
        .collect()
}

#[test]
fn paged_buffer_reassembles_across_pages() {
    let mut buffer = Paged::default();
    buffer.receive(v(5000), &numbered(5000, 4000));
    assert_eq!(buffer.received_end(), v(9000));
    assert!(buffer.read_chunk(VarInt::MAX).is_none());
    buffer.receive(v(0), &numbered(0, 5000));
    // A repeat with other bytes changes nothing.
    buffer.receive(v(100), &[0xee; 200]);
    assert_eq!(buffer.received_end(), v(9000));

    // The first page is full: handed out whole.
    let first = buffer.read_chunk(VarInt::MAX).unwrap();
    assert_eq!(first.remaining(), 4096);
    assert_eq!(&*first, &numbered(0, 4096)[..]);
    assert_eq!(buffer.read_end(), v(4096));
    // Then a read bounded by the limit, and the rest copied out.
    let mut out = Vec::new();
    assert_eq!(buffer.read_into(v(6000), &mut out), 6000 - 4096);
    assert_eq!(buffer.read_into(VarInt::MAX, &mut out), 3000);
    assert_eq!(out, numbered(4096, 9000 - 4096));
    assert_eq!(buffer.read_end(), v(9000));
}

#[test]
fn paged_receiver_reads_in_order() {
    let mut r = paged_server();
    let level = CryptoLevel::Initial;
    r.receive_frame(level, v(3), b"def").unwrap();
    let mut out = Vec::new();
    assert_eq!(r.read_into(&mut out), 0);
    r.receive_frame(level, v(0), b"abc").unwrap();
    assert_eq!(r.read_into(&mut out), 6);
    assert_eq!(out, b"abcdef");
}

/// The capacity window past the read position straddles a page boundary.
#[test]
fn paged_receiver_window_across_pages() {
    let mut r = paged_server();
    r.move_input_to(CryptoLevel::Handshake).unwrap();
    let level = CryptoLevel::Handshake;
    r.receive_frame(level, v(0), &numbered(0, 1000)).unwrap();
    let mut out = Vec::new();
    assert_eq!(r.read_into(&mut out), 1000);
    // [1000, 5096) is the window: it spans two pages.
    r.receive_frame(level, v(4000), &numbered(4000, 1096))
        .unwrap();
    assert_eq!(
        r.receive_frame(level, v(5000), &numbered(5000, 97)),
        Err(CryptoFrameError::BufferExceeded { level })
    );
    r.receive_frame(level, v(1000), &numbered(1000, 3000))
        .unwrap();
    assert_eq!(r.read_into(&mut out), 4096);
    assert_eq!(out, numbered(0, 5096));
}

#[test]
fn paged_receiver_refuses_to_leave_unread_bytes() {
    let mut r = paged_server();
    r.receive_frame(CryptoLevel::Initial, v(10), b"x").unwrap();
    assert_eq!(
        r.move_input_to(CryptoLevel::Handshake),
        Err(CryptoLevelMoveError::UnreadBytes {
            level: CryptoLevel::Initial
        })
    );
}

mod windows {
    use super::*;
    use crate::v1::crypto::{
        CryptoWindowError, CryptoWindowState, HandshakeWindow, InitialWindow, OneRttWindow,
    };
    use core::cell::Cell;

    std::thread_local! {
        static BUILT: Cell<usize> = const { Cell::new(0) };
    }

    struct Counted(FragmentedCryptoReceiveBuffer);

    impl Default for Counted {
        fn default() -> Self {
            BUILT.with(|n| n.set(n.get() + 1));
            Self(FragmentedCryptoReceiveBuffer::default())
        }
    }

    impl CryptoReceiveBuffer for Counted {
        type Chunk = Bytes;

        fn receive(&mut self, offset: VarInt, data: &[u8]) {
            self.0.receive(offset, data);
        }

        fn received_end(&self) -> VarInt {
            self.0.received_end()
        }

        fn read_end(&self) -> VarInt {
            self.0.read_end()
        }

        fn read_chunk(&mut self, limit: VarInt) -> Option<Bytes> {
            self.0.read_chunk(limit)
        }

        fn read_into<T: bytes::BufMut + ?Sized>(&mut self, limit: VarInt, target: &mut T) -> usize {
            self.0.read_into(limit, target)
        }
    }

    #[test]
    fn a_grant_checks_the_transport_floor_and_the_declared_requirement() {
        assert_eq!(
            InitialWindow::check(4095, 0).unwrap_err(),
            CryptoCapacityError {
                level: CryptoLevel::Initial,
                capacity: 4095,
                minimum: 4096,
            }
        );
        assert_eq!(
            OneRttWindow::check(8000, 8001).unwrap_err(),
            CryptoCapacityError {
                level: CryptoLevel::OneRtt,
                capacity: 8000,
                minimum: 8001,
            }
        );
        assert!(InitialWindow::check(4096, 1).is_ok());
        assert!(OneRttWindow::check(8001, 8001).is_ok());
    }

    #[test]
    fn enabling_each_input_only_builds_that_buffer_and_preserves_earlier_progress() {
        use CryptoLevel::{Handshake, Initial, OneRtt};

        BUILT.with(|count| count.set(0));
        let initial = InitialWindow::check(4096, 0).unwrap();
        let tickets = OneRttWindow::check(6000, 5000).unwrap();
        assert_eq!(BUILT.with(Cell::get), 0);
        let capacities = CryptoReceiveCapacities::client_initial(initial);
        let mut active = CryptoReceiver::<Counted>::new(&capacities);
        assert_eq!(
            capacities.window_state(Handshake),
            CryptoWindowState::Pending
        );
        assert_eq!(capacities.capacity(OneRtt), None);
        assert_eq!(active.window_state(OneRtt), CryptoWindowState::Pending);
        assert!(matches!(
            active.enable_one_rtt(tickets),
            Err(CryptoWindowError::NotEnabled { source }) if source.level() == Handshake
        ));
        active.receive_frame(Initial, v(0), b"ab").unwrap();
        active.receive_frame(Initial, v(3), b"d").unwrap();
        let mut bytes = Vec::new();
        assert_eq!(active.read_into(&mut bytes), 2);
        assert_eq!(
            HandshakeWindow::check(4999, 5000).unwrap_err(),
            CryptoCapacityError {
                level: Handshake,
                capacity: 4999,
                minimum: 5000,
            }
        );
        assert_eq!(BUILT.with(Cell::get), 1);

        let handshake = HandshakeWindow::check(5000, 5000).unwrap();
        active.enable_handshake(handshake).unwrap();
        assert_eq!(BUILT.with(Cell::get), 2);
        active.receive_frame(Handshake, v(1), b"f").unwrap();
        active.receive_frame(Initial, v(2), b"c").unwrap();
        assert_eq!(active.read_into(&mut bytes), 2);
        assert_eq!(bytes, b"abcd");
        active.move_input_to(Handshake).unwrap();
        assert!(matches!(
            active.move_input_to(OneRtt),
            Err(CryptoLevelMoveError::NotEnabled { source }) if source.level() == OneRtt
        ));
        assert!(matches!(
            active.receive_frame(OneRtt, v(0), b"x"),
            Err(CryptoFrameError::NotEnabled { source }) if source.level() == OneRtt
        ));
        active.enable_one_rtt(tickets).unwrap();
        assert_eq!(BUILT.with(Cell::get), 3);
        assert_eq!(active.reading(), Handshake);
        assert_eq!(
            active.receive_frame(Initial, v(4), b"x"),
            Err(CryptoFrameError::BeyondReceivedEnd { level: Initial })
        );
        active.receive_frame(Handshake, v(0), b"e").unwrap();
        assert_eq!(active.read_into(&mut bytes), 2);
        assert_eq!(bytes, b"abcdef");
        for (level, end) in [(Handshake, 5002), (OneRtt, 6000)] {
            active.receive_frame(level, v(end - 1), b"x").unwrap();
            assert_eq!(
                active.receive_frame(level, v(end), b"x"),
                Err(CryptoFrameError::BufferExceeded { level })
            );
        }
    }

    mod staged;

    #[test]
    fn a_server_never_builds_the_ticket_input() {
        BUILT.with(|count| count.set(0));
        let limits =
            CryptoReceiveCapacities::server(MessageLimits::default(), false, 20_000, 4096).unwrap();
        let mut receiver = CryptoReceiver::<Counted>::new(&limits);
        assert_eq!(BUILT.with(Cell::get), 2);
        assert_eq!(
            receiver.receive_frame(CryptoLevel::OneRtt, v(0), b"x"),
            Err(CryptoFrameError::Refused)
        );
        assert_eq!(BUILT.with(Cell::get), 2);
    }
}

#[test]
fn sparse_preread_retention_never_walks_ranges_on_pending() {
    use super::{FirstFlightCrypto, send::RANGE_VISITS};
    use core::task::{Context, Poll, Waker};
    let capacities =
        CryptoReceiveCapacities::server_initial(super::InitialWindow::check(4096, 0).unwrap());
    let mut first = FirstFlightCrypto::<FragmentedCryptoReceiveBuffer>::new(&capacities);
    let mut cx = Context::from_waker(Waker::noop());
    RANGE_VISITS.set(0);
    for n in 1..=512 {
        let offset = v(2 * n - 1);
        first.receive_frame(offset, b"x").unwrap();
        first.receive_frame(offset, b"x").unwrap();
        for _ in 0..4 {
            assert_eq!(
                first.with_reader(|r| r.poll_read(&mut cx, &mut Vec::new())),
                Poll::Pending
            );
            assert_eq!(first.retained(), n as usize * 33);
        }
    }
    assert_eq!(RANGE_VISITS.get(), 0);
    let mut strict = first.fork(None);
    assert_eq!(RANGE_VISITS.get(), 512);
    strict.receive_frame(v(0), &[1; 1024]).unwrap();
    assert_eq!(strict.retained(), 1024 + 32);
    strict.with_reader(|r| assert_eq!(r.read_into(&mut &mut [0; 4][..]), 4));
    assert_eq!(strict.retained(), 1020 + 32);
    strict.receive_frame(v(0), &[1; 10]).unwrap();
    assert_eq!(strict.retained(), 1020 + 32);
    strict.with_reader(|r| assert_eq!(r.read_into(&mut Vec::new()), 1020));
    assert_eq!(strict.retained(), 0);
}

#[test]
fn restoring_a_shared_prefix_keeps_unread_runs_inside_the_strict_window() {
    let capacities =
        CryptoReceiveCapacities::server_initial(super::InitialWindow::check(4096, 0).unwrap());
    let mut first = super::FirstFlightCrypto::<FragmentedCryptoReceiveBuffer>::new(&capacities);
    first.receive_frame(v(0), b"abcdef").unwrap();
    first.receive_frame(v(8), b"ijk").unwrap();
    first.with_reader(|r| assert_eq!(r.read_into(&mut &mut [0; 4][..]), 4));
    let mut strict = first.fork(None);
    assert!(matches!(
        strict.check_from_zero(4097),
        Err(CryptoFrameError::BufferExceeded { .. })
    ));
    strict.check_from_zero(4096).unwrap();
    let mut candidate = strict.fork(Some(b"abcd"));
    assert_eq!(candidate.with_reader(read_all), b"ef");
    assert_eq!(candidate.retained(), 3 + 32);
    assert!(!strict.was_read());
    assert_eq!(strict.retained(), 9 + 2 * 32);
    strict.receive_frame(v(6), b"gh").unwrap();
    assert_eq!(strict.with_reader(read_all), b"abcdefghijk");
    assert_eq!(strict.retained(), 0);
}
