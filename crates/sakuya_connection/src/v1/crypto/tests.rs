use bytes::{Buf, Bytes};
use kasen_handshake::{engine::CryptoLevel, message::MessageLimits};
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
fn open_stores_and_reads_in_order() {
    let mut r = server();
    r.receive_frame(CryptoLevel::Initial, v(0), Bytes::from_static(b"abc"))
        .unwrap();
    assert_eq!(read_all(&mut r), b"abc");
    assert_eq!(read_all(&mut r), b"");
}

#[test]
fn out_of_order_data_waits_for_the_gap() {
    let mut r = server();
    r.receive_frame(CryptoLevel::Initial, v(3), Bytes::from_static(b"def"))
        .unwrap();
    assert_eq!(read_all(&mut r), b"");
    r.receive_frame(CryptoLevel::Initial, v(0), Bytes::from_static(b"abc"))
        .unwrap();
    assert_eq!(read_all(&mut r), b"abcdef");
}

#[test]
fn open_frame_past_capacity_exceeds_buffer() {
    let mut r = server();
    let level = CryptoLevel::Handshake;
    // Capacity is 4096 past the read position, 0.
    r.receive_frame(level, v(0), Bytes::from(vec![0; 4096]))
        .unwrap();
    assert_eq!(
        r.receive_frame(level, v(4095), Bytes::from_static(b"ab")),
        Err(CryptoFrameError::BufferExceeded { level })
    );
    assert_eq!(
        r.receive_frame(level, v(VarInt::MAX.get()), Bytes::from_static(b"a")),
        Err(CryptoFrameError::BufferExceeded { level })
    );
}

#[test]
fn capacity_window_moves_with_the_read_position() {
    let mut r = server();
    r.move_input_to(CryptoLevel::Handshake).unwrap();
    let level = CryptoLevel::Handshake;
    r.receive_frame(level, v(0), Bytes::from(vec![0; 4096]))
        .unwrap();
    assert!(
        r.receive_frame(level, v(4096), Bytes::from_static(b"x"))
            .is_err()
    );
    assert_eq!(read_all(&mut r).len(), 4096);
    r.receive_frame(level, v(4096), Bytes::from_static(b"x"))
        .unwrap();
}

#[test]
fn left_level_ignores_retransmission_and_rejects_beyond() {
    let mut r = server();
    let level = CryptoLevel::Initial;
    r.receive_frame(level, v(0), Bytes::from_static(b"abcdef"))
        .unwrap();
    assert_eq!(read_all(&mut r), b"abcdef");
    r.move_input_to(CryptoLevel::Handshake).unwrap();
    assert_eq!(r.reading(), CryptoLevel::Handshake);
    r.receive_frame(level, v(0), Bytes::from_static(b"abc"))
        .unwrap();
    r.receive_frame(level, v(2), Bytes::from_static(b"cdef"))
        .unwrap();
    r.receive_frame(level, v(6), Bytes::new()).unwrap();
    assert_eq!(
        r.receive_frame(level, v(4), Bytes::from_static(b"efg")),
        Err(CryptoFrameError::BeyondReceivedEnd { level })
    );
    assert_eq!(
        r.receive_frame(level, v(7), Bytes::new()),
        Err(CryptoFrameError::BeyondReceivedEnd { level })
    );
}

#[test]
fn refused_level_errors_on_data_and_ignores_empty() {
    let mut r = server();
    r.receive_frame(CryptoLevel::OneRtt, v(0), Bytes::new())
        .unwrap();
    assert_eq!(
        r.receive_frame(CryptoLevel::OneRtt, v(0), Bytes::from_static(b"x")),
        Err(CryptoFrameError::Refused)
    );
}

#[test]
fn later_level_data_waits_until_the_engine_moves() {
    let mut r = client();
    r.receive_frame(CryptoLevel::Handshake, v(0), Bytes::from_static(b"hs"))
        .unwrap();
    assert_eq!(read_all(&mut r), b"");
    r.move_input_to(CryptoLevel::Handshake).unwrap();
    assert_eq!(read_all(&mut r), b"hs");
}

#[test]
fn move_with_unread_bytes_fails_and_changes_nothing() {
    let mut r = server();
    r.receive_frame(CryptoLevel::Initial, v(0), Bytes::from_static(b"abc"))
        .unwrap();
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
    r.receive_frame(CryptoLevel::Initial, v(5), Bytes::from_static(b"zz"))
        .unwrap();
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
    r.receive_frame(CryptoLevel::Handshake, v(0), Bytes::from_static(b"x"))
        .unwrap();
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
    r.receive_frame(level, v(0), Bytes::from_static(b"abc"))
        .unwrap();
    r.receive_frame(level, v(6), Bytes::from_static(b"gh"))
        .unwrap();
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
    r.receive_frame(level, v(3), Bytes::from_static(b"def"))
        .unwrap();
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
    buffer.receive(v(5000), numbered(5000, 4000));
    assert_eq!(buffer.received_end(), v(9000));
    assert!(buffer.read_chunk(VarInt::MAX).is_none());
    buffer.receive(v(0), numbered(0, 5000));
    // A repeat with other bytes changes nothing.
    buffer.receive(v(100), Bytes::from(vec![0xee; 200]));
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
    r.receive_frame(level, v(3), Bytes::from_static(b"def"))
        .unwrap();
    let mut out = Vec::new();
    assert_eq!(r.read_into(&mut out), 0);
    r.receive_frame(level, v(0), Bytes::from_static(b"abc"))
        .unwrap();
    assert_eq!(r.read_into(&mut out), 6);
    assert_eq!(out, b"abcdef");
}

/// The capacity window past the read position straddles a page boundary.
#[test]
fn paged_receiver_window_across_pages() {
    let mut r = paged_server();
    r.move_input_to(CryptoLevel::Handshake).unwrap();
    let level = CryptoLevel::Handshake;
    r.receive_frame(level, v(0), numbered(0, 1000)).unwrap();
    let mut out = Vec::new();
    assert_eq!(r.read_into(&mut out), 1000);
    // [1000, 5096) is the window: it spans two pages.
    r.receive_frame(level, v(4000), numbered(4000, 1096))
        .unwrap();
    assert_eq!(
        r.receive_frame(level, v(5000), numbered(5000, 97)),
        Err(CryptoFrameError::BufferExceeded { level })
    );
    r.receive_frame(level, v(1000), numbered(1000, 3000))
        .unwrap();
    assert_eq!(r.read_into(&mut out), 4096);
    assert_eq!(out, numbered(0, 5096));
}

#[test]
fn paged_receiver_refuses_to_leave_unread_bytes() {
    let mut r = paged_server();
    r.receive_frame(CryptoLevel::Initial, v(10), Bytes::from_static(b"x"))
        .unwrap();
    assert_eq!(
        r.move_input_to(CryptoLevel::Handshake),
        Err(CryptoLevelMoveError::UnreadBytes {
            level: CryptoLevel::Initial
        })
    );
}
