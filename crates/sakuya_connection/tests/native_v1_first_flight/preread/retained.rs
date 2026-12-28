//! What the reading retains of a first flight is bounded.

use super::*;
use sakuya_connection::{
    error::ConnectionErrorOf,
    v1::{first_flight::DEFAULT_MAX_RETAINED_BYTES, input::LogicalPathDatagramReceiver as _},
};

/// Polls one reading that takes the ordered bytes into `read` until it has
/// `wanted` of them.
fn poll_reading(
    outer: &Outer,
    state: &mut FirstFlightReadState<ServerChoices>,
    receiver: &mut <ServerChoices as sakuya_connection::v1::MakerChoices>::Receiver,
    read: &mut Vec<u8>,
    wanted: usize,
) -> Poll<Result<(), ReadFirstFlightError<ConnectionErrorOf<Parts>>>> {
    outer.poll(&mut pin!(read_initial_with_for::<
        ServerChoices,
        Parts,
        _,
        _,
        _,
        _,
        _,
    >(
        state,
        V1,
        [],
        receiver,
        |mut input, cx| {
            while read.len() < wanted {
                let mut chunk = [0; 64];
                let Poll::Ready(n) = input.poll_read(cx, &mut &mut chunk[..]) else {
                    return Poll::Pending;
                };
                read.extend_from_slice(&chunk[..n]);
            }
            Poll::Ready(())
        },
    )))
}

fn ping(number: u32, keys: &PacketKeys) -> Bytes {
    padded_initial(number, &[0x01], &keys.client_initial)
}

#[test]
fn a_client_that_never_completes_its_client_hello_stops_the_reading() {
    let keys = PacketKeys::new();
    let source = link();
    let outer = Outer::new();
    for keep_layout in [false, true] {
        let (routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
        let mut state = state();
        if keep_layout {
            state.keep_layout();
        }
        let stopped = (0..400).find(|&number| {
            routing.deliver(ping(number, &keys), &source);
            match poll_reading(&outer, &mut state, &mut receiver, &mut Vec::new(), 1) {
                Poll::Pending => false,
                Poll::Ready(Err(ReadFirstFlightError::RetainedBytesExceeded {
                    retained_bytes,
                    max_retained_bytes,
                })) => {
                    assert_eq!(max_retained_bytes, DEFAULT_MAX_RETAINED_BYTES);
                    // One datagram passes the limit, and no other is read.
                    assert!(retained_bytes > max_retained_bytes);
                    assert!(retained_bytes < max_retained_bytes + 2 * MIN_DATAGRAM_SIZE);
                    true
                }
                Poll::Ready(result) => panic!("unexpected end: {result:?}"),
            }
        });
        let stopped = stopped.expect("the reading never stops");
        // The plaintext of each packet is kept for the events.
        assert!((180..=218).contains(&stopped), "{stopped}");
    }
}

#[test]
fn a_reading_stopped_at_the_limit_goes_on_once_it_is_raised() {
    let keys = PacketKeys::new();
    let source = link();
    let outer = Outer::new();
    let hello = client_hello();
    let (routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
    let mut state = state();
    state.keep_layout();
    state.set_max_retained_bytes(MIN_DATAGRAM_SIZE);
    let mut read = Vec::new();
    let packet = |number, offset, bytes: &[u8]| {
        padded_initial(number, &crypto(offset, bytes), &keys.client_initial)
    };
    routing.deliver(packet(0, 0, &hello[..20]), &source);
    let rest = packet(1, 20, &hello[20..]);
    for _ in 0..2 {
        // Repeating the call without raising the limit takes nothing more.
        let result = poll_reading(&outer, &mut state, &mut receiver, &mut read, hello.len());
        assert!(matches!(
            result,
            Poll::Ready(Err(ReadFirstFlightError::RetainedBytesExceeded { .. }))
        ));
        assert_eq!(read, &hello[..20]);
        if receiver.lock().is_empty() {
            routing.deliver(rest.clone(), &source);
        }
    }
    assert_eq!(receiver.lock().front().unwrap().bytes(), rest.as_ref());

    // The message completes with a datagram that passes the limit again:
    // nothing more is needed, so the reading ends well.
    state.set_max_retained_bytes(2 * MIN_DATAGRAM_SIZE);
    let result = poll_reading(&outer, &mut state, &mut receiver, &mut read, hello.len());
    assert!(matches!(result, Poll::Ready(Ok(()))), "{result:?}");
    assert_eq!(read, hello);
    assert_eq!(state.layout().unwrap().datagrams().len(), 2);
}

#[test]
fn empty_crypto_frames_count_as_the_ranges_they_leave() {
    let keys = PacketKeys::new();
    let source = link();
    let outer = Outer::new();
    let (routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
    let mut state = state();
    state.keep_layout();
    let frames = crypto(0, &[]).repeat(380);
    let mut number = 0;
    let retained = loop {
        assert!(number < 400, "the reading never stops");
        let packet = padded_initial(number, &frames, &keys.client_initial);
        assert_eq!(packet.len(), MIN_DATAGRAM_SIZE);
        routing.deliver(packet, &source);
        number += 1;
        match poll_reading(&outer, &mut state, &mut receiver, &mut Vec::new(), 1) {
            Poll::Pending => {}
            Poll::Ready(Err(ReadFirstFlightError::RetainedBytesExceeded {
                retained_bytes,
                ..
            })) => break retained_bytes,
            Poll::Ready(result) => panic!("unexpected end: {result:?}"),
        }
    };
    let ranges: usize = state
        .layout()
        .unwrap()
        .datagrams()
        .iter()
        .flat_map(|datagram| datagram.packets())
        .map(|packet| match packet {
            PacketLayout::Initial(initial) => initial.crypto().len(),
            PacketLayout::ZeroRtt(_) => 0,
        })
        .sum();
    assert_eq!(ranges, 380 * number as usize);
    // The ranges alone are most of what is retained, and all of it stays
    // within a packet's worth of the limit.
    let ranges = ranges * size_of::<core::ops::Range<u64>>();
    assert!(ranges > DEFAULT_MAX_RETAINED_BYTES / 2, "{ranges}");
    assert!(ranges < retained, "{ranges} of {retained}");
    assert!(retained < DEFAULT_MAX_RETAINED_BYTES + 8 * MIN_DATAGRAM_SIZE);
}

mod without_events {
    use super::*;
    use crate::common::{self, TestClock, TestLink, TestReceiver};
    use sakuya_connection::{clock::ConnectionChoices, v1};
    include!("../../common/choices.rs");
    choices!(
        Quiet,
        <ServerChoices as v1::common_choices::V1Choices>::Side,
        v1::events::NoEvents
    );

    #[test]
    fn compatible_set_packets_need_no_retention_budget() {
        let keys = PacketKeys::new();
        let link = crate::fixtures::compatible_link();
        let (_, mut receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
        let mut state = FirstFlightReadState::<Quiet>::new(
            &AwsLcBackend,
            &cid(&CLIENT_DCID),
            &server_capacities(),
            MaxAckRanges::DEFAULT,
            0,
            0,
        );
        state.set_max_retained_bytes(0);
        let input = (0..4).map(|number| arrived(ping(number, &keys), &link));
        let result = Outer::new().poll(&mut pin!(read_initial_with_for::<
            Quiet,
            Parts,
            _,
            _,
            _,
            _,
            (),
        >(
            &mut state,
            V1,
            input,
            &mut receiver,
            |_, _| Poll::Pending
        )));
        assert!(result.is_pending(), "{result:?}");
        assert_eq!(state.received_bytes(), 4 * MIN_DATAGRAM_SIZE);
        assert!(state.layout().is_none());
    }

    #[test]
    fn a_reader_panic_leaves_no_consumed_crypto_to_charge_at_the_fork() {
        use std::{
            panic::{AssertUnwindSafe, catch_unwind, panic_any},
            sync::Arc,
            task::{Context, Waker},
        };

        struct ReaderPanic;
        let keys = &PacketKeys::new().client_initial;
        let link = crate::fixtures::compatible_link();
        let (_, mut receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
        let mut state = FirstFlightReadState::<Quiet>::new(
            &AwsLcBackend,
            &cid(&CLIENT_DCID),
            &server_capacities(),
            MaxAckRanges::DEFAULT,
            0,
            0,
        );
        state.set_max_retained_bytes(0);
        let outer = Outer::new();
        let prefix = padded_initial(0, &crypto(0, b"abcd"), keys);
        let counter = Arc::new(common::Counter::default());
        let panic = catch_unwind(AssertUnwindSafe(|| {
            let mut reading = pin!(read_initial_with_for::<Quiet, Parts, _, _, _, _, ()>(
                &mut state,
                V1,
                [arrived(prefix, &link)],
                &mut receiver,
                |mut input, cx| {
                    let mut bytes = Vec::new();
                    assert_eq!(input.poll_read(cx, &mut bytes), Poll::Ready(4));
                    assert_eq!(bytes, b"abcd");
                    let waker = Waker::from(Arc::clone(&counter));
                    let mut waiting = Context::from_waker(&waker);
                    assert!(input.poll_read(&mut waiting, &mut bytes).is_pending());
                    panic_any(ReaderPanic)
                },
            ));
            outer.poll(&mut reading)
        }))
        .expect_err("the reader panics after consuming the prefix");
        assert!(panic.is::<ReaderPanic>());
        assert_eq!(Arc::strong_count(&counter), 1, "reader retained its waker");

        let mut resume = |packet| {
            outer.poll(&mut pin!(read_initial_with_for::<
                Quiet,
                Parts,
                _,
                _,
                _,
                _,
                (),
            >(
                &mut state,
                V1,
                [arrived(packet, &link)],
                &mut receiver,
                |_, _| Poll::Pending,
            )))
        };
        // With a zero budget, even one unread byte or range would stop the read.
        let result = resume(crate::packets::clear_ping(1, keys));
        assert!(result.is_pending(), "{result:?}");
        // Prove that the clear PING actually forked the history. Only the
        // new byte and its one range should be charged.
        let result = resume(padded_initial(2, &crypto(4, b"e"), keys));
        assert!(
            matches!(
                result,
                Poll::Ready(Err(ReadFirstFlightError::RetainedBytesExceeded {
                    retained_bytes: 33,
                    max_retained_bytes: 0,
                }))
            ),
            "{result:?}"
        );
        assert!(state.layout().is_none());
    }

    #[test]
    fn only_authenticated_clear_initial_forks_the_retained_crypto() {
        let keys = PacketKeys::new();
        let link = crate::fixtures::compatible_link();
        for valid in [false, true] {
            let (_, mut receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
            let mut state = FirstFlightReadState::<Quiet>::new(
                &AwsLcBackend,
                &cid(&CLIENT_DCID),
                &server_capacities(),
                MaxAckRanges::DEFAULT,
                0,
                0,
            );
            state.set_max_retained_bytes(0);
            let mut clear = crate::packets::clear_ping(0, &keys.client_initial).to_vec();
            if !valid {
                *clear.last_mut().unwrap() ^= 1;
            }
            let set = padded_initial(
                1,
                &crate::packets::crypto(10, b"tail"),
                &keys.client_initial,
            );
            let input = [arrived(clear.into(), &link), arrived(set, &link)];
            let result = Outer::new().poll(&mut pin!(read_initial_with_for::<
                Quiet,
                Parts,
                _,
                _,
                _,
                _,
                (),
            >(
                &mut state,
                V1,
                input,
                &mut receiver,
                |_, _| Poll::Pending
            )));
            if valid {
                assert!(
                    matches!(
                        result,
                        Poll::Ready(Err(ReadFirstFlightError::RetainedBytesExceeded {
                            retained_bytes: 36,
                            ..
                        }))
                    ),
                    "{result:?}"
                );
            } else {
                assert!(result.is_pending(), "{result:?}");
            }
        }
    }

    #[test]
    fn sparse_strict_ranges_exceed_the_contiguous_budget() {
        let keys = PacketKeys::new();
        let link = crate::fixtures::compatible_link();
        for stride in [1, 2] {
            let (_, mut receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
            let mut state = FirstFlightReadState::<Quiet>::new(
                &AwsLcBackend,
                &cid(&CLIENT_DCID),
                &server_capacities(),
                MaxAckRanges::DEFAULT,
                0,
                0,
            );
            state.set_max_retained_bytes(16 + 32);
            let frames: Vec<_> = (1..=16).flat_map(|n| crypto(n * stride, b"x")).collect();
            let clear = crate::packets::clear_ping(0, &keys.client_initial);
            let set = padded_initial(1, &frames, &keys.client_initial);
            let input = [arrived(clear, &link), arrived(set, &link)];
            let result = Outer::new().poll(&mut pin!(read_initial_with_for::<
                Quiet,
                Parts,
                _,
                _,
                _,
                _,
                (),
            >(
                &mut state,
                V1,
                input,
                &mut receiver,
                |_, _| Poll::Pending
            )));
            if stride == 1 {
                assert!(result.is_pending(), "{result:?}");
            } else {
                assert!(
                    matches!(
                        result,
                        Poll::Ready(Err(ReadFirstFlightError::RetainedBytesExceeded {
                            retained_bytes: 528,
                            max_retained_bytes: 48,
                        }))
                    ),
                    "{result:?}"
                );
            }
        }
    }
}
