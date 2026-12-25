//! Writing into storage the set lends: nothing is locked while it is filled,
//! and what is not kept is given back.

use nitori_call::{Constructed, drive};
use nitori_io::{LentBuffer, LentOutcome, LentSegment, ReadHostExt as _, calls::CopyIntoLent};

use sakuya_stream_v1::send::SendEndState;

use super::{wakes::every_lock_is_free, *};

/// The first writer of a stream, its parts shared.
type SharedWriter = <Writer as IntoShared<SyncShare>>::Shared;

fn open_shared(layer: &Layer) -> SharedWriter {
    IntoShared::<SyncShare>::into_shared(open_writer(layer))
}

/// Has `fill` fill storage lent for `wanted` bytes through `writer`, with its
/// own options.
fn poll_lent<T, A>(
    writer: &mut SharedWriter,
    wanted: usize,
    waker: &Waker,
    fill: impl for<'l> FnOnce(&mut LentBuffer<&'l mut BytesMut>) -> Result<T, A>,
) -> Poll<LentOutcome<(), T, A>> {
    let options = *writer.send_options_mut();
    writer
        .poll_write_lent_with(
            &mut Context::from_waker(waker),
            NonZeroUsize::new(wanted).expect("wanted"),
            options.parameters(),
            options.destination(),
            fill,
        )
        .map(|result| result.expect("the write goes on"))
}

/// Writes `count` bytes through `writer`.
fn poll_write(writer: &mut SharedWriter, count: usize, waker: &Waker) -> Poll<usize> {
    let options = *writer.send_options_mut();
    let mut input = Bytes::from(vec![2; count]);
    writer
        .poll_write_with(
            &mut Context::from_waker(waker),
            &mut input,
            options.parameters(),
            options.destination(),
        )
        .map(|result| result.expect("the write goes on").new_bytes.get() as usize)
}

/// Puts `count` bytes and is content.
fn put(count: usize) -> impl for<'l> FnOnce(&mut LentBuffer<&'l mut BytesMut>) -> Result<(), ()> {
    move |lent| {
        lent.buffer().put_bytes(7, count);
        Ok(())
    }
}

fn kept<T, A>(count: usize, value: T) -> Poll<LentOutcome<(), T, A>> {
    let count = NonZeroUsize::new(count).expect("kept");
    Poll::Ready(LentOutcome::Kept(LentSegment {
        count,
        report: (),
        value,
    }))
}

/// What the peer sent on one stream is read into the storage another lent:
/// no lock of the set is held meanwhile.
#[test]
fn a_fill_reads_another_stream_of_the_connection() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    lent(&mut set)
        .on_stream_frame(&mut publish, EncryptionLevel::OneRtt, fin_frame(1, 0, 5))
        .expect("taken");
    let (_, mut reader) = now(layer.accept_bi()).expect("stream 1");
    let mut writer = open_shared(&layer);
    let outcome = poll_lent(&mut writer, 64, Waker::noop(), |lent| {
        assert!(every_lock_is_free(&layer.shared));
        let segment = now(reader.read_unpin(lent.buffer())).map_err(drop)?;
        Ok::<_, ()>(segment.expect("data").count.get())
    });
    assert_eq!(outcome, kept(5, 5));
    let end = writer.share.part.lock();
    let buffer = &end.sender.composition().buffer;
    assert_eq!(
        buffer.retained().collect::<Vec<_>>(),
        [(v(0), [7; 5].as_slice())]
    );
}

/// The writer is a `WriteLent` sink of nitori_io, with its own options.
#[test]
fn nitori_io_copies_into_the_storage_of_a_writer() {
    let (_set, layer, _intake, _publish) = client(10_000, 10_000);
    let mut writer = open_writer(&layer);
    let data: Vec<u8> = (0..5000_u32).map(|at| at as u8).collect();
    let mut source = data.as_slice();
    let chunk = NonZeroUsize::new(700).expect("a chunk");
    let copy = drive(
        (
            Constructed::new(Pin::new(&mut source)),
            Constructed::new(Pin::new(&mut writer)),
        ),
        CopyIntoLent::new(chunk),
    );
    let total = now(copy).expect("copied");
    assert_eq!(total.count, 5000);
    let end = writer.share.part.lock();
    let buffer = &end.sender.composition().buffer;
    let written: Vec<u8> = buffer
        .retained()
        .flat_map(|(_, bytes)| bytes.to_vec())
        .collect();
    assert_eq!(written, data);
}

/// Without room it waits as a write does, and does not fill.
#[test]
fn a_loan_waits_for_the_peers_limits() {
    for (stream, connection) in [(10, 1000), (1000, 10)] {
        let (mut set, layer, _intake, mut publish) = client(stream, connection);
        let mut writer = open_shared(&layer);
        assert_eq!(
            poll_lent(&mut writer, 64, Waker::noop(), put(10)),
            kept(10, ())
        );
        let (wakes, waker) = counting();
        let polled = poll_lent(&mut writer, 64, &waker, |_| -> Result<(), ()> {
            panic!("nothing is lent")
        });
        assert!(polled.is_pending());
        if stream == 10 {
            lent(&mut set)
                .on_max_stream_data(&mut publish, max_stream_data(0, 30))
                .expect("raised");
        } else {
            lent(&mut set)
                .on_max_data(&mut publish, max_data(30))
                .expect("raised");
        }
        assert_eq!(wakes.count(), 1);
        assert_eq!(poll_lent(&mut writer, 64, &waker, put(20)), kept(20, ()));
    }
}

/// A loan takes all the connection's credit, or all the stream's; a write of
/// the same or another stream waits, and is woken once the loan is given back
/// with room left, whether the fill puts less, gives up or panics.
#[test]
fn what_a_loan_leaves_wakes_who_waits_for_it() {
    enum Fill {
        PutsLess,
        GivesUp,
        Panics,
    }
    for (stream, connection) in [(10, 1000), (1000, 10)] {
        for fill in [Fill::PutsLess, Fill::GivesUp, Fill::Panics] {
            let (_set, layer, _intake, _publish) = client(stream, connection);
            let mut writer = open_shared(&layer);
            let mut other = if stream == 10 {
                writer.clone()
            } else {
                open_shared(&layer)
            };
            let (wakes, waker) = counting();
            let filled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                poll_lent(&mut writer, 64, Waker::noop(), |lent| {
                    assert_eq!(lent.granted().get(), 10);
                    assert!(poll_write(&mut other, 4, &waker).is_pending());
                    lent.buffer().put_bytes(1, 6);
                    match fill {
                        Fill::PutsLess => Ok(()),
                        Fill::GivesUp => Err("gives up"),
                        Fill::Panics => panic!("the fill panics"),
                    }
                })
            }));
            match fill {
                Fill::PutsLess => assert_eq!(filled.expect("filled"), kept(6, ())),
                Fill::GivesUp => assert_eq!(
                    filled.expect("filled"),
                    Poll::Ready(LentOutcome::GaveUp("gives up"))
                ),
                Fill::Panics => drop(filled.expect_err("the fill panicked")),
            }
            assert!(wakes.count() > 0);
            assert_eq!(poll_write(&mut other, 4, &waker), Poll::Ready(4));
        }
    }
}

/// A fill gets one block, though the loan has the rest of another with it, and
/// one that puts more than it was offered keeps nothing.
#[test]
fn a_fill_past_the_block_it_was_offered_keeps_nothing() {
    for (count, expected, reserved) in [
        (2048, kept(2048, ()), 924 + 2048),
        (2100, Poll::Ready(LentOutcome::NotKept(())), 924),
    ] {
        let (_set, layer, _intake, _publish) = client(5000, 5000);
        let mut writer = open_shared(&layer);
        // leaves little of the first block
        let first = poll_lent(&mut writer, 5000, Waker::noop(), put(924));
        assert_eq!(first, kept(924, ()));
        let outcome = poll_lent(&mut writer, 2148, Waker::noop(), |lent| {
            assert_eq!(lent.granted().get(), 2048);
            lent.buffer().set_limit(usize::MAX);
            put(count)(lent)
        });
        assert_eq!(outcome, expected);
        assert_eq!(layer.shared.connection_send.reserved(), v(reserved));
    }
}

/// Whatever ends the stream while the storage is filled comes first: nothing
/// is kept, and the next write tells why.
#[test]
fn a_stream_that_ends_while_it_is_filled_keeps_nothing() {
    let ends: [fn(&mut Set, &mut SharedWriter); 2] = [
        |_, writer| {
            let code = ApplicationErrorCode::new(v(1));
            writer.reset(code).expect("open");
        },
        |set, _| lent(set).driver_panicked(idle_end()),
    ];
    for end in ends {
        let (mut set, layer, _intake, _publish) = client(100, 1000);
        let mut writer = open_shared(&layer);
        let mut other = writer.clone();
        assert_eq!(poll_write(&mut other, 3, Waker::noop()), Poll::Ready(3));
        let outcome = poll_lent(&mut writer, 10, Waker::noop(), |lent| {
            lent.buffer().put_bytes(1, 10);
            end(&mut set, &mut other);
            Ok::<_, ()>("value")
        });
        assert_eq!(outcome, Poll::Ready(LentOutcome::NotKept("value")));
        assert_eq!(writer.share.part.lock().sender.written_end(), v(3));
        let options = *writer.send_options_mut();
        let next = writer.poll_write_lent_with(
            &mut Context::from_waker(Waker::noop()),
            NonZeroUsize::MIN,
            options.parameters(),
            options.destination(),
            |_| -> Result<(), ()> { panic!("nothing is lent") },
        );
        assert!(matches!(next, Poll::Ready(Err(_))));
    }
}

/// A stream closed while storage of it is filled takes what was put there,
/// and ends after it. Who waits for the room the loan holds is told of the
/// close at once.
#[test]
fn a_stream_closed_while_it_is_filled_ends_after_the_write() {
    let (_set, layer, intake, _publish) = client(10, 1000);
    let mut writer = open_shared(&layer);
    let mut other = writer.clone();
    let (wakes, waker) = counting();
    let outcome = poll_lent(&mut writer, 10, Waker::noop(), |lent| {
        assert!(poll_write(&mut other, 1, &waker).is_pending());
        other.close().expect("open");
        assert_eq!(wakes.count(), 1);
        let end = other.share.part.lock().sender.end_state();
        assert_eq!(end, SendEndState::Open);
        intake.published();
        lent.buffer().put_bytes(1, 4);
        Ok::<_, ()>(())
    });
    assert_eq!(outcome, kept(4, ()));
    let end = writer.share.part.lock().sender.end_state();
    assert_eq!(end.final_size(), Some(v(4)));
    assert!(!intake.published().is_empty(), "the data and FIN are due");
    let mut input = Bytes::from_static(b"x");
    let next = writer.poll_write_with(
        &mut Context::from_waker(Waker::noop()),
        &mut input,
        &Urgency::default(),
        &AnyActiveLinkPath,
    );
    assert!(matches!(next, Poll::Ready(Err(WriteError::Closed))));
}

/// Writes of one byte that wait together take the overhead of one piece of
/// the send buffer limit, not one each; one that is given up takes nothing.
#[test]
fn small_loans_count_as_one_piece() {
    let (set, layer, _intake, _publish) = client_with_budget(10_000, 10_000, fixed(10_000));
    let budget = &set.shared.send_buffer_budget;
    let mut writer = open_shared(&layer);
    for _ in 0..500 {
        assert_eq!(
            poll_lent(&mut writer, 64, Waker::noop(), put(1)),
            kept(1, ())
        );
    }
    let used = 500 + SharedSendBufferBudget::PIECE_OVERHEAD;
    assert_eq!(budget.used(), used);
    let gave_up = poll_lent(&mut writer, 64, Waker::noop(), |_| {
        let overhead = SharedSendBufferBudget::PIECE_OVERHEAD;
        assert_eq!(
            budget.used(),
            used + 64 + overhead,
            "the loan holds its own"
        );
        Err::<(), _>(())
    });
    assert_eq!(gave_up, Poll::Ready(LentOutcome::GaveUp(())));
    assert_eq!(budget.used(), used);
}

/// What a loan may take at most is not data that waits: a copy whose data
/// fits does not have the peer told that the stream is blocked.
#[test]
fn a_loan_for_more_than_the_room_left_is_not_blocked() {
    let (_set, layer, intake, _publish) = client(1000, 10_000);
    let mut writer = open_writer(&layer);
    intake.published();
    let data = [1_u8; 10];
    let mut source = data.as_slice();
    let copy = drive(
        (
            Constructed::new(Pin::new(&mut source)),
            Constructed::new(Pin::new(&mut writer)),
        ),
        CopyIntoLent::new(NonZeroUsize::new(1000).expect("a chunk")),
    );
    now(copy).expect("copied");
    let blocked = || writer.share.part.lock().sender.stream_data_blocked_limit();
    assert_eq!(blocked(), None);
}

/// A write that waits because all the room is lent is not blocked by the
/// peer yet. Once the loan took the room, it is woken, and tells the peer.
#[test]
fn a_write_beside_a_loan_is_blocked_once_the_loan_took_the_room() {
    let (_set, layer, _intake, _publish) = client(20, 1000);
    let mut writer = open_shared(&layer);
    let mut other = writer.clone();
    let blocked = |writer: &SharedWriter| {
        let end = writer.share.part.lock();
        end.sender.stream_data_blocked_limit()
    };
    let (wakes, waker) = counting();
    let outcome = poll_lent(&mut writer, 20, Waker::noop(), |lent| {
        assert!(poll_write(&mut other, 4, &waker).is_pending());
        assert_eq!(blocked(&other), None);
        lent.buffer().put_bytes(1, 20);
        Ok::<_, ()>(())
    });
    assert_eq!(outcome, kept(20, ()));
    assert_eq!(wakes.count(), 1);
    assert!(poll_write(&mut other, 4, &waker).is_pending());
    assert_eq!(blocked(&other), Some(v(20)));
}
