use std::{
    future::Future as _,
    num::NonZeroUsize,
    pin::pin,
    sync::Arc,
    task::{Context, Poll, Waker},
};

use bytes::Bytes;
use nitori_io::{ReadChunkHostExt as _, WriteHostExt as _, calls::WriteAllHostExt as _};
use nitori_sync::{IntoShared, LocalShare};
use sakuya_connection::prelude::*;
use sakuya_connection::v1::{
    application_handles::established_layer::TryOpenStreamError, events::EventInitiator,
};
use sakuya_stream_v1::{receive::read::ReadError, send::write::WriteError};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::{application_error::ApplicationErrorCode, role::Role};

use super::stream_io::{exchange_measurement, read_now, read_what_comes};
use super::{
    common,
    fixtures::{poll_now, ready},
    loopback::{Options, handshake},
    open_waiters::CountingWake,
};

exchange_measurement!(measure_exchanges_on_the_default_stream_set);

#[test]
fn a_client_and_a_server_exchange_a_request_and_its_answer_on_a_stream() {
    let mut client_stream = None;
    let mut server_layer = None;
    let mut server_stream = None;
    let (mut request, mut answer) = (Vec::new(), Vec::new());
    let mut answered = false;
    let mut done = false;
    handshake(Options::default(), |run| {
        if client_stream.is_none()
            && let Poll::Ready(layer) = poll_now(run.client_handle.established())
        {
            let layer = layer.expect("the client's handshake completed");
            let (mut writer, reader) = layer.try_open_bi().expect("the server grants streams");
            ready(writer.write_all_unpin(Bytes::from_static(b"ping"), ()))
                .expect("the request is written");
            writer.close().expect("the request ends");
            client_stream = Some((writer, reader));
        }
        if server_layer.is_none()
            && let Poll::Ready(layer) = run.server_established()
        {
            server_layer = Some(layer);
        }
        if server_stream.is_none()
            && let Some(layer) = &server_layer
            && let Poll::Ready(stream) = poll_now(layer.accept_bi())
        {
            server_stream = Some(stream.expect("the client's stream is accepted"));
        }
        if let Some((writer, reader)) = &mut server_stream
            && !answered
            && read_now!(reader, request)
        {
            assert_eq!(request, b"ping");
            ready(writer.write_all_unpin(Bytes::from_static(b"pong"), ()))
                .expect("the answer is written");
            writer.close().expect("the answer ends");
            answered = true;
        }
        if let Some((_, reader)) = &mut client_stream
            && !done
        {
            done = read_now!(reader, answer);
        }
        done
    });
    assert!(done, "the client read the answer's end within 3 s");
    assert_eq!(request, b"ping");
    assert_eq!(answer, b"pong");
}
/// The client's writer turns into one that can be shared and is cloned: dropping one of the two writers does not give the stream up,
/// and the server goes on waiting for more; dropping the last one does, and
/// the stream's termination policy resets it, which the server reads.
#[test]
fn a_stream_is_given_up_once_the_last_of_its_shared_writers_is_dropped() {
    let mut writers: Option<(Option<_>, Option<_>)> = None;
    let mut client_reader = None;
    let mut server_layer = None;
    let mut server_stream = None;
    let mut read = Vec::new();
    let mut step = 0;
    let mut waited = 0;
    let mut reset = false;
    handshake(Options::default(), |run| {
        if writers.is_none()
            && let Poll::Ready(Ok(layer)) = poll_now(run.client_handle.established())
        {
            let (mut writer, reader) = layer.try_open_bi().expect("a stream");
            client_reader = Some(reader);
            ready(writer.write_all_unpin(Bytes::from_static(b"ab"), ())).expect("written");
            let writer = IntoShared::<LocalShare>::into_shared(writer);
            let second = writer.clone();
            writers = Some((Some(writer), Some(second)));
        }
        if server_layer.is_none()
            && let Poll::Ready(layer) = run.server_established()
        {
            server_layer = Some(layer);
        }
        if server_stream.is_none()
            && let Some(layer) = &server_layer
            && let Poll::Ready(stream) = poll_now(layer.accept_bi())
        {
            server_stream = Some(stream.expect("the client's stream is accepted"));
        }
        let Some((_, reader)) = &mut server_stream else {
            return false;
        };
        let read_now = read_what_comes!(reader, read);
        let (first, second) = writers.as_mut().expect("opened before accepted");
        match step {
            0 if read == b"ab" => {
                drop(first.take());
                step = 1;
            }
            1 => {
                assert!(
                    matches!(read_now, Ok(false)),
                    "one writer is left: {read_now:?}"
                );
                waited += 1;
                if waited == 100 {
                    drop(second.take());
                    step = 2;
                }
            }
            2 => {
                if let Err(error) = read_now {
                    assert!(matches!(error, ReadError::Reset { .. }), "{error:?}");
                    reset = true;
                }
            }
            _ => {}
        }
        reset
    });
    assert!(reset, "the server read the reset within 3 s");
    assert_eq!(read, b"ab");
    drop(client_reader);
}

/// The server's reader turns into one shared on its thread, and is cloned: the client goes on writing while one of the two
/// readers is left, and both read the same stream; once the last one is
/// dropped, the server asks the client to stop, and the client's writes
/// fail.
#[test]
fn reading_is_given_up_once_the_last_of_the_shared_readers_is_dropped() {
    let mut client_writer = None;
    let mut client_reader = None;
    let mut server_layer = None;
    let mut server_writer = None;
    let mut readers: Option<(Option<_>, Option<_>)> = None;
    let mut read = Vec::new();
    let mut step = 0;
    let mut stopped = false;
    handshake(Options::default(), |run| {
        if client_writer.is_none()
            && let Poll::Ready(Ok(layer)) = poll_now(run.client_handle.established())
        {
            let (mut writer, reader) = layer.try_open_bi().expect("a stream");
            ready(writer.write_all_unpin(Bytes::from_static(b"a"), ())).expect("written");
            client_writer = Some(writer);
            client_reader = Some(reader);
        }
        if server_layer.is_none()
            && let Poll::Ready(layer) = run.server_established()
        {
            server_layer = Some(layer);
        }
        if readers.is_none()
            && let Some(layer) = &server_layer
            && let Poll::Ready(stream) = poll_now(layer.accept_bi())
        {
            let (writer, reader) = stream.expect("the client's stream is accepted");
            server_writer = Some(writer);
            let reader = IntoShared::<LocalShare>::into_shared(reader);
            let second = reader.clone();
            readers = Some((Some(reader), Some(second)));
        }
        let (Some(writer), Some((first, second))) = (&mut client_writer, &mut readers) else {
            return false;
        };
        match step {
            0 => {
                let reader = first.as_mut().expect("kept");
                read_what_comes!(reader, read).expect("the stream goes on");
                if read == b"a" {
                    drop(first.take());
                    ready(writer.write_all_unpin(Bytes::from_static(b"b"), ()))
                        .expect("one reader is left");
                    step = 1;
                }
            }
            1 => {
                let reader = second.as_mut().expect("kept");
                read_what_comes!(reader, read).expect("the stream goes on");
                if read == b"ab" {
                    drop(second.take());
                    step = 2;
                }
            }
            2 => {
                if let Poll::Ready(Err(error)) =
                    poll_now(writer.write_all_unpin(Bytes::from_static(b"c"), ()))
                {
                    assert!(
                        !matches!(
                            error,
                            nitori_io::calls::WriteAllError::Receiver {
                                source: WriteError::LayerEnded { .. },
                                ..
                            }
                        ),
                        "the stream is stopped, not the layer: {error:?}"
                    );
                    stopped = true;
                }
            }
            _ => {}
        }
        stopped
    });
    assert!(stopped, "the client's writes failed within 3 s");
    assert_eq!(read, b"ab");
    drop((client_reader, server_writer));
}

/// Both parts of a stream are done — the client's request was
/// acknowledged and the client read the answer's end — while the client
/// still holds its writer and reader: the stream set keeps them for it, and
/// every operation gives the last result again, not the layer's end.
#[test]
fn a_done_stream_whose_handles_are_held_gives_its_last_results() {
    let mut client_stream = None;
    let mut server_layer = None;
    let mut server_stream = None;
    let (mut request, mut answer) = (Vec::new(), Vec::new());
    let mut answered = false;
    let mut done = false;
    let mut looked = false;
    handshake(Options::default(), |run| {
        if client_stream.is_none()
            && let Poll::Ready(Ok(layer)) = poll_now(run.client_handle.established())
        {
            let (mut writer, reader) = layer.try_open_bi().expect("the server grants streams");
            ready(writer.write_all_unpin(Bytes::from_static(b"ping"), ())).expect("written");
            writer.close().expect("the request ends");
            client_stream = Some((writer, reader));
        }
        if server_layer.is_none()
            && let Poll::Ready(layer) = run.server_established()
        {
            server_layer = Some(layer);
        }
        if server_stream.is_none()
            && let Some(layer) = &server_layer
            && let Poll::Ready(stream) = poll_now(layer.accept_bi())
        {
            server_stream = Some(stream.expect("the client's stream is accepted"));
        }
        if !answered
            && let Some((writer, reader)) = &mut server_stream
            && read_now!(reader, request)
        {
            ready(writer.write_all_unpin(Bytes::from_static(b"pong"), ())).expect("written");
            writer.close().expect("the answer ends");
            answered = true;
        }
        let Some((writer, reader)) = &mut client_stream else {
            return false;
        };
        if done {
            // the next millisecond: both parts are done and held
            let mut again = Vec::new();
            assert!(
                matches!(read_what_comes!(reader, again), Ok(true)),
                "the reader reads the end again"
            );
            assert!(again.is_empty());
            assert!(matches!(
                poll_now(writer.all_acknowledged()),
                Poll::Ready(Ok(()))
            ));
            let Poll::Ready(Err(error)) =
                poll_now(writer.write_all_unpin(Bytes::from_static(b"late"), ()))
            else {
                panic!("a write after the end fails");
            };
            assert!(
                !matches!(
                    error,
                    nitori_io::calls::WriteAllError::Receiver {
                        source: WriteError::LayerEnded { .. },
                        ..
                    }
                ),
                "the stream ended, not the layer: {error:?}"
            );
            looked = true;
            return true;
        }
        done = read_now!(reader, answer)
            && matches!(poll_now(writer.all_acknowledged()), Poll::Ready(Ok(())));
        false
    });
    assert!(
        looked,
        "the request was acknowledged and the answer read within 3 s"
    );
    assert_eq!(request, b"ping");
    assert_eq!(answer, b"pong");
}

/// The events of a stream on both sides: the client opens a bidirectional
/// stream, writes a request and ends it; the server reads it to its end.
/// Each side's parts leave idle, as this side's on the client and as the
/// peer's on the server; the client's sending part ends in "Data Recvd" once
/// the server acknowledged everything, the server's receiving part in "Data
/// Read"; the bytes the client's writer moved to its transport are those the
/// server's reader took from its own.
#[test]
fn both_sides_give_the_states_of_a_streams_parts_and_the_data_moved() {
    use common::events::{SharedRecorded, shared_recorded};
    use sakuya_connection::v1::events::{DataLocation, StreamStateChange};
    use sakuya_stream_v1::{receive::ReceiveStreamState, send::SendStreamState};

    let mut server_layer = None;
    let mut client_stream = None;
    let mut server_stream = None;
    let mut request = Vec::new();
    let mut read_end = false;
    let delivered = |recorded: &[SharedRecorded]| {
        recorded.iter().any(|event| {
            matches!(
                event,
                SharedRecorded::StreamState {
                    change: StreamStateChange::Sending {
                        new: Some(SendStreamState::DataRecvd),
                        ..
                    },
                    ..
                }
            )
        })
    };
    handshake(Options::default(), |run| {
        if client_stream.is_none()
            && let Poll::Ready(layer) = poll_now(run.client_handle.established())
        {
            let layer = layer.expect("the client's handshake completed");
            let (mut writer, reader) = layer.try_open_bi().expect("the server grants streams");
            ready(writer.write_all_unpin(Bytes::from_static(b"request"), ()))
                .expect("the request is written");
            writer.close().expect("the request ends");
            client_stream = Some((writer, reader));
        }
        if server_layer.is_none()
            && let Poll::Ready(layer) = run.server_established()
        {
            server_layer = Some(layer);
        }
        if server_stream.is_none()
            && let Some(layer) = &server_layer
            && let Poll::Ready(stream) = poll_now(layer.accept_bi())
        {
            server_stream = Some(stream.expect("the client's stream is accepted"));
        }
        if let Some((_, reader)) = &mut server_stream
            && !read_end
        {
            read_end = read_now!(reader, request);
        }
        read_end && delivered(&shared_recorded(Role::Client))
    });
    assert_eq!(request, b"request");

    let client = shared_recorded(Role::Client);
    let server = shared_recorded(Role::Server);
    let has = |recorded: &[SharedRecorded], change: StreamStateChange, trigger: EventInitiator| {
        recorded.iter().any(|event| {
            matches!(
                event,
                SharedRecorded::StreamState { change: c, trigger: t, .. }
                    if *c == change && *t == trigger
            )
        })
    };
    let made_sending = StreamStateChange::Sending {
        old: None,
        new: Some(SendStreamState::Ready),
    };
    let made_receiving = StreamStateChange::Receiving {
        old: None,
        new: Some(ReceiveStreamState::Recv),
    };
    assert!(
        has(&client, made_sending, EventInitiator::Local),
        "{client:?}"
    );
    assert!(
        has(&client, made_receiving, EventInitiator::Local),
        "{client:?}"
    );
    assert!(
        has(&server, made_sending, EventInitiator::Remote),
        "{server:?}"
    );
    assert!(
        has(&server, made_receiving, EventInitiator::Remote),
        "{server:?}"
    );
    assert!(delivered(&client), "{client:?}");
    assert!(
        server.iter().any(|event| matches!(
            event,
            SharedRecorded::StreamState {
                change: StreamStateChange::Receiving {
                    new: Some(ReceiveStreamState::DataRead),
                    ..
                },
                trigger: EventInitiator::Local,
                ..
            }
        )),
        "{server:?}"
    );
    let moved = |recorded: &[SharedRecorded], from: DataLocation, to: DataLocation| -> u64 {
        recorded
            .iter()
            .filter_map(|event| match event {
                SharedRecorded::StreamDataMoved(moved) if moved.from == from && moved.to == to => {
                    Some(moved.length)
                }
                _ => None,
            })
            .sum()
    };
    let length = b"request".len() as u64;
    assert_eq!(
        moved(&client, DataLocation::Application, DataLocation::Transport),
        length
    );
    assert_eq!(
        moved(&server, DataLocation::Transport, DataLocation::Application),
        length
    );
}

/// Over the tests' in-memory link, the server grants the client four
/// bidirectional streams, and the client opens ten, one after the other,
/// each with a request and its end, each answered with its end; the server
/// holds every writer and reader to the end. A stream the server read to
/// its end and whose answer the client acknowledged is reclaimed all the
/// same, and the server's MAX_STREAMS lets the client open the next
/// (RFC 9000 §4.6): without it, the fifth would wait for good.
#[test]
fn a_client_opens_more_streams_than_first_granted_as_the_server_reclaims_finished_ones() {
    const STREAMS: usize = 10;
    let mut server_layer = None;
    let mut client_stream = None;
    let mut server_streams = Vec::new();
    let mut finished = 0;
    handshake(Options::default(), |run| {
        let Poll::Ready(Ok(client)) = poll_now(run.client_handle.established()) else {
            return false;
        };
        if server_layer.is_none()
            && let Poll::Ready(layer) = run.server_established()
        {
            server_layer = Some(layer);
        }
        if client_stream.is_none() && finished < STREAMS {
            match client.try_open_bi() {
                Ok((mut writer, reader)) => {
                    ready(writer.write_all_unpin(Bytes::from_static(b"ping"), ()))
                        .expect("the request is written");
                    writer.close().expect("the request ends");
                    client_stream = Some((writer, reader, Vec::new()));
                }
                // the server has not granted more yet
                Err(TryOpenStreamError::AtLimit) => {}
                Err(error) => panic!("the client opens a stream: {error:?}"),
            }
        }
        if let Some(layer) = &server_layer {
            while let Poll::Ready(stream) = poll_now(layer.accept_bi()) {
                let (writer, reader) = stream.expect("the client's stream is accepted");
                server_streams.push((writer, reader, Vec::new(), false));
            }
        }
        for (writer, reader, request, answered) in &mut server_streams {
            if !*answered && read_now!(reader, *request) {
                assert_eq!(request, b"ping");
                ready(writer.write_all_unpin(Bytes::from_static(b"pong"), ()))
                    .expect("the answer is written");
                writer.close().expect("the answer ends");
                *answered = true;
            }
        }
        let answered = match &mut client_stream {
            Some((_, reader, answer)) => read_now!(reader, *answer),
            None => false,
        };
        if answered {
            let (_, _, answer) = client_stream.take().expect("a stream");
            assert_eq!(answer, b"pong");
            finished += 1;
        }
        finished == STREAMS
    });
    assert_eq!(
        finished, STREAMS,
        "the client finished every stream within 3 s"
    );
    assert_eq!(server_streams.len(), STREAMS);
}

/// The client lets the server send nothing on the connection, and stops each
/// of its streams once the server's answer waits: every answer hears of it
/// and leaves no waker with the connection, however many streams the client
/// ends this way without ever granting credit.
#[test]
fn answers_waiting_for_connection_credit_leave_no_waker_once_the_client_stops_them() {
    const STREAMS: usize = 10;
    let code = ApplicationErrorCode::new(VarInt::from_u32(7));
    let mut server_layer = None;
    let mut client_stream = None;
    let mut server_stream = None;
    let mut wakes: Vec<Arc<CountingWake>> = Vec::new();
    let mut stopped = 0;
    handshake(
        Options {
            client_max_data: Some(VarInt::ZERO),
            ..Options::default()
        },
        |run| {
            let Poll::Ready(Ok(client)) = poll_now(run.client_handle.established()) else {
                return false;
            };
            if server_layer.is_none()
                && let Poll::Ready(layer) = run.server_established()
            {
                server_layer = Some(layer);
            }
            if client_stream.is_none() && stopped < STREAMS {
                match client.try_open_bi() {
                    Ok((mut writer, reader)) => {
                        ready(writer.write_all_unpin(Bytes::from_static(b"ping"), ()))
                            .expect("the request is written");
                        writer.close().expect("the request ends");
                        client_stream = Some((writer, reader));
                    }
                    // the server has not granted more yet
                    Err(TryOpenStreamError::AtLimit) => {}
                    Err(error) => panic!("the client opens a stream: {error:?}"),
                }
            }
            if server_stream.is_none()
                && let Some(layer) = &server_layer
                && let Poll::Ready(stream) = poll_now(layer.accept_bi())
            {
                let (mut writer, reader) = stream.expect("the client's stream is accepted");
                let wake = Arc::<CountingWake>::default();
                let waker = Waker::from(Arc::clone(&wake));
                assert!(
                    pin!(writer.write_all_unpin(Bytes::from_static(b"pong"), ()))
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending(),
                    "the client granted nothing"
                );
                let (_, answer) = client_stream.as_mut().expect("the client opened it");
                answer.stop(code).expect("the answer has not ended");
                server_stream = Some((writer, reader));
                wakes.push(wake);
            }
            if let Some((writer, _)) = &mut server_stream
                && wakes.last().is_some_and(|wake| wake.count() > 0)
            {
                assert!(matches!(
                    poll_now(writer.write_all_unpin(Bytes::from_static(b"pong"), ())),
                    Poll::Ready(Err(_))
                ));
                server_stream = None;
                client_stream = None;
                stopped += 1;
            }
            stopped == STREAMS
        },
    );
    assert_eq!(stopped, STREAMS, "every answer heard of its end within 3 s");
    for (stream, wake) in wakes.iter().enumerate() {
        assert_eq!(
            Arc::strong_count(wake),
            1,
            "the waker of answer {stream} is still kept"
        );
    }
}

/// The client reads the second of two answers to its end before it looks at
/// the first. The first, which it leaves unread, takes more than half the
/// window of the connection, so what it reads of the second never makes up
/// half a window: the second goes on only as the server, blocked, is given
/// what was read so far.
#[test]
fn an_answer_goes_on_while_another_that_fills_most_of_the_window_is_unread() {
    const WINDOW: u32 = 1000;
    const ANSWERS: [usize; 2] = [600, 1500];
    let mut client_streams = Vec::new();
    let mut server_layer = None;
    let mut server_streams = Vec::new();
    let mut answers = [Vec::new(), Vec::new()];
    let mut done = false;
    handshake(
        Options {
            client_max_data: Some(VarInt::from_u32(WINDOW)),
            ..Options::default()
        },
        |run| {
            if client_streams.is_empty()
                && let Poll::Ready(layer) = poll_now(run.client_handle.established())
            {
                let layer = layer.expect("the client's handshake completed");
                for _ in ANSWERS {
                    let (mut writer, reader) =
                        layer.try_open_bi().expect("the server grants streams");
                    writer.close().expect("the request ends");
                    client_streams.push((writer, reader));
                }
            }
            if server_layer.is_none()
                && let Poll::Ready(layer) = run.server_established()
            {
                server_layer = Some(layer);
            }
            if let Some(layer) = &server_layer
                && let Some(len) = ANSWERS.get(server_streams.len())
                && let Poll::Ready(stream) = poll_now(layer.accept_bi())
            {
                let stream = stream.expect("the client's stream is accepted");
                server_streams.push((stream, Bytes::from(vec![7; *len])));
            }
            for ((writer, _), rest) in &mut server_streams {
                while !rest.is_empty()
                    && let Poll::Ready(written) = poll_now(writer.write_unpin(rest, &()))
                {
                    written.expect("the answer is written");
                    if rest.is_empty() {
                        writer.close().expect("the answer ends");
                    }
                }
            }
            if let [(_, first), (_, second)] = &mut client_streams[..] {
                done = read_now!(second, answers[1]) && read_now!(first, answers[0]);
            }
            done
        },
    );
    assert!(
        done,
        "the client read both answers within 3 s: {:?}",
        answers.each_ref().map(Vec::len)
    );
    assert_eq!(answers.map(|answer| answer.len()), ANSWERS);
}

/// Over the tests' in-memory link, the server answers with as much as the
/// client lets it send on the stream at once. Once the server has processed
/// a Handshake packet the client's address is validated (RFC 9000 §8.1), so
/// the anti-amplification limit no longer holds the answer to three times
/// what the client sends: it arrives well within the harness's 3 s.
#[test]
fn a_server_sends_past_the_anti_amplification_limit_once_the_handshake_validates_the_client() {
    const ANSWER: usize = 16_384;
    let mut client_stream = None;
    let mut server_layer = None;
    let mut server_stream = None;
    let (mut request, mut answer) = (Vec::new(), Vec::new());
    let mut answered = false;
    let mut done = false;
    handshake(Options::default(), |run| {
        if client_stream.is_none()
            && let Poll::Ready(layer) = poll_now(run.client_handle.established())
        {
            let layer = layer.expect("the client's handshake completed");
            let (mut writer, reader) = layer.try_open_bi().expect("the server grants streams");
            ready(writer.write_all_unpin(Bytes::from_static(b"get"), ()))
                .expect("the request is written");
            writer.close().expect("the request ends");
            client_stream = Some((writer, reader));
        }
        if server_layer.is_none()
            && let Poll::Ready(layer) = run.server_established()
        {
            server_layer = Some(layer);
        }
        if server_stream.is_none()
            && let Some(layer) = &server_layer
            && let Poll::Ready(stream) = poll_now(layer.accept_bi())
        {
            server_stream = Some(stream.expect("the client's stream is accepted"));
        }
        if let Some((writer, reader)) = &mut server_stream
            && !answered
            && read_now!(reader, request)
        {
            ready(writer.write_all_unpin(Bytes::from(vec![7; ANSWER]), ()))
                .expect("the answer is written");
            writer.close().expect("the answer ends");
            answered = true;
        }
        if let Some((_, reader)) = &mut client_stream
            && !done
        {
            done = read_now!(reader, answer);
        }
        done
    });
    assert!(done, "the client read the answer's end within 3 s");
    assert_eq!(request, b"get");
    assert_eq!(answer.len(), ANSWER);
}

/// Once the handshake is confirmed on both sides, the client writes a
/// stream's whole limit in writes of 1000 bytes. Every datagram that
/// carries its data is of the full size but the last: while the congestion
/// window leaves less than a full datagram, the data, which one supply
/// could write in a row although each write is shorter than a datagram,
/// waits for the window instead of going in a datagram cut to it.
#[test]
fn small_writes_go_in_full_datagrams_while_the_window_is_short() {
    const DATA: usize = 16_384;
    let mut written = false;
    let mut start = None;
    let mut server_layer = None;
    let mut server_stream = None;
    let mut client_stream = None;
    let mut received = Vec::new();
    let mut done = false;
    let run = handshake(Options::default(), |run| {
        if !written && run.confirmed() {
            let Poll::Ready(layer) = poll_now(run.client_handle.established()) else {
                return false;
            };
            let layer = layer.expect("the client's handshake completed");
            let (mut writer, reader) = layer.try_open_bi().expect("the server grants streams");
            start = Some(run.client_sent.len());
            let mut left = DATA;
            while left > 0 {
                let len = left.min(1000);
                ready(writer.write_all_unpin(Bytes::from(vec![7; len]), ()))
                    .expect("within the stream's limit");
                left -= len;
            }
            writer.close().expect("the data ends");
            client_stream = Some((writer, reader));
            written = true;
        }
        if server_layer.is_none()
            && let Poll::Ready(layer) = run.server_established()
        {
            server_layer = Some(layer);
        }
        if server_stream.is_none()
            && let Some(layer) = &server_layer
            && let Poll::Ready(stream) = poll_now(layer.accept_bi())
        {
            server_stream = Some(stream.expect("the client's stream is accepted"));
        }
        if let Some((_, reader)) = &mut server_stream
            && !done
        {
            done = read_now!(reader, received);
        }
        done
    });
    assert!(done, "the server read the data's end within 3 s");
    assert_eq!(received.len(), DATA);
    let sizes: Vec<usize> = run.client_sent[start.expect("written")..]
        .iter()
        .map(Bytes::len)
        .collect();
    // the data is more than the first congestion window lets go: the
    // client meets a window short of a full datagram on the way
    let (last, before) = sizes.split_last().expect("the data was sent");
    let full = *before.iter().max().expect("more than one datagram");
    assert!(
        before.iter().all(|&size| size == full) && *last <= full,
        "only the last datagram is short: {sizes:?}"
    );
}

#[test]
fn stream_data_packet_sent_events_only_cover_accepted_prefix_and_skip_cancelled_tail() {
    use core::marker::PhantomData;
    use sakuya_wire::parts::Sum1;
    use sakuya_wire_v1::frame::{FrameRun, set::Frames};

    let has_stream_frame = |payload: &[u8]| {
        Frames::new(payload, PhantomData::<super::Parts>)
            .any(|run| matches!(run, Ok(Sum1::V0(FrameRun::Stream(_)))))
    };

    let mut client_stream = None;
    let mut before_stream_events = None;
    let mut after_prefix_events = None;
    let mut cancelled_link = false;
    let run = handshake(Options::default(), |run| {
        if client_stream.is_none() && run.client_confirmed() {
            let Poll::Ready(Ok(layer)) = poll_now(run.client_handle.established()) else {
                panic!("the client's handshake completed");
            };
            let (mut writer, reader) = layer.try_open_bi().expect("the server grants streams");
            before_stream_events = Some(common::events::sent_details(Role::Client).len());
            common::plan_sends([
                common::SendOutcome::Accept(1),
                common::SendOutcome::Hold(usize::MAX),
            ]);
            ready(writer.write_all_unpin(Bytes::from(vec![0x5a; 3000]), ()))
                .expect("within the initial window");
            writer.close().expect("the stream ends");
            client_stream = Some((writer, reader));
            return false;
        }
        if let Some(before) = before_stream_events
            && after_prefix_events.is_none()
        {
            let details = common::events::sent_details(Role::Client);
            let stream_packets: Vec<_> = details[before..]
                .iter()
                .filter(|(_, _, _, payload)| has_stream_frame(payload))
                .collect();
            if !stream_packets.is_empty() {
                assert_eq!(
                    stream_packets.len(),
                    1,
                    "only the accepted prefix datagram emits packet_sent with STREAM: {stream_packets:?}"
                );
                after_prefix_events = Some(details.len());
                common::end_link(&run.client_link);
                cancelled_link = true;
                return false;
            }
        }
        cancelled_link && run.client_ended()
    });
    assert!(run.client_ended());
    let before = before_stream_events.expect("stream data was written");
    let after_prefix = after_prefix_events.expect("accepted prefix was observed");
    let final_details = common::events::sent_details(Role::Client);
    let final_stream_packets: Vec<_> = final_details[before..]
        .iter()
        .filter(|(_, _, _, payload)| has_stream_frame(payload))
        .collect();
    assert_eq!(
        final_stream_packets.len(),
        1,
        "cancelled held tail carrying STREAM frames must not emit packet_sent: {final_stream_packets:?}"
    );
    assert_eq!(final_details.len(), after_prefix);
}
