//! What the handles of a stream report while its layer runs, whatever its
//! stream set: once the stream was finished, reset, stopped or abandoned, how
//! its waits end then, and what dropping the handles does.

use sakuya_connection::v1::application_handles::stream::{PeerReceive as _, ResetWhen};
use std::{
    future::poll_fn,
    num::NonZeroUsize,
    task::{Context, Poll, Waker},
};

use bytes::Bytes;
use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
use nitori_sync::{IntoShared, LocalShare};
use sakuya_connection::prelude::*;
use sakuya_stream_v1::{
    receive::{
        read::ReadError,
        remote_reset::RemoteReset,
        stop::{StopError, StopNotNeededReason},
    },
    send::{
        EndSource, StreamResetError,
        finish::{CloseError, ResetError},
        write::{FlushError, WriteError},
    },
};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::application_error::ApplicationErrorCode;

use super::{
    fixtures::{Waiting, poll_now, ready},
    loopback::{Options, handshake},
    stream_io::{read_now, read_what_comes},
};

fn code(value: u32) -> ApplicationErrorCode {
    ApplicationErrorCode::new(VarInt::from_u32(value))
}

/// Opens a stream of the client with "ping" on it, has the server accept it,
/// and calls `$step` after each round of the connection with both ends, until
/// it says that it is done.
macro_rules! over_a_stream {
    (|$client:ident, $server:ident| $step:expr) => {{
        let mut client_layer = None;
        let mut server_layer = None;
        let mut client_ends = None;
        let mut server_ends = None;
        let mut accepted = false;
        let mut done = false;
        handshake(Options::default(), |run| {
            if client_layer.is_none()
                && let Poll::Ready(Ok(layer)) = poll_now(run.client_handle.established())
            {
                let (writer, reader) = layer.try_open_bi().expect("a stream");
                let mut writer = IntoShared::<LocalShare>::into_shared(writer);
                let reader = IntoShared::<LocalShare>::into_shared(reader);
                ready(writer.write_all_unpin(Bytes::from_static(b"ping"), ())).expect("written");
                client_ends = Some((Some(writer), Some(reader)));
                client_layer = Some(layer);
            }
            if server_layer.is_none()
                && let Poll::Ready(layer) = run.server_established()
            {
                server_layer = Some(layer);
            }
            if !accepted
                && let Some(layer) = &server_layer
                && let Poll::Ready(stream) = poll_now(layer.accept_bi())
            {
                let (writer, reader) = stream.expect("the layer goes on");
                let writer = IntoShared::<LocalShare>::into_shared(writer);
                let reader = IntoShared::<LocalShare>::into_shared(reader);
                server_ends = Some((Some(writer), Some(reader)));
                accepted = true;
            }
            let (Some($client), Some($server)) = (&mut client_ends, &mut server_ends) else {
                return false;
            };
            done = $step;
            done
        });
        assert!(done, "it is done within 3 s");
    }};
}

/// Rounds of the connection after which everything sent was acknowledged.
const SETTLED: usize = 100;

fn stopped(value: u32) -> StreamResetError {
    StreamResetError::ForStopSending {
        reset_code: code(value),
        stop_sending_code: code(value),
    }
}

/// Every operation of `$writer` that needs the stream open reports the reset
/// `$reset`; the same reset again changes nothing, and one with another code
/// is refused.
macro_rules! assert_reset {
    ($writer:expr, $reset:expr, $code:expr) => {{
        let (writer, reset): (_, StreamResetError) = (&mut $writer, $reset);
        let write = poll_now(writer.write_all_unpin(Bytes::from_static(b"late"), ()));
        assert!(
            matches!(
                &write,
                Poll::Ready(Err(error)) if matches!(
                    error.host_error(),
                    Some(WriteError::Reset { source }) if *source == reset
                )
            ),
            "{write:?}"
        );
        let flush = ready(writer.flush());
        assert!(
            matches!(&flush, Err(FlushError::Reset { source }) if *source == reset),
            "{flush:?}"
        );
        let close = writer.close();
        assert!(
            matches!(&close, Err(CloseError::AlreadyReset { source }) if *source == reset),
            "{close:?}"
        );
        writer.reset(code($code)).expect("the reset in effect");
        let other = writer.reset(code($code + 1));
        assert!(
            matches!(other, Err(ResetError::ErrorCodeConflict { .. })),
            "{other:?}"
        );
    }};
}

/// Reading through `$reader` ended with an error that matches `$error`: each
/// read gives it. Only a peer reset is also visible to the reset observer.
macro_rules! assert_reading_failed {
    ($reader:expr, $error:pat $(if $guard:expr)?) => {{
        let reader = &mut $reader;
        let mut late = Vec::new();
        let read = read_what_comes!(reader, late);
        assert!(matches!(&read, Err($error) $(if $guard)?), "{read:?}");
        assert!(late.is_empty());
        assert!(reader.reading_ended().unwrap());
        if let Err(ReadError::Reset { reset, .. }) = read {
            assert!(matches!(
                reader.poll_peer_reset(&mut Context::from_waker(Waker::noop()), ResetWhen::Any),
                Poll::Ready(Ok(Some(actual))) if actual == reset
            ));
        }
    }};
}

/// Closing again and flushing go on succeeding; a write reports the close, and
/// once everything was acknowledged a reset comes too late.
#[test]
fn a_finished_stream_keeps_its_results() {
    let (mut request, mut answer) = (Vec::new(), Vec::new());
    let (mut closed, mut answered, mut read) = (false, false, false);
    let mut rounds = 0;
    over_a_stream!(|client, server| {
        let ((Some(writer), Some(reader)), (Some(answers), Some(requests))) = (client, server)
        else {
            panic!("nobody dropped a handle");
        };
        if !closed {
            writer.close().expect("open");
            closed = true;
            assert!(poll_now(writer.confirmation()).is_pending());
        }
        if !answered && read_now!(requests, request) {
            ready(answers.write_all_unpin(Bytes::from_static(b"pong"), ())).expect("written");
            answers.close().expect("open");
            answered = true;
        }
        read = read || read_now!(reader, answer);
        rounds += usize::from(read);
        for reset_too_late in [false, true] {
            if reset_too_late {
                if rounds < SETTLED {
                    break;
                }
                let reset = writer.reset(code(9));
                assert!(
                    matches!(reset, Err(ResetError::ProtocolTerminal { .. })),
                    "{reset:?}"
                );
                ready(writer.confirmation()).expect("acknowledged");
            }
            let write = poll_now(writer.write_all_unpin(Bytes::from_static(b"late"), ()));
            assert!(
                matches!(
                    &write,
                    Poll::Ready(Err(error))
                        if matches!(error.host_error(), Some(WriteError::Closed))
                ),
                "{write:?}"
            );
            ready(writer.flush()).expect("nothing is held back");
            writer.close().expect("closed already");
        }
        if rounds < SETTLED {
            return false;
        }
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            reader.poll_peer_reset(&mut cx, ResetWhen::Any),
            Poll::Ready(Ok(None))
        ));
        for _ in 0..2 {
            assert!(read_now!(reader, answer), "the end again");
            assert!(reader.reading_ended().unwrap());
            let stop = reader.stop(code(9));
            assert!(
                matches!(
                    stop,
                    Err(StopError::StopNotNeeded {
                        reason: StopNotNeededReason::DataComplete
                    })
                ),
                "{stop:?}"
            );
            // Abandonment after EOF preserves the frozen FIN.
            reader.abort_reading(code(9));
            assert!(matches!(
                reader.poll_peer_reset(&mut cx, ResetWhen::Any),
                Poll::Ready(Ok(None))
            ));
        }
        true
    });
    assert_eq!((&request[..], &answer[..]), (&b"ping"[..], &b"pong"[..]));
}

/// The first reset stays, before and after it was acknowledged; the peer's
/// read and its wait for a reset are woken and report it.
#[test]
fn a_reset_ends_both_ends_of_its_direction() {
    let local = StreamResetError::Local {
        reset_code: code(3),
        initiated_by: EndSource::Application,
    };
    let received = RemoteReset {
        code: code(3),
        final_size: VarInt::from_u32(4),
    };
    let mut request = Vec::new();
    let mut waits = None;
    let mut rounds = 0;
    over_a_stream!(|client, server| {
        let (Some(writer), Some(requests)) = (&mut client.0, &mut server.1) else {
            panic!("nobody dropped a handle");
        };
        if waits.is_none() {
            assert!(!read_now!(requests, request));
            if request != b"ping" {
                return false;
            }
            let (mut reading, mut other) = (requests.clone(), requests.clone());
            let mut read =
                Waiting::new(async move { reading.read_chunk_unpin(NonZeroUsize::MAX).await });
            let mut reset =
                Waiting::new(poll_fn(move |cx| other.poll_peer_reset(cx, ResetWhen::Any)));
            assert!(read.poll().is_pending());
            assert!(reset.poll().is_pending());
            waits = Some((read, reset));
            writer.reset(code(3)).expect("open");
            assert!(poll_now(writer.confirmation()).is_pending());
            assert_reset!(*writer, local, 3);
        }
        let (read, reset) = waits.as_mut().expect("made above");
        if rounds == 0 {
            if read.wakes() == 0 {
                return false;
            }
            assert!(reset.wakes() > 0);
            let waited = reset.poll();
            assert!(
                matches!(&waited, Poll::Ready(Ok(Some(reset))) if *reset == received),
                "{waited:?}"
            );
            assert!(
                !requests.reading_ended().unwrap(),
                "no read returned the reset"
            );
            let waited = read.poll();
            assert!(
                matches!(
                    &waited,
                    Poll::Ready(Err(ReadError::Reset { reset, .. })) if *reset == received
                ),
                "{waited:?}"
            );
            assert_reading_failed!(*requests, ReadError::Reset { reset, .. } if *reset == received);
            let stop = requests.stop(code(9));
            assert!(
                matches!(stop, Err(StopError::StopNotNeeded { .. })),
                "{stop:?}"
            );
        }
        rounds += 1;
        if rounds == SETTLED {
            assert_eq!(
                ready(writer.confirmation()).unwrap().end,
                sakuya_stream_v1::send::ConfirmedEnd::Reset(code(3))
            );
            assert_reset!(*writer, local, 3);
        }
        rounds == SETTLED
    });
}

/// STOP_SENDING ends the write that waits for the stream's limit and the wait
/// for the acknowledgment; what was written before the stop is still read.
#[test]
fn a_stop_ends_the_waits_of_the_writer() {
    let mut waits = None;
    let mut rounds = 0;
    let mut reported = false;
    over_a_stream!(|client, server| {
        let (Some(writer), Some(requests)) = (&mut client.0, &mut server.1) else {
            panic!("nobody dropped a handle");
        };
        let (write, acknowledged) = waits.get_or_insert_with(|| {
            let (mut writing, mut other) = (writer.clone(), writer.clone());
            // past the 16 KiB the server grants the stream
            let mut write = Waiting::new(async move {
                writing
                    .write_all_unpin(Bytes::from(vec![7; 20_000]), ())
                    .await
            });
            let mut acknowledged = Waiting::new(async move { other.confirmation().await });
            assert!(write.poll().is_pending());
            assert!(acknowledged.poll().is_pending());
            (write, acknowledged)
        });
        rounds += 1;
        if rounds < SETTLED {
            return false;
        }
        if rounds == SETTLED {
            requests.stop(code(5)).expect("open");
            requests.stop(code(5)).expect("the same again");
            let other = requests.stop(code(6));
            assert!(
                matches!(other, Err(StopError::StopConflict { .. })),
                "{other:?}"
            );
            return false;
        }
        if !reported {
            if write.wakes() == 0 || acknowledged.wakes() == 0 {
                return false;
            }
            let waited = write.poll();
            assert!(
                matches!(
                    &waited,
                    Poll::Ready(Err(error)) if matches!(
                        error.host_error(),
                        Some(WriteError::Reset { source }) if *source == stopped(5)
                    )
                ),
                "{waited:?}"
            );
            assert!(acknowledged.wakes() > 0);
            let waited = acknowledged.poll();
            assert!(
                matches!(
                    &waited,
                    Poll::Ready(Ok(confirmed)) if confirmed.end == sakuya_stream_v1::send::ConfirmedEnd::Reset(code(5))
                ),
                "{waited:?}"
            );
            assert_reset!(*writer, stopped(5), 5);
            reported = true;
            rounds = SETTLED + 1;
        }
        if rounds < 2 * SETTLED {
            return false;
        }
        assert_reset!(*writer, stopped(5), 5);
        let mut read = Vec::new();
        let end = read_what_comes!(requests, read);
        assert!(matches!(end, Err(ReadError::Reset { .. })), "{end:?}");
        assert_eq!(read.len(), 16_384);
        assert_reading_failed!(*requests, ReadError::Reset { reset, .. } if reset.code == code(5));
        true
    });
}

/// Abandoning through one share ends the read another waits for, and has the
/// peer stop.
#[test]
fn abandoned_reading_ends_every_share_and_stops_the_peer() {
    let mut request = Vec::new();
    let mut abandoned = false;
    let mut rounds = 0;
    over_a_stream!(|client, server| {
        let (Some(writer), Some(requests)) = (&mut client.0, &mut server.1) else {
            panic!("nobody dropped a handle");
        };
        if !abandoned {
            assert!(!read_now!(requests, request));
            if request != b"ping" {
                return false;
            }
            let mut reading = requests.clone();
            let mut read =
                Waiting::new(async move { reading.read_chunk_unpin(NonZeroUsize::MAX).await });
            assert!(read.poll().is_pending());
            requests.abort_reading(code(6));
            assert_eq!(read.wakes(), 1);
            let waited = read.poll();
            assert!(
                matches!(
                    waited,
                    Poll::Ready(Err(ReadError::Abandoned { code: given })) if given == code(6)
                ),
                "{waited:?}"
            );
            requests.stop(code(6)).expect("asked with the same code");
            let other = requests.stop(code(7));
            assert!(
                matches!(other, Err(StopError::StopConflict { .. })),
                "{other:?}"
            );
            abandoned = true;
        }
        assert_reading_failed!(
            *requests,
            ReadError::Abandoned { code: given } if *given == code(6)
        );
        rounds += 1;
        if rounds == SETTLED {
            assert_reset!(*writer, stopped(6), 6);
        }
        rounds == SETTLED
    });
}

/// A writer dropped with the stream open resets it, and a reader dropped has
/// the peer stop, each with the code of the configuration.
#[test]
fn handles_dropped_with_the_stream_open_reset_and_stop_it() {
    let mut rounds = 0;
    over_a_stream!(|client, server| {
        let (Some(answers), Some(requests)) = server else {
            panic!("the server drops no handle");
        };
        if rounds == 0 {
            *client = (None, None);
        }
        rounds += 1;
        if rounds == SETTLED {
            assert_reset!(*answers, stopped(0), 0);
            let mut read = Vec::new();
            let end = read_what_comes!(requests, read);
            assert!(matches!(end, Err(ReadError::Reset { .. })), "{end:?}");
            assert_eq!(read, b"ping");
            assert_reading_failed!(
                *requests,
                ReadError::Reset { reset, .. } if reset.code == code(0)
            );
        }
        rounds == SETTLED
    });
}

/// More than the stream's and the connection's first limits: the write is
/// polled only when it was woken.
#[test]
fn a_write_past_the_limits_is_woken_as_the_peer_reads() {
    let mut write = None;
    let mut read = Vec::new();
    let mut seen = 0;
    over_a_stream!(|client, server| {
        let Some(requests) = &mut server.1 else {
            panic!("the server drops no handle");
        };
        let writing = write.get_or_insert_with(|| {
            let mut writer = client.0.take().expect("taken once");
            let mut write = Waiting::new(async move {
                writer
                    .write_all_unpin(Bytes::from(vec![7; 200_000]), ())
                    .await
                    .expect("written");
                writer.close().expect("open");
            });
            assert!(write.poll().is_pending());
            write
        });
        if writing.wakes() > seen {
            seen = writing.wakes();
            let _ = writing.poll();
        }
        read_now!(requests, read)
    });
    assert_eq!(read.len(), 4 + 200_000);
}
