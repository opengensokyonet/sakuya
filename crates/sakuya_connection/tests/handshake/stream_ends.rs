//! What the handles of a client's streams report once its layer ended, however
//! it ended and whatever its stream set: every operation tells the end, also on
//! a stream that was finished, reset or never read before, and every wait is
//! woken and ends with it.

use sakuya_connection::v1::application_handles::stream::{PeerReceive as _, ResetWhen};
use std::{
    future::poll_fn,
    num::NonZeroUsize,
    panic::{AssertUnwindSafe, catch_unwind, panic_any},
    task::{Context, Poll, Waker},
};

use bytes::Bytes;
use nitori_driver::{request::NodeRequest, structure::KeyAddress};
use nitori_hetero::list_pat;
use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
use nitori_sync::{IntoShared, LocalShare};
use sakuya_connection::{
    kind::{ConnectionRequest, StartInitialPath},
    prelude::*,
    v1::application_handles::established_layer::TryOpenStreamError,
};
use sakuya_stream_v1::{
    connection::{CloseReason, ImmediateClose, LayerEnd},
    receive::{read::ReadError, stop::StopError},
    send::{
        finish::{CloseError, ResetError},
        write::{FlushError, WriteError},
    },
};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::application_error::ApplicationErrorCode;

use super::{
    ClientChoices, Parts,
    common::AppClose,
    fixtures::{Waiting, panicked, poll_now, ready},
    loopback::{ClientRoot, Options, handshake},
    stream_io::{read_now, read_what_comes},
};

/// How the client's layer ends.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Ending {
    /// The client's application closes the connection.
    ClosedHere,
    /// The server's application closes it.
    ClosedByPeer,
    /// The future that drives it is dropped.
    DriverDropped,
    /// An operation on it panics.
    Panicked,
    /// It ends as one of rejected 0-RTT does, and another takes its place.
    Replaced,
}

impl Ending {
    /// Whether `end` is the end of a layer that ended so.
    fn is<C>(self, end: &LayerEnd<C>) -> bool {
        let reason = match end {
            LayerEnd::ZeroRttRejected => return self == Self::Replaced,
            LayerEnd::ConnectionClosed(reason) => reason,
        };
        match self {
            Self::ClosedHere => matches!(reason, CloseReason::Local(_)),
            Self::ClosedByPeer => matches!(
                reason,
                CloseReason::Peer(ImmediateClose::Application(close)) if close.code.get().get() == 7
            ),
            Self::DriverDropped => matches!(reason, CloseReason::Aborted(_)) && !panicked(end),
            Self::Panicked => panicked(end),
            Self::Replaced => false,
        }
    }
}

fn code(value: u32) -> ApplicationErrorCode {
    ApplicationErrorCode::new(VarInt::from_u32(value))
}

/// Whether `$result` is the error `$error` of a layer that ended as `$ending`
/// says.
macro_rules! assert_ended {
    ($ending:expr, $what:expr, $result:expr, $($error:ident)::+) => {{
        let result = $result;
        assert!(
            matches!(&result, Err($($error)::+::LayerEnded { source }) if $ending.is(source.end())),
            "{}, {:?}: {result:?}", $what, $ending
        );
    }};
}

/// Every operation of a stream's `$writer` and `$reader` reports the end.
macro_rules! check_stream {
    ($ending:expr, $what:expr, $writer:expr, $reader:expr) => {{
        let (ending, what, writer, reader) = ($ending, $what, &mut $writer, &mut $reader);
        let Poll::Ready(Err(error)) =
            poll_now(writer.write_all_unpin(Bytes::from_static(b"late"), ()))
        else {
            panic!("a write fails, {what}, {ending:?}");
        };
        assert!(
            matches!(
                error.host_error(),
                Some(WriteError::LayerEnded { source }) if ending.is(source.end())
            ),
            "{what}, {ending:?}: {error:?}"
        );
        assert_ended!(ending, what, ready(writer.flush()), FlushError);
        assert_ended!(ending, what, writer.close(), CloseError);
        assert_ended!(ending, what, writer.reset(code(9)), ResetError);
        let read = ready(reader.read_chunk_unpin(NonZeroUsize::MAX));
        assert_ended!(ending, what, read, ReadError);
        assert_ended!(ending, what, reader.stop(code(9)), StopError);
        // changes nothing
        reader.abort_reading(code(9));
        assert!(reader.reading_ended().is_err(), "{what}, {ending:?}");
        assert!(reader.delivered_end().is_err());
        assert!(reader.accounted_end().is_err());
        let cx = &mut Context::from_waker(Waker::noop());
        assert!(matches!(writer.poll_stopped(cx), Poll::Ready(Err(error)) if ending.is(error.end())));
        assert!(matches!(writer.poll_confirmed(cx), Poll::Ready(Err(error)) if ending.is(error.end())));
        assert!(matches!(writer.poll_final_size(cx), Poll::Ready(Err(error)) if ending.is(error.end())));
        let waited = reader.poll_peer_reset(&mut Context::from_waker(Waker::noop()), ResetWhen::Any);
        let Poll::Ready(error) = waited else {
            panic!("a wait for a reset ends, {what}, {ending:?}");
        };
        assert!(matches!(error, Err(source) if ending.is(source.end())));
    }};
}

/// Bring streams of the client into the states an end may find them in, let
/// others wait, end the client's layer as `ending` says, and look at them.
fn end_as(ending: Ending) {
    let mut client = None;
    let mut server = None;
    // of the client
    let mut finished = None;
    let mut reset = None;
    let mut open = None;
    let mut unread = None;
    let mut waits = None;
    let mut observer = None;
    let dir = sakuya_wire_v1::stream_id::Directionality::Bidirectional;
    // of the server
    let mut accepted = Vec::new();
    let mut sent = None;
    let (mut request, mut answer) = (Vec::new(), Vec::new());
    let (mut answered, mut answer_read) = (false, false);
    let (mut reset_read, mut reset_over) = (false, false);
    // for the last acknowledgments to come
    let mut settling = 100;
    let mut ended = false;

    handshake(Options::default(), |run| {
        if client.is_none()
            && let Poll::Ready(Ok(layer)) = poll_now(run.client_handle.established())
        {
            let (mut writer, reader) = layer.try_open_bi().expect("a stream");
            ready(writer.write_all_unpin(Bytes::from_static(b"ping"), ())).expect("written");
            writer.close().expect("the request ends");
            finished = Some((writer, IntoShared::<LocalShare>::into_shared(reader)));
            let (mut writer, reader) = layer.try_open_bi().expect("a stream");
            ready(writer.write_all_unpin(Bytes::from_static(b"gone"), ())).expect("written");
            writer.reset(code(3)).expect("the stream is open");
            reset = Some((writer, reader));
            let (writer, reader) = layer.try_open_bi().expect("a stream");
            open = Some((
                IntoShared::<LocalShare>::into_shared(writer),
                IntoShared::<LocalShare>::into_shared(reader),
            ));
            client = Some(layer);
        }
        if server.is_none()
            && let Poll::Ready(layer) = run.server_established()
        {
            let (mut writer, reader) = layer.try_open_bi().expect("a stream");
            ready(writer.write_all_unpin(Bytes::from_static(b"unread"), ())).expect("written");
            writer.close().expect("it ends");
            sent = Some((writer, reader));
            server = Some(layer);
        }
        let (Some(client), Some(server)) = (&client, &server) else {
            return false;
        };
        if waits.is_none() {
            if unread.is_none()
                && let Poll::Ready(stream) = poll_now(client.accept_bi())
            {
                unread = Some(stream.expect("the layer goes on"));
            }
            if accepted.len() < 2
                && let Poll::Ready(stream) = poll_now(server.accept_bi())
            {
                accepted.push(stream.expect("the layer goes on"));
            }
            if let Some((writer, reader)) = accepted.first_mut()
                && !answered
                && read_now!(reader, request)
            {
                ready(writer.write_all_unpin(Bytes::from_static(b"pong"), ())).expect("written");
                writer.close().expect("the answer ends");
                answered = true;
            }
            if let Some((writer, reader)) = accepted.get_mut(1)
                && !reset_read
            {
                let mut read = Vec::new();
                reset_read = matches!(
                    read_what_comes!(reader, read),
                    Err(ReadError::Reset { reset, .. }) if reset.code == code(3)
                );
                if reset_read {
                    writer.close().expect("nothing to answer");
                }
            }
            if let Some((_, reader)) = &mut reset
                && !reset_over
            {
                // then the client's set reclaims the stream it reset
                reset_over = read_now!(reader, Vec::new());
            }
            if let Some((_, reader)) = &mut finished
                && !answer_read
            {
                answer_read = read_now!(reader, answer);
            }
            let brought = answer_read && reset_over && unread.is_some();
            if !brought || settling > 0 {
                settling -= i32::from(brought);
                return false;
            }

            let (writer, _) = finished.as_mut().expect("opened above");
            ready(writer.confirmation()).expect("the server acknowledged it");
            let mut ended_reader = open.as_ref().expect("open").1.clone();
            let reset_wait = Waiting::new(poll_fn(move |cx| {
                ended_reader.poll_peer_reset(cx, ResetWhen::Any)
            }));
            let mut sending = open.as_ref().expect("open").0.clone();
            let stopped = Waiting::new(poll_fn(move |cx| sending.poll_stopped(cx)));
            let mut unacknowledged = open.as_ref().expect("opened above").0.clone();
            let acknowledged = Waiting::new(async move { unacknowledged.confirmation().await });
            let (mut writer, mut reader) = client.try_open_bi().expect("a stream");
            // past the 16 KiB the server grants the stream
            let write = Waiting::new(async move {
                let payload = Bytes::from(vec![7; 20_000]);
                (writer.write_all_unpin(payload, ()).await, writer)
            });
            let read =
                Waiting::new(
                    async move { (reader.read_chunk_unpin(NonZeroUsize::MAX).await, reader) },
                );
            let mut others = Vec::new();
            while let Ok(stream) = client.try_open_bi() {
                others.push(stream);
            }
            let wait = observer.insert(Waiting::new(client.wait_for_credit(dir)));
            assert!(wait.poll().is_pending());
            let opening = Waiting::new(client.open_bi());
            let accepting = Waiting::new(client.accept_bi());
            let (reset_wait, stopped, acknowledged, write, read, opening, accepting, _) = waits
                .insert((
                    reset_wait,
                    stopped,
                    acknowledged,
                    write,
                    read,
                    opening,
                    accepting,
                    others,
                ));
            assert!(reset_wait.poll().is_pending());
            assert!(stopped.poll().is_pending());
            assert!(acknowledged.poll().is_pending(), "the stream is open");
            assert!(write.poll().is_pending(), "the stream's limit holds it");
            assert!(read.poll().is_pending(), "the server sent nothing");
            assert!(opening.poll().is_pending(), "the server's limit holds it");
            assert!(accepting.poll().is_pending(), "the server opened one");

            let root = KeyAddress::<ClientRoot, ClientRoot>::here();
            match ending {
                Ending::ClosedHere => run.client_handle.close(AppClose(7)),
                Ending::ClosedByPeer => {
                    run.server_handle().expect("it runs").close(AppClose(7));
                }
                Ending::DriverDropped => return true,
                Ending::Panicked => {
                    let unwound = catch_unwind(AssertUnwindSafe(|| {
                        run.client
                            .borrow_mut()
                            .operate(&root, |_| panic_any("the injected panic"))
                    }));
                    assert!(unwound.is_err());
                }
                Ending::Replaced => run
                    .client
                    .borrow_mut()
                    .test_lend::<_, StartInitialPath<ClientChoices, Parts>, _>(
                        &root,
                        |list_pat![requests, _]| {
                            requests.push(NodeRequest::new(
                                root.clone(),
                                ConnectionRequest::test_rebuild_established(),
                            ));
                        },
                    )
                    .expect("the client runs")
                    .expect("the client has its root"),
            }
        }
        if poll_now(client.ended()).is_pending() {
            return false;
        }
        // while the connection's tree may still stand
        let (writer, reader) = finished.as_mut().expect("opened above");
        check_stream!(ending, "finished", *writer, *reader);
        let (writer, reader) = reset.as_mut().expect("opened above");
        check_stream!(ending, "reset", *writer, *reader);
        let (writer, reader) = open.as_mut().expect("opened above");
        check_stream!(ending, "open", *writer, *reader);
        let (writer, reader) = unread.as_mut().expect("accepted above");
        check_stream!(ending, "unread", *writer, *reader);
        assert_ended!(ending, "opening", client.try_open_uni(), TryOpenStreamError);
        ended = true;
        true
    });
    assert_eq!(ended, ending != Ending::DriverDropped);
    assert_eq!((&request[..], &answer[..]), (&b"ping"[..], &b"pong"[..]));

    let client = client.expect("established layer");
    let mut observer = observer.expect("waiting for credit");
    assert!(observer.wakes() > 0);
    assert!(matches!(observer.poll(),Poll::Ready(Err(error)) if ending.is(error.end())));
    assert!(matches!(client.can_open(dir),Err(error) if ending.is(error.end())));
    assert!(matches!(client.peer_limit(dir),Err(error) if ending.is(error.end())));

    // the drivers were dropped with the run
    let (mut writer, mut reader) = finished.expect("opened");
    check_stream!(ending, "finished, with the tree gone", writer, reader);
    assert!(matches!(ready(writer.confirmation()),Err(error) if ending.is(error.end())));
    let (mut writer, mut reader) = reset.expect("opened");
    check_stream!(ending, "reset, with the tree gone", writer, reader);
    let (mut writer, mut reader) = open.expect("opened");
    check_stream!(ending, "open, with the tree gone", writer, reader);
    let (mut writer, mut reader) = unread.expect("accepted");
    check_stream!(ending, "unread, with the tree gone", writer, reader);

    let (
        mut reset_wait,
        mut stopped,
        mut acknowledged,
        mut write,
        mut read,
        mut opening,
        mut accepting,
        _others,
    ) = waits.expect("they wait");
    for (wait, wakes) in [
        ("a reset", reset_wait.wakes()),
        ("STOP_SENDING", stopped.wakes()),
        ("the acknowledgment", acknowledged.wakes()),
        ("a write", write.wakes()),
        ("a read", read.wakes()),
        ("opening", opening.wakes()),
        ("accepting", accepting.wakes()),
    ] {
        assert!(wakes > 0, "the wait for {wait} is woken, {ending:?}");
    }
    let Poll::Ready(error) = reset_wait.poll() else {
        panic!("the wait for a reset ends, {ending:?}");
    };
    assert!(matches!(error, Err(source) if ending.is(source.end())));
    assert!(matches!(stopped.poll(), Poll::Ready(Err(error)) if ending.is(error.end())));
    let Poll::Ready(waited) = acknowledged.poll() else {
        panic!("the wait for the acknowledgment ends, {ending:?}");
    };
    assert!(matches!(waited,Err(source) if ending.is(source.end())));
    let Poll::Ready((Err(error), _writer)) = write.poll() else {
        panic!("the write ends, {ending:?}");
    };
    assert!(
        matches!(
            error.host_error(),
            Some(WriteError::LayerEnded { source }) if ending.is(source.end())
        ),
        "{ending:?}: {error:?}"
    );
    let Poll::Ready((waited, _reader)) = read.poll() else {
        panic!("the read ends, {ending:?}");
    };
    assert_ended!(ending, "a read", waited, ReadError);
    assert!(
        matches!(opening.poll(), Poll::Ready(Err(error)) if ending.is(error.end())),
        "{ending:?}"
    );
    assert!(
        matches!(accepting.poll(), Poll::Ready(Err(error)) if ending.is(error.end())),
        "{ending:?}"
    );
}

#[test]
fn every_operation_tells_that_the_connection_was_closed_here() {
    end_as(Ending::ClosedHere);
}

#[test]
fn every_operation_tells_that_the_peer_closed_the_connection() {
    end_as(Ending::ClosedByPeer);
}

#[test]
fn every_operation_tells_that_the_driver_was_dropped() {
    end_as(Ending::DriverDropped);
}

#[test]
fn every_operation_tells_that_an_operation_panicked() {
    end_as(Ending::Panicked);
}

#[test]
fn every_operation_tells_that_another_layer_took_the_place() {
    end_as(Ending::Replaced);
}
