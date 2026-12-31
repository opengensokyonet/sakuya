//! A prefix that the automatic resets of a stream keep, between two
//! connections and through the writer of each kind of stream set.
use super::*;
use nitori_io::PollWriteExt as _;
use nitori_sync::{IntoShared, LocalShare};

use sakuya_connection::v1::streams::send::SendingEndedError;
use sakuya_connection_reset_stream_at::required_prefix::{
    PrefixRequirementError, RequirePrefix as _,
};
use sakuya_wire_v1::transport_parameters::integer::InitialMaxData;
use std::pin::Pin;

fn v(value: u32) -> VarInt {
    VarInt::from_u32(value)
}

/// Runs a client that `$client::start` starts and a server that grants
/// `$credit` bytes of connection credit, for up to three seconds of the test
/// clock: after each exchange `$step` sees both handles, and says whether the
/// scenario is over.
macro_rules! run {
    ($client:ident, $announces:expr, $credit:expr, |$client_handle:ident, $server_handle:ident| $step:expr) => {{
        common::events::reset();
        common::reset_links();
        advance_to(ms(0));
        let clock = tls_clock();
        let (client_link, server_link) = (link(), link());
        let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
        let client_start = $client::start(
            true,
            TestLink(client_link.clone()),
            client_receiver,
            &client_routing,
        );
        let SharedStart {
            connection: client,
            driver: mut client_driver,
        } = driving::share(client_start, client_configuration(&clock, 1), |driver| {
            Rc::new(RefCell::new(driver))
        });
        let client_outer = Outer::new();
        assert!(client_outer.poll(&mut client_driver).is_pending());
        let first_flight: Vec<_> = common::take_sent()
            .into_iter()
            .map(|(_, datagram)| arrived(datagram, &server_link))
            .collect();
        let (server_routing, server_receiver) =
            Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
        let mut args = server_args(
            FirstFlight::Datagrams(first_flight),
            server_receiver,
            &server_routing,
        );
        {
            let slot: &mut Option<InitialMaxData> =
                sakuya_wire::parts::Lookup::get_mut(&mut args.common.transport_parameters);
            *slot = Some(InitialMaxData::new(v($credit)));
        }
        let server_start = <Mine as ConnectionComposition>::connection(
            TestClock,
            list![args, extension_args($announces)],
            SoleLogicalPath,
            TestLink(server_link.clone()),
        );
        let SharedStart {
            connection: server,
            driver: mut server_driver,
        } = driving::share(server_start, server_configuration(&clock), |driver| {
            Rc::new(RefCell::new(driver))
        });
        let $client_handle = ConnectionHandle::new(Rc::clone(&client)).unwrap();
        let $server_handle = ConnectionHandle::new(Rc::clone(&server)).unwrap();
        let server_outer = Outer::new();
        let mut over = false;
        for tick in 0..3000 {
            advance_to(ms(tick));
            loop {
                assert!(server_outer.poll(&mut server_driver).is_pending());
                let server_sent = common::take_sent();
                let server_moved = !server_sent.is_empty();
                for (_, datagram) in server_sent {
                    client_routing.deliver(datagram, &client_link);
                }
                assert!(client_outer.poll(&mut client_driver).is_pending());
                let client_sent = common::take_sent();
                if !server_moved && client_sent.is_empty() {
                    break;
                }
                for (_, datagram) in client_sent {
                    server_routing.deliver(datagram, &server_link);
                }
            }
            if $step {
                over = true;
                break;
            }
        }
        assert!(over, "the scenario did not complete by 3 s");
    }};
}

/// Writes what is taken at once of `data`.
macro_rules! write_now {
    ($writer:expr, $data:expr) => {
        while !$data.is_empty() {
            match Pin::new(&mut *$writer).poll_write(
                &mut std::task::Context::from_waker(std::task::Waker::noop()),
                &mut $data,
                &(),
            ) {
                Poll::Ready(result) => {
                    result.expect("the stream is open");
                }
                Poll::Pending => break,
            }
        }
    };
}

/// The peer asks to stop when one byte of three is written and the
/// connection's credit is used up. The stream stays open while that lasts;
/// once the peer grants more, the rest of the prefix is written, through a
/// share that outlives the application's, and resets the stream.
macro_rules! stop_while_the_connection_has_no_credit {
    ($client:ident) => {{
        let mut streams = None;
        let mut rest = Bytes::from_static(b"bc");
        let mut filling = Bytes::from(vec![0; 16_384]);
        let mut server_layer: Option<ServerLayer> = None;
        let mut accepted = Vec::new();
        let mut stopped_at = None;
        let mut ticks = 0;
        let mut completed = false;
        run!($client, true, 8_000, |client_handle, server_handle| {
            ticks += 1;
            if streams.is_none()
                && let Poll::Ready(layer) = poll_now(client_handle.established())
            {
                let layer = layer.expect("the client's handshake completed");
                let (writer, reader) = layer.try_open_bi().expect("the server grants streams");
                let mut writer = IntoShared::<LocalShare>::into_shared(writer);
                let application = writer.clone();
                writer.require_prefix(v(3)).expect("the stream is open");
                ready(writer.write_all_unpin(Bytes::from_static(b"a"), ()))
                    .expect("the data is written");
                let (other, other_reader) = layer.try_open_bi().expect("the server grants streams");
                // the application lets go before the prefix is written
                drop(application);
                streams = Some((writer, reader, other, other_reader));
            }
            if server_layer.is_none()
                && let Poll::Ready(layer) = poll_now(server_handle.established())
            {
                server_layer = Some(layer.expect("the server's handshake completed"));
            }
            if let Some(layer) = &server_layer
                && let Poll::Ready(stream) = poll_now(layer.accept_bi())
            {
                accepted.push(stream.expect("the client's stream is accepted"));
            }
            if let Some((writer, _, other, _)) = &mut streams {
                write_now!(other, filling);
                if !completed {
                    let before = rest.len();
                    write_now!(writer, rest);
                    if accepted.len() == 2 && stopped_at.is_none() {
                        assert_eq!(before, 2, "the credit is used up");
                        assert_eq!(rest.len(), 2, "the credit is used up");
                        accepted[0].1.stop(code(9)).expect("the stream is open");
                        stopped_at = Some(ticks);
                    }
                    if let Some(at) = stopped_at {
                        if rest.is_empty() {
                            // the STOP_SENDING was there before the write
                            assert!(ticks > at + 50);
                            assert!(ready(writer.share.flush()).is_err());
                            completed = true;
                        } else {
                            ready(writer.share.flush()).expect("open until the prefix is written");
                        }
                        // reading gives the client credit again
                        if ticks > at + 50 {
                            let maximum = NonZeroUsize::new(20_000).expect("not zero");
                            while let Poll::Ready(read) =
                                poll_now(accepted[1].1.read_chunk_unpin(maximum))
                            {
                                read.expect("the stream is open");
                            }
                        }
                    }
                }
                completed
                    && match poll_now(writer.confirmation()) {
                        Poll::Ready(size) => {
                            assert!(matches!(
                                size.unwrap().end,
                                ConfirmedEnd::Reset(ConfirmedResetAt::Reliable { reliable_size, .. })
                                    if reliable_size == v(3)
                            ));
                            true
                        }
                        Poll::Pending => false,
                    }
            } else {
                false
            }
        });
    }};
}

/// The same while the send buffer is full: two streams fill it in the turn in
/// which the peer asks to stop.
macro_rules! stop_while_the_send_buffer_is_full {
    ($client:ident) => {{
        let mut streams = None;
        let mut rest = Bytes::from_static(b"bc");
        let mut server_layer: Option<ServerLayer> = None;
        let mut accepted = None;
        let mut waited = false;
        run!($client, true, 65_536, |client_handle, server_handle| {
            if streams.is_none()
                && let Poll::Ready(layer) = poll_now(client_handle.established())
            {
                let layer = layer.expect("the client's handshake completed");
                let (mut writer, reader) = layer.try_open_bi().expect("the server grants streams");
                writer.require_prefix(v(3)).expect("the stream is open");
                ready(writer.write_all_unpin(Bytes::from_static(b"a"), ()))
                    .expect("the data is written");
                let others = [(); 2].map(|()| layer.try_open_bi().expect("within the limit"));
                streams = Some((writer, reader, others));
            }
            if server_layer.is_none()
                && let Poll::Ready(layer) = poll_now(server_handle.established())
            {
                server_layer = Some(layer.expect("the server's handshake completed"));
            }
            if let Some((writer, _, others)) = &mut streams {
                if accepted.is_none()
                    && let Some(layer) = &server_layer
                    && let Poll::Ready(stream) = poll_now(layer.accept_bi())
                {
                    let mut stream = stream.expect("the client's stream is accepted");
                    for (other, _) in others {
                        let mut filling = Bytes::from(vec![0; 16_384]);
                        write_now!(other, filling);
                    }
                    write_now!(writer, rest);
                    waited = rest.len() == 2;
                    stream.1.stop(code(9)).expect("the stream is open");
                    accepted = Some(stream);
                    false
                } else if accepted.is_some() {
                    if !rest.is_empty() {
                        ready(writer.share.flush()).expect("open until the prefix is written");
                        write_now!(writer, rest);
                        if rest.is_empty() {
                            assert!(
                                ready(writer.share.flush()).is_err(),
                                "it was stopped before"
                            );
                        }
                    }
                    rest.is_empty()
                        && match poll_now(writer.confirmation()) {
                            Poll::Ready(size) => {
                                assert!(matches!(
                                    size.unwrap().end,
                                    ConfirmedEnd::Reset(ConfirmedResetAt::Reliable { reliable_size, .. })
                                        if reliable_size == v(3)
                                ));
                                true
                            }
                            Poll::Pending => false,
                        }
                } else {
                    false
                }
            } else {
                false
            }
        });
        assert!(waited, "the send buffer was full");
    }};
}

/// Counts how often it is woken.
#[derive(Default)]
struct Wakes(std::sync::atomic::AtomicUsize);

impl std::task::Wake for Wakes {
    fn wake(self: std::sync::Arc<Self>) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// The peer asked to stop, and the stream stays open for the rest of the
/// prefix. It is closed while storage of it is filled, so the reset comes
/// when that is given back, whether it completes the prefix or not: it wakes
/// the final size observer installed during the close.
macro_rules! closed_while_storage_is_filled {
    ($client:ident) => {{
        for filled in [true, false] {
            let mut streams = None;
            let mut server_layer: Option<ServerLayer> = None;
            let mut accepted = None;
            let mut ticks_since_stop = 0;
            let stopped = std::sync::Arc::new(Wakes::default());
            let stop_task = std::task::Waker::from(stopped.clone());
            run!($client, true, 65_536, |client_handle, server_handle| {
                if streams.is_none()
                    && let Poll::Ready(layer) = poll_now(client_handle.established())
                {
                    let layer = layer.expect("the client's handshake completed");
                    let (writer, reader) = layer.try_open_bi().expect("the server grants streams");
                    let mut writer = IntoShared::<LocalShare>::into_shared(writer);
                    writer.require_prefix(v(3)).expect("the stream is open");
                    ready(writer.write_all_unpin(Bytes::from_static(b"a"), ()))
                        .expect("the data is written");
                    assert!(writer.poll_stopped(&mut std::task::Context::from_waker(&stop_task)).is_pending());
                    streams = Some((writer, reader));
                }
                if server_layer.is_none()
                    && let Poll::Ready(layer) = poll_now(server_handle.established())
                {
                    server_layer = Some(layer.expect("the server's handshake completed"));
                }
                if accepted.is_none()
                    && let Some(layer) = &server_layer
                    && let Poll::Ready(stream) = poll_now(layer.accept_bi())
                {
                    let mut stream = stream.expect("the client's stream is accepted");
                    stream.1.stop(code(9)).expect("the stream is open");
                    accepted = Some(stream);
                }
                ticks_since_stop += u32::from(accepted.is_some());
                if let Some((writer, _)) = &mut streams
                    && ticks_since_stop > 50
                {
                    assert_eq!(stopped.0.load(std::sync::atomic::Ordering::Relaxed), 1);
                    assert!(matches!(
                        writer.poll_stopped(&mut std::task::Context::from_waker(&stop_task)),
                        Poll::Ready(Ok(Some(c))) if c == code(9)
                    ));
                    ready(writer.share.flush()).expect("open until the prefix is written");
                    let mut other = writer.clone();
                    let wakes = std::sync::Arc::new(Wakes::default());
                    let waker = std::task::Waker::from(std::sync::Arc::clone(&wakes));
                    let mut wait = None;
                    let (closes, waits) = (&mut other, &mut wait);
                    let outcome = Pin::new(&mut *writer).poll_write_lent(
                        &mut std::task::Context::from_waker(std::task::Waker::noop()),
                        NonZeroUsize::new(2).expect("not zero"),
                        |lent| {
                            closes.close().expect("open");
                            let mut wait =
                                Box::pin(std::future::poll_fn(|cx| closes.poll_final_size(cx)));
                            let polled = wait
                                .as_mut()
                                .poll(&mut std::task::Context::from_waker(&waker));
                            assert!(polled.is_pending());
                            *waits = Some(wait);
                            if filled {
                                bytes::BufMut::put_slice(lent.buffer(), b"bc");
                                Ok(nitori_io::Filled {
                                    value: (),
                                    options: (),
                                })
                            } else {
                                Err(())
                            }
                        },
                    );
                    assert!(outcome.is_ready());
                    assert_eq!(wakes.0.load(std::sync::atomic::Ordering::Relaxed), 1);
                    let mut wait = wait.expect("it was filled");
                    assert!(matches!(
                        wait.as_mut()
                            .poll(&mut std::task::Context::from_waker(&waker)),
                        Poll::Ready(Ok(_))
                    ));
                    true
                } else {
                    false
                }
            });
        }
    }};
}

/// A prefix is refused once the stream has ended, and for a peer that does not
/// take RESET_STREAM_AT.
macro_rules! refusals {
    ($client:ident) => {{
        for announces in [false, true] {
            run!(
                $client,
                announces,
                65_536,
                |client_handle, _server_handle| {
                    if let Poll::Ready(layer) = poll_now(client_handle.established()) {
                        let layer = layer.expect("the client's handshake completed");
                        let (mut writer, _reader) =
                            layer.try_open_bi().expect("the server grants streams");
                        let open = writer.require_prefix(v(3));
                        if announces {
                            open.expect("the stream is open");
                        } else {
                            assert!(matches!(
                                open,
                                Err(PrefixRequirementError::NotSupportedByPeer)
                            ));
                        }
                        writer.close().expect("open");
                        assert!(matches!(
                            writer.require_prefix(v(3)),
                            Err(PrefixRequirementError::Ended {
                                source: SendingEndedError::Closed
                            })
                        ));
                        writer.reset(code(1)).expect("not done");
                        assert!(matches!(
                            writer.require_prefix(v(3)),
                            Err(PrefixRequirementError::Ended {
                                source: SendingEndedError::Reset { .. }
                            })
                        ));
                        true
                    } else {
                        false
                    }
                }
            );
        }
    }};
}

#[test]
fn a_lent_writer_completes_the_prefix_once_there_is_connection_credit() {
    stop_while_the_connection_has_no_credit!(client);
}

#[test]
fn a_locked_writer_completes_the_prefix_once_there_is_connection_credit() {
    stop_while_the_connection_has_no_credit!(locked_client);
}

#[test]
fn a_lent_writer_completes_the_prefix_once_there_is_room_in_the_send_buffer() {
    stop_while_the_send_buffer_is_full!(client);
}

#[test]
fn a_locked_writer_completes_the_prefix_once_there_is_room_in_the_send_buffer() {
    stop_while_the_send_buffer_is_full!(locked_client);
}

#[test]
fn a_lent_writer_wakes_who_waits_when_giving_storage_back_resets_the_stream() {
    closed_while_storage_is_filled!(client);
}

#[test]
fn a_locked_writer_wakes_who_waits_when_giving_storage_back_resets_the_stream() {
    closed_while_storage_is_filled!(locked_client);
}

#[test]
fn a_lent_writer_refuses_a_prefix_as_documented() {
    refusals!(client);
}

#[test]
fn a_locked_writer_refuses_a_prefix_as_documented() {
    refusals!(locked_client);
}
