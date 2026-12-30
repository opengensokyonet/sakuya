//! A client that resumes with 0-RTT asks and resets on its early layer.

use kasen_handshake::client::{ServerTarget, ticket::ClientTicketStore as _};
use sakuya_connection::v1::advancing::version_resumption_scope;

use super::*;
use crate::fixtures::{
    client_configuration_with_tickets, client_tickets, server_configuration_with_tickets,
    server_tickets,
};

/// Runs a connection with a server that announces `reset_stream_at` or not
/// (`remembered`), then resumes with its ticket at one that does or does not
/// (`announced`).
fn resume(
    remembered: bool,
    announced: bool,
    early: impl FnOnce(&ClientHandle),
    done: impl FnMut(&Run) -> bool,
) {
    let clock = tls_clock();
    let (client_store, server_store) = (client_tickets(&clock), server_tickets(&clock));
    let target = ServerTarget::from_host_name("example.com").expect("a host name");
    let scope = version_resumption_scope(sakuya_wire_v1::header::VERSION);
    let configurations = || {
        (
            server_configuration_with_tickets(&clock, server_store.clone()),
            client_configuration_with_tickets(&clock, 1, client_store.clone()),
        )
    };

    let (server, client) = configurations();
    run_with_configurations(
        (server, remembered),
        (client, true),
        |_| (),
        |_| {
            let Some(ticket) = client_store.take(&target, &scope) else {
                return false;
            };
            assert!(ticket.early_data, "the ticket permits 0-RTT");
            client_store.store(&target, &scope, ticket);
            true
        },
    );
    let (server, client) = configurations();
    run_with_configurations((server, announced), (client, true), early, done);
}

/// The early layer answers from the ticket before the server is heard, and
/// from the server's parameters of this handshake afterwards; a reset at a
/// reliable size is taken exactly when the answer is `true`, in 0-RTT as
/// well.
#[test]
fn an_early_layer_tells_what_was_remembered_and_then_what_is_announced() {
    for (remembered, announced) in [(false, false), (false, true), (true, true)] {
        let early = RefCell::new(None);
        let mut established = false;
        let mut server_stream = None;
        let mut read = Vec::new();
        let mut reset = None;
        let reset_at = |writer: &mut _| ResetsAt::reset_at(writer, code(7), VarInt::from_u32(4));
        resume(
            remembered,
            announced,
            |client| {
                let Poll::Ready(Ok(Some(layer))) = poll_now(client.early()) else {
                    panic!("the client resumes with an early layer");
                };
                assert!(
                    poll_now(client.established()).is_pending(),
                    "the server is not heard yet"
                );
                assert!(
                    matches!(layer.peer_supports_reset_stream_at(), Ok(told) if told == remembered)
                );
                assert!(layer.local_advertises_reset_stream_at().unwrap());
                let (mut writer, reader) = layer
                    .try_open_bi()
                    .expect("the remembered parameters grant streams");
                ready(writer.write_all_unpin(Bytes::from_static(b"0123456789"), ()))
                    .expect("the data is written");
                let taken = reset_at(&mut writer);
                if remembered {
                    taken.expect("the ticket remembers reset_stream_at");
                } else {
                    assert!(matches!(taken, Err(ResetAtError::NotSupportedByPeer)));
                }
                early.replace(Some((layer, writer, reader)));
            },
            |run| {
                let mut early = early.borrow_mut();
                let (layer, writer, _) = early.as_mut().expect("the early layer is kept");
                if !established {
                    let Poll::Ready(completed) = poll_now(run.client_handle.established()) else {
                        return false;
                    };
                    completed.expect("the client's handshake completed");
                    established = true;
                    assert!(
                        matches!(layer.peer_supports_reset_stream_at(), Ok(told) if told == announced)
                    );
                    if !remembered {
                        let taken = reset_at(writer);
                        if announced {
                            taken.expect("the server announced reset_stream_at");
                        } else {
                            assert!(matches!(taken, Err(ResetAtError::NotSupportedByPeer)));
                            writer.close().expect("the stream is open");
                        }
                    }
                }
                if server_stream.is_none() {
                    let Poll::Ready(layer) = poll_now(run.server_handle.established()) else {
                        return false;
                    };
                    let layer = layer.expect("the server's handshake completed");
                    let Poll::Ready(stream) = poll_now(layer.accept_bi()) else {
                        return false;
                    };
                    server_stream = Some(stream.expect("the client's stream is accepted"));
                }
                let (_, reader) = server_stream.as_mut().expect("just accepted");
                let maximum = NonZeroUsize::new(64).expect("not zero");
                loop {
                    match poll_now(reader.read_chunk_unpin(maximum)) {
                        Poll::Ready(Ok(Some(segment))) => read.extend_from_slice(&segment.chunk),
                        Poll::Ready(Ok(None)) => break,
                        Poll::Ready(Err(ReadError::Reset { reset: facts, .. })) => {
                            reset = Some(facts);
                            break;
                        }
                        Poll::Ready(Err(error)) => panic!("the stream is read: {error:?}"),
                        Poll::Pending => return false,
                    }
                }
                assert!(reader.received_zero_rtt(), "the server accepted 0-RTT");
                run.assert_neither_side_is_closing();
                true
            },
        );
        assert_eq!(
            reset.map(|reset| (reset.code(), reset.reliable_size())),
            announced.then(|| (code(7), VarInt::from_u32(4)))
        );
        if announced {
            // what follows the reliable part may arrive or not
            assert!(read.starts_with(b"0123"), "{read:?}");
        } else {
            assert_eq!(read, b"0123456789");
        }
    }
}
