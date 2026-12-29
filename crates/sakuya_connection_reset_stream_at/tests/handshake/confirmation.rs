use super::*;

/// The client writes 10 bytes on a stream and resets it at a reliable
/// size of 4: the server, which announced `reset_stream_at`, reads the
/// first 4 bytes and then the reset, with its code and reliable size
/// (draft-ietf-quic-reliable-stream-reset §4, §5). The client could
/// reset so only because the server's parameter reached it. The client
/// learns that those 4 bytes arrived.
#[test]
fn a_reset_at_a_reliable_size_delivers_the_prefix_and_then_the_reset() {
    let clock = tls_clock();
    let mut client_stream = None;
    let mut server_layer: Option<ServerLayer> = None;
    let mut server_stream = None;
    let mut read = Vec::new();
    let mut reset = None;
    let mut acknowledged = None;
    run_announcing(true, true, &clock, |run| {
        if client_stream.is_none()
            && let Poll::Ready(layer) = poll_now(run.client_handle.established())
        {
            let layer = layer.expect("the client's handshake completed");
            let (mut writer, reader) = layer.try_open_bi().expect("the server grants streams");
            ready(writer.write_all_unpin(Bytes::from_static(b"0123456789"), ()))
                .expect("the data is written");
            writer
                .reset_at(code(7), VarInt::from_u32(4))
                .expect("the server announced reset_stream_at");
            client_stream = Some((writer, reader));
        }
        if let Some((writer, _)) = &mut client_stream
            && acknowledged.is_none()
            && let Poll::Ready(size) = poll_now(writer.confirmation())
        {
            acknowledged = Some(size.expect("the connection is open").end);
        }
        if server_layer.is_none()
            && let Poll::Ready(layer) = poll_now(run.server_handle.established())
        {
            server_layer = Some(layer.expect("the server's handshake completed"));
        }
        if server_stream.is_none()
            && let Some(layer) = &server_layer
            && let Poll::Ready(stream) = poll_now(layer.accept_bi())
        {
            server_stream = Some(stream.expect("the client's stream is accepted"));
        }
        if let Some((_, reader)) = &mut server_stream
            && reset.is_none()
        {
            let maximum = NonZeroUsize::new(64).expect("not zero");
            loop {
                match poll_now(reader.read_chunk_unpin(maximum)) {
                    Poll::Ready(Ok(Some(nitori_io::ChunkSegment {
                        chunk,
                        metadata: (),
                    }))) => read.extend_from_slice(&chunk),
                    Poll::Ready(Ok(None)) => panic!("the stream was reset, not ended"),
                    Poll::Ready(Err(ReadError::Reset { reset: facts, .. })) => {
                        reset = Some(facts);
                        break;
                    }
                    Poll::Ready(Err(error)) => panic!("the stream is reset: {error:?}"),
                    Poll::Pending => break,
                }
            }
        }
        if reset.is_some() {
            run.assert_neither_side_is_closing();
        }
        reset.is_some() && acknowledged.is_some()
    });
    let reset = reset.expect("the server read the reset within 3 s");
    assert_eq!(read, b"0123");
    assert_eq!(
        acknowledged,
        Some(ConfirmedEnd::Reset(ConfirmedResetAt::Reliable {
            code: code(7),
            reliable_size: VarInt::from_u32(4)
        }))
    );
    assert_eq!(reset.code(), code(7));
    assert_eq!(reset.reliable_size(), VarInt::from_u32(4));
}

/// A server that does not announce `reset_stream_at` takes no
/// RESET_STREAM_AT: the client's writer refuses to reset at a reliable
/// size, and the stream stays as it was (draft §3).
#[test]
fn a_reset_at_a_reliable_size_needs_the_peers_parameter() {
    let clock = tls_clock();
    let mut refused = None;
    run_announcing(false, true, &clock, |run| {
        if let Poll::Ready(layer) = poll_now(run.client_handle.established()) {
            let layer = layer.expect("the client's handshake completed");
            let (mut writer, _) = layer.try_open_bi().expect("the server grants streams");
            ready(writer.write_all_unpin(Bytes::from_static(b"0123456789"), ()))
                .expect("the data is written");
            refused = Some(writer.reset_at(code(7), VarInt::from_u32(4)));
            writer.reset(code(8)).expect("a plain reset is taken");
            return true;
        }
        false
    });
    assert!(
        matches!(refused, Some(Err(ResetAtError::NotSupportedByPeer))),
        "{refused:?}"
    );
}

/// An explicit withdrawal cancels only the second writer's confirmation.
#[test]
fn withdrawing_one_confirmation_keeps_the_other() {
    let clock = tls_clock();
    let (kept, withdrawn, later) = (Outer::new(), Outer::new(), Outer::new());

    let mut streams = None;
    let mut acknowledged = None;
    run_announcing(true, true, &clock, |run| {
        if streams.is_none()
            && let Poll::Ready(layer) = poll_now(run.client_handle.established())
        {
            let layer = layer.expect("the client's handshake completed");
            let open = || {
                let (mut writer, reader) = layer.try_open_bi().expect("the server grants streams");
                ready(writer.write_all_unpin(Bytes::from_static(b"0123456789"), ()))
                    .expect("the data is written");
                writer
                    .reset_at(code(7), VarInt::from_u32(4))
                    .expect("the server announced reset_stream_at");
                (writer, reader)
            };
            let (mut first, mut second) = (open(), open());
            assert!(poll_reliable(&mut first.0, &kept).is_pending());

            assert!(poll_reliable(&mut second.0, &withdrawn).is_pending());
            second.0.withdraw_send_wait();
            streams = Some((first, second));
            return false;
        }
        let Some((first, second)) = &mut streams else {
            return false;
        };
        if acknowledged.is_none()
            && kept.wakes() > 0
            && let Poll::Ready(size) = poll_reliable(&mut first.0, &kept)
        {
            acknowledged = Some(size.expect("the connection is open"));
        }
        // the other stream is done as well, and its first wait heard nothing
        acknowledged.is_some() && poll_reliable(&mut second.0, &later).is_ready()
    });
    assert_eq!(
        acknowledged,
        Some(ConfirmedEnd::Reset(ConfirmedResetAt::Reliable {
            code: code(7),
            reliable_size: VarInt::from_u32(4)
        }))
    );
    assert_eq!(withdrawn.wakes(), 0);
}
