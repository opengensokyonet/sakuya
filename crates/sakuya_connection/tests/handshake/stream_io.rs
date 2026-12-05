/// Read available bytes and report whether the stream's end was read.
macro_rules! read_now {
    ($reader:expr, $into:expr) => {
        $crate::stream_io::read_what_comes!($reader, $into)
            .unwrap_or_else(|error| panic!("the stream is read: {error:?}"))
    };
}

/// Count driver wakes and heap operations: once both sides are established,
/// the client and the server
/// exchange `MEASURE_EXCHANGES` requests and answers (by default none), one
/// bidirectional stream each, one after the other, through the shared
/// connection. It prints how many times the drivers were woken and how
/// many heap operations the test's thread made during the exchanges; a
/// profiler run with the count and without it gives what else the
/// exchanges cost.
macro_rules! exchange_measurement {
    ($name:ident) => {
        #[test]
        #[ignore = "a measurement, run by hand"]
        fn $name() {
            let exchanges: usize = std::env::var("MEASURE_EXCHANGES")
                .ok()
                .and_then(|count| count.parse().ok())
                .unwrap_or(0);
            let mut client_layer = None;
            let mut server_layer = None;
            let mut client_stream = None;
            let mut server_stream = None;
            let (mut request, mut answer) = (Vec::new(), Vec::new());
            let mut answered = false;
            let mut finished = 0;
            let mut before = None;
            let mut wakes = 0;
            let mut allocations = sakuya_test_support::measure::AllocationCounts::default();
            handshake(Options::default(), |run| {
                if client_layer.is_none()
                    && let Poll::Ready(Ok(layer)) = poll_now(run.client_handle.established())
                {
                    client_layer = Some(layer);
                }
                if server_layer.is_none()
                    && let Poll::Ready(layer) = run.server_established()
                {
                    server_layer = Some(layer);
                }
                let (Some(client), Some(server)) = (&client_layer, &server_layer) else {
                    return false;
                };
                let (wakes_before, allocations_before) = *before.get_or_insert((
                    run.driver_wakes,
                    sakuya_test_support::measure::allocation_counts(),
                ));
                wakes = run.driver_wakes - wakes_before;
                allocations =
                    sakuya_test_support::measure::allocation_counts().since(allocations_before);
                if finished == exchanges {
                    return true;
                }
                if client_stream.is_none() {
                    let (mut writer, reader) =
                        client.try_open_bi().expect("the server grants streams");
                    ready(writer.write_all_unpin(Bytes::from_static(b"ping"), ()))
                        .expect("written");
                    writer.close().expect("the request ends");
                    client_stream = Some((writer, reader));
                }
                if server_stream.is_none()
                    && let Poll::Ready(stream) = poll_now(server.accept_bi())
                {
                    server_stream = Some(stream.expect("the client's stream is accepted"));
                }
                if let Some((writer, reader)) = &mut server_stream
                    && !answered
                    && read_now!(reader, request)
                {
                    ready(writer.write_all_unpin(Bytes::from_static(b"pong"), ()))
                        .expect("written");
                    writer.close().expect("the answer ends");
                    answered = true;
                }
                if let Some((_, reader)) = &mut client_stream
                    && answered
                    && read_now!(reader, answer)
                {
                    assert_eq!((&request[..], &answer[..]), (&b"ping"[..], &b"pong"[..]));
                    request.clear();
                    answer.clear();
                    answered = false;
                    client_stream = None;
                    server_stream = None;
                    finished += 1;
                }
                false
            });
            assert_eq!(finished, exchanges, "the exchanges finished within 3 s");
            println!(
                "exchanges={exchanges} driver_wakes={wakes} allocations={} reallocations={} \
                 deallocations={} bytes={}",
                allocations.allocations,
                allocations.reallocations,
                allocations.deallocations,
                allocations.bytes,
            );
        }
    };
}

/// What reading `reader` gives now, its data going into `into`: `Ok(true)`
/// at the end, `Ok(false)` once it waits, or the error.
macro_rules! read_what_comes {
    ($reader:expr, $into:expr) => {{
        let maximum = NonZeroUsize::new(64).expect("not zero");
        loop {
            match poll_now($reader.read_chunk_unpin(maximum)) {
                Poll::Ready(Ok(Some(nitori_io::ChunkSegment {
                    chunk,
                    metadata: (),
                }))) => $into.extend_from_slice(&chunk),
                Poll::Ready(Ok(None)) => break Ok(true),
                Poll::Ready(Err(error)) => break Err(error),
                Poll::Pending => break Ok(false),
            }
        }
    }};
}

pub(super) use {exchange_measurement, read_now, read_what_comes};
