use super::*;

#[test]
fn a_panic_after_a_close_keeps_the_close_as_the_reason_everywhere() {
    with_shared_server(|shared, mut driving, _, outer| {
        let (handle, layer) = handle_and_layer(&shared);
        handle.close(common::AppClose(5));
        assert!(outer.poll(&mut *driving).is_pending());

        let root = KeyAddress::<ServerRoot, ServerRoot>::here();
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            let _ = driving.operate(&root, |_| panic!("an operation panics"));
        }));
        assert!(unwound.is_err());
        assert!(outer.poll(&mut *driving).is_ready());

        assert!(is_application(&closed_now(&handle), 5));
        assert!(matches!(
            ended_now(&layer),
            LayerEnd::ConnectionClosed(reason) if is_application(&reason, 5)
        ));
    });
}

#[test]
fn a_panic_after_recording_the_reason_before_reacting_keeps_the_first_reason() {
    with_shared_server(|shared, mut driving, _, outer| {
        let (handle, layer) = handle_and_layer(&shared);
        let Poll::Ready(Ok((mut writer, _reader))) = poll_now(layer.open_bi()) else {
            panic!("the client allows a bidirectional stream");
        };
        let mut input: &[u8] = b"waiting for its acknowledgement";
        assert!(matches!(
            Pin::new(&mut writer).poll_write(
                &mut Context::from_waker(Waker::noop()),
                &mut input,
                &()
            ),
            Poll::Ready(Ok(_))
        ));
        let close_waiter = Outer::new();
        let end_waiter = Outer::new();
        let acknowledged = Outer::new();
        let mut closed = pin!(handle.closed());
        let mut ended = pin!(layer.ended());
        let mut confirmation = pin!(writer.confirmation());
        assert!(close_waiter.poll(&mut closed).is_pending());
        assert!(end_waiter.poll(&mut ended).is_pending());
        assert!(acknowledged.poll(&mut confirmation).is_pending());
        let close_wakes = close_waiter.wakes();
        let end_wakes = end_waiter.wakes();
        let ack_wakes = acknowledged.wakes();

        let root = KeyAddress::<ServerRoot, ServerRoot>::here();
        assert_injected_panic(|| {
            let _ = driving.operate(&root, |mut view| {
                let record = ViewField::<CloseReasonRecord<ServerCause>>::field_mut(&mut view);
                assert!(record.record(CloseReason::IdleTimeout).is_some());
                // Unwind before publishing CloseReasonWritten.
                panic_any(InjectedPanic);
            });
        });
        assert!(outer.poll(&mut *driving).is_ready());

        assert!(close_waiter.wakes() > close_wakes, "closed is woken");
        assert!(end_waiter.wakes() > end_wakes, "ended is woken");
        assert!(
            acknowledged.wakes() > ack_wakes,
            "the stream's wait is woken"
        );
        assert!(matches!(
            close_waiter.poll(&mut closed),
            Poll::Ready(CloseReason::IdleTimeout)
        ));
        assert!(matches!(
            end_waiter.poll(&mut ended),
            Poll::Ready(LayerEnd::ConnectionClosed(CloseReason::IdleTimeout))
        ));
        assert!(matches!(
            acknowledged.poll(&mut confirmation),
            Poll::Ready(Err(source))
                if matches!(source.end(), LayerEnd::ConnectionClosed(CloseReason::IdleTimeout))
        ));
    });
}

#[test]
fn a_panic_wakes_pending_stream_accept_open_and_read() {
    with_shared_server(|shared, mut driving, _, outer| {
        let (_, layer) = handle_and_layer(&shared);
        let Poll::Ready(Ok((_writer, mut reader))) = poll_now(layer.open_bi()) else {
            panic!("the client allows a bidirectional stream");
        };
        let accept_waiter = Outer::new();
        let open_waiter = Outer::new();
        let read_waiter = Outer::new();
        // The client opened no stream and granted no unidirectional streams.
        let mut accept = pin!(layer.accept_bi());
        let mut open = pin!(layer.open_uni());
        let mut read = pin!(reader.read_chunk_unpin(NonZeroUsize::MIN));
        assert!(accept_waiter.poll(&mut accept).is_pending());
        assert!(open_waiter.poll(&mut open).is_pending());
        assert!(read_waiter.poll(&mut read).is_pending());
        let accept_wakes = accept_waiter.wakes();
        let open_wakes = open_waiter.wakes();
        let read_wakes = read_waiter.wakes();

        let root = KeyAddress::<ServerRoot, ServerRoot>::here();
        assert_injected_panic(|| {
            let _ = driving.operate(&root, |_| panic_any(InjectedPanic));
        });
        assert!(outer.poll(&mut *driving).is_ready());

        assert!(accept_waiter.wakes() > accept_wakes, "accept is woken");
        assert!(open_waiter.wakes() > open_wakes, "open is woken");
        assert!(read_waiter.wakes() > read_wakes, "read is woken");
        assert!(matches!(
            accept_waiter.poll(&mut accept),
            Poll::Ready(Err(error)) if is_panicked_end(error.end())
        ));
        assert!(matches!(
            open_waiter.poll(&mut open),
            Poll::Ready(Err(error)) if is_panicked_end(error.end())
        ));
        assert!(matches!(
            read_waiter.poll(&mut read),
            Poll::Ready(Err(ReadError::LayerEnded { source })) if is_panicked_end(source.end())
        ));
    });
}

#[test]
fn a_panic_wakes_the_handles_before_the_driving_future_is_dropped() {
    with_shared_server(|shared, mut driving, _, outer| {
        assert!(outer.poll(&mut driving).is_pending());
        let (handle, layer) = handle_and_layer(&shared);
        let close_waiter = Outer::new();
        let end_waiter = Outer::new();
        let accept_waiter = Outer::new();
        let mut closed = pin!(handle.closed());
        let mut ended = pin!(layer.ended());
        let mut accept = pin!(layer.accept_bi());
        assert!(close_waiter.poll(&mut closed).is_pending());
        assert!(end_waiter.poll(&mut ended).is_pending());
        assert!(accept_waiter.poll(&mut accept).is_pending());

        let close_wakes = close_waiter.wakes();
        let end_wakes = end_waiter.wakes();
        let accept_wakes = accept_waiter.wakes();
        let root = KeyAddress::<ServerRoot, ServerRoot>::here();
        assert_injected_panic(|| {
            let _ = driving.operate(&root, |_| panic_any(InjectedPanic));
        });

        assert!(close_waiter.wakes() > close_wakes, "closed is woken");
        assert!(end_waiter.wakes() > end_wakes, "ended is woken");
        assert!(accept_waiter.wakes() > accept_wakes, "accept is woken");
        let wakes = [
            close_waiter.wakes(),
            end_waiter.wakes(),
            accept_waiter.wakes(),
        ];
        drop(driving);
        assert_eq!(
            wakes,
            [
                close_waiter.wakes(),
                end_waiter.wakes(),
                accept_waiter.wakes()
            ]
        );
        assert!(matches!(
            close_waiter.poll(&mut closed),
            Poll::Ready(reason) if is_aborted(&reason, AbortCause::Panicked)
        ));
        assert!(matches!(end_waiter.poll(&mut ended), Poll::Ready(end) if is_panicked_end(&end)));
        assert!(matches!(
            accept_waiter.poll(&mut accept),
            Poll::Ready(Err(error)) if is_panicked_end(error.end())
        ));
    });
}
