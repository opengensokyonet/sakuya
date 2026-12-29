use super::*;
use sakuya_connection::v1::streams::{
    SendBufferLimit, locked::LockedStreamSetConfig, owned::OwnedStreamSetConfig,
};
use std::num::NonZeroUsize;

macro_rules! budget_client {
    ($family:ident, $config:ident, $room:expr, $client:ident, $tick:ident) => {
        let (client, _observer, mut network, mut server) = at_selection();
        let config = $config {
            send_buffer_limit: SendBufferLimit::Fixed($room),
            ..Default::default()
        };
        let mut $client = client
            .select(UseStreams::<$family>::new(config), InDriver)
            .unwrap();
        macro_rules! $tick {
            () => {{
                advance_to(common::now() + ms(1));
                poll_and_deliver(
                    &network.server_outer,
                    &mut server,
                    &network.client_routing,
                    &network.client_link,
                );
                let mut cx = Context::from_waker(network.client_outer.waker());
                assert!(poll_client!($client, network.flow, cx).is_pending());
                deliver_to_server(&network.server_routing, &network.server_link);
            }};
        }
        for round in 0..100 {
            $tick!();
            if $client.with_driver(|driver| {
                handshake_complete!(*driver, ClientRoot, ClientChoices, Parts, Role::Client)
            }) && handshake_complete!(*server, ServerRoot, ServerChoices, Parts, Role::Server)
            {
                break;
            }
            assert!(round < 99);
        }
    };
}

#[test]
fn selected_empty_write_keeps_the_budget_wait_until_ack_or_held_drop() {
    macro_rules! check {
        ($family:ident, $config:ident) => {
            for cancel in [true, false] {
                budget_client!($family, $config, NonZeroUsize::MIN, client, tick);
                let task = Arc::new(Count::default());
                let (held, _reader) = client
                    .with_stream_access(|access| {
                        let HeldStream::Bidirectional { writer, reader } = access
                            .open_held(Directionality::Bidirectional, None)
                            .unwrap()
                        else {
                            unreachable!()
                        };
                        let mut write = StreamWriter::new(access.writer(&writer).unwrap());
                        let mut data = &b"xy"[..];
                        assert!(matches!(
                            Pin::new(&mut write).poll_write(
                                &mut Context::from_waker(Waker::noop()),
                                &mut data,
                                &()
                            ),
                            Poll::Ready(Ok(Some(_)))
                        ));
                        assert_eq!(data, b"y");
                        assert!(
                            Pin::new(&mut write)
                                .poll_write(
                                    &mut Context::from_waker(&Waker::from(task.clone())),
                                    &mut data,
                                    &()
                                )
                                .is_pending()
                        );
                        (writer, reader)
                    })
                    .unwrap();
                assert_eq!(Arc::strong_count(&task), 2);
                client
                    .with_stream_access(|access| {
                        let mut write = StreamWriter::new(access.writer(&held).unwrap());
                        assert!(matches!(
                            Pin::new(&mut write).poll_write(
                                &mut Context::from_waker(Waker::noop()),
                                &mut &b""[..],
                                &()
                            ),
                            Poll::Ready(Ok(None))
                        ));
                    })
                    .unwrap();
                assert_eq!(Arc::strong_count(&task), 2);
                assert_eq!(task.wakes(), 0);
                if cancel {
                    drop(held);
                    assert_eq!(Arc::strong_count(&task), 1);
                }
                for _ in 0..100 {
                    tick!();
                }
                assert_eq!(task.wakes(), usize::from(!cancel));
            }
        };
    }
    check!(LockedStreamSetFamily, LockedStreamSetConfig);
    check!(OwnedStreamSetFamily, OwnedStreamSetConfig);
}

#[test]
fn selected_input_panic_passes_the_ack_turn_while_the_holder_lives() {
    use sakuya_connection::v1::{
        send::SendTypes,
        streams::{
            StreamSet,
            send::{StreamSetFrameSummary, StreamSummary},
        },
    };
    use sakuya_stream_v1::send::flow_control::SharedSendBufferBudget;
    use sakuya_var_int::VarInt;

    struct Input;
    impl bytes::Buf for Input {
        fn remaining(&self) -> usize {
            2000
        }
        fn has_remaining(&self) -> bool {
            panic!("checking the input")
        }
        fn chunk(&self) -> &[u8] {
            unreachable!()
        }
        fn advance(&mut self, _: usize) {
            unreachable!()
        }
    }

    macro_rules! check {
        ($family:ident, $config:ident) => {{
            let room =
                NonZeroUsize::new(2 * (SharedSendBufferBudget::PIECE_OVERHEAD + 16)).unwrap();
            budget_client!($family, $config, room, client, tick);
            let [a, b] = core::array::from_fn(|_| Arc::new(Count::default()));
            let held = client
                .with_stream_access(|access| {
                    let streams: [_; 4] = core::array::from_fn(|_| {
                        let HeldStream::Bidirectional { writer, reader } = access
                            .open_held(Directionality::Bidirectional, None)
                            .unwrap()
                        else {
                            unreachable!()
                        };
                        (writer, reader)
                    });
                    for (writer, _) in &streams[..2] {
                        let mut write = StreamWriter::new(access.writer(writer).unwrap());
                        let mut data = &[1; 16][..];
                        assert!(matches!(
                            Pin::new(&mut write).poll_write(
                                &mut Context::from_waker(Waker::noop()),
                                &mut data,
                                &()
                            ),
                            Poll::Ready(Ok(Some(_)))
                        ));
                        assert!(data.is_empty());
                    }
                    access.writer(&streams[0].0).unwrap().close().unwrap();
                    for ((writer, _), task) in streams[2..].iter().zip([&a, &b]) {
                        let mut write = StreamWriter::new(access.writer(writer).unwrap());
                        assert!(
                            Pin::new(&mut write)
                                .poll_write(
                                    &mut Context::from_waker(&Waker::from(task.clone())),
                                    &mut &[1; 16][..],
                                    &()
                                )
                                .is_pending()
                        );
                    }
                    streams
                })
                .unwrap();
            assert_eq!((a.wakes(), b.wakes()), (0, 0));
            // Send both pieces, then acknowledge only the first. Retaining
            // the second prevents an empty-budget broadcast.
            tick!();
            client
                .with_streams(|set, publish| {
                    StreamSet::<_, SendTypes<ClientChoices, Parts>, _>::on_frame_delivered(
                        set,
                        publish,
                        StreamSetFrameSummary::Stream(StreamSummary {
                            stream_id: held[0].0.stream_id(),
                            offset: VarInt::ZERO,
                            len: 16,
                            fin: true,
                        }),
                    );
                })
                .unwrap();
            assert_eq!((a.wakes(), b.wakes()), (1, 0));
            client
                .with_stream_access(|access| {
                    let mut write = StreamWriter::new(access.writer(&held[2].0).unwrap());
                    let panic = catch_unwind(AssertUnwindSafe(|| {
                        let _ = Pin::new(&mut write).poll_write(
                            &mut Context::from_waker(&Waker::from(a.clone())),
                            &mut Input,
                            &(),
                        );
                    }))
                    .unwrap_err();
                    assert_eq!(panic.downcast_ref::<&str>(), Some(&"checking the input"));
                })
                .unwrap();
            assert_eq!((a.wakes(), b.wakes()), (1, 1));
            client
                .with_stream_access(|access| {
                    let mut write = StreamWriter::new(access.writer(&held[3].0).unwrap());
                    let mut data = &[1; 16][..];
                    assert!(matches!(
                        Pin::new(&mut write).poll_write(
                            &mut Context::from_waker(&Waker::from(b.clone())),
                            &mut data,
                            &()
                        ),
                        Poll::Ready(Ok(Some(_)))
                    ));
                    assert!(data.is_empty());
                })
                .unwrap();
            assert_eq!(b.wakes(), 1);
            drop(held);
        }};
    }
    check!(LockedStreamSetFamily, LockedStreamSetConfig);
    check!(OwnedStreamSetFamily, OwnedStreamSetConfig);
}
