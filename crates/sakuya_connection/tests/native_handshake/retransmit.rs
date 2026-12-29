//! Send 1-RTT stream data again after the original datagram was lost.

use sakuya_connection::v1::application_handles::stream::LocalSend as _;
use std::{
    cell::RefCell,
    pin::Pin,
    sync::atomic::Ordering,
    task::{Context, Waker},
    time::Duration,
};

use kasen_handshake::role;
use nitori_io::{PollWriteExt as _, ReadChunkHostExt as _};
use sakuya_connection::prelude::*;
use sakuya_connection::v1::{
    CloseCauseOf,
    close_request::DatagramAcceptance,
    component_events::SendIntentsChanged,
    pto::ProbeTimeout,
    send_planning::{DriverLinkPathPlannerOf, PublisherOf, SendStrategyPublisher},
    streams::{
        StreamsOf,
        native_set::{DriverStreamSetOf, StreamSetPositions},
    },
};
use sakuya_test_support::lent_layer::LentLayer;

use super::*;

type Intent = <Parts as StreamSetPositions>::Intent;
type ClientPath = LogicalPath<ClientChoices, Parts>;
type ClientLink = LinkPath<ClientChoices, Parts>;
type ClientRecovery = sakuya_connection::kind::Recovery<ClientChoices, Parts>;
type ClientLayer = Established<ClientChoices, Parts>;
type ServerLayer = Established<ServerChoices, Parts>;
type Publisher<T> = SendStrategyPublisher<PublisherOf<T, Parts>>;

type Streams<'a, T> =
    LentLayer<'a, StreamsOf<T, Parts>, PublisherOf<T, Parts>, CloseCauseOf<T, Parts>>;

/// The entry to the established layer of `$driver`, a connection of the
/// choices `$choices` in a cell.
macro_rules! streams_of {
    ($driver:expr, $choices:ty) => {
        Streams::<$choices>::new(|op| {
            let _ = $driver
                .borrow_mut()
                .operate(&Established::<$choices, Parts>::at(), |view| {
                    let list_pat![set, publisher] = view
                        .into_fields::<List![DriverStreamSetOf<$choices, Parts>, Publisher<$choices>]>();
                    op(set.streams_mut(), publisher.publisher_mut());
                });
        })
    };
}

#[test]
fn a_lost_one_rtt_stream_is_retransmitted_after_pto_and_acknowledged() {
    const DATA: &[u8] = b"retransmit this stream";

    with_native_handshake_drivers(|client, co, cr, cl, server, sr, sl, so| {
        // Let the final handshake acknowledgments settle before dropping application data.
        let settle = common::now();
        for elapsed in 0..=50 {
            advance_to(settle + ms(elapsed));
            poll_and_deliver(co, client, sr, sl);
            poll_and_deliver(so, server, cr, cl);
        }

        let client_layer = ClientLayer::at();
        let server_layer = ServerLayer::at();
        let client_count = client
            .operate(&client_layer, |view| {
                ViewField::<DriverStreamSetOf<ClientChoices, Parts>>::into_field(view)
                    .construction_count()
            })
            .unwrap()
            .unwrap();
        let server_count = server
            .operate(&server_layer, |view| {
                ViewField::<DriverStreamSetOf<ServerChoices, Parts>>::into_field(view)
                    .construction_count()
            })
            .unwrap()
            .unwrap();
        assert_eq!(client_count.load(Ordering::Relaxed), 0);
        assert_eq!(server_count.load(Ordering::Relaxed), 0);
        let client_link = ClientPath::below(
            SoleLogicalPath,
            KeyAddress::child::<ClientLink, _>(cl.clone()),
        );
        let recovery = ClientPath::below(
            SoleLogicalPath,
            KeyAddress::below::<ClientLink, _, _>(
                cl.clone(),
                KeyAddress::child::<ClientRecovery, _>(()),
            ),
        );
        let mut cx = Context::from_waker(Waker::noop());
        let client = RefCell::new(client);
        let server = RefCell::new(server);
        let client_streams = streams_of!(client, ClientChoices);
        let server_streams = streams_of!(server, ServerChoices);

        let (mut writer, _reader) = client_streams
            .try_open_bi::<Intent, role::Client>()
            .expect("the server grants streams");
        let mut input = Bytes::from_static(DATA);
        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, &mut input, &()),
            Poll::Ready(Ok(_))
        ));
        assert!(input.is_empty());
        writer.close().unwrap();
        let stream = writer.stream_id();
        client
            .borrow_mut()
            .operate(&client_layer, |view| {
                let publisher = ViewField::<Publisher<ClientChoices>>::into_field(view);
                assert!(publisher.take_changed().is_some());
            })
            .unwrap()
            .expect("the client has an established layer");
        assert_eq!(client_count.load(Ordering::Relaxed), 1);
        assert_eq!(server_count.load(Ordering::Relaxed), 0);
        client
            .borrow_mut()
            .operate(&client_link, |view| {
                let planner =
                    ViewField::<DriverLinkPathPlannerOf<ClientChoices, Parts>>::into_field(view);
                v1::operations::WakeLinkPlanners::<
                    ClientChoices,
                    Parts,
                    SendIntentsChanged,
                    DatagramAcceptance,
                >::wake(std::iter::once(planner));
            })
            .unwrap()
            .expect("the client has a sending path");

        let backoff = || {
            client
                .borrow_mut()
                .operate(&recovery, |view| {
                    ViewField::<ProbeTimeout<Duration>>::field(&view).backoff()
                })
                .unwrap()
                .expect("the client has recovery state")
        };
        let mut acknowledged = || poll_now(writer.confirmation());

        let sent_at = common::now() + ms(1);
        advance_to(sent_at);
        assert!(co.poll(&mut **client.borrow_mut()).is_pending());
        let original = common::take_sent();
        assert_eq!(original.len(), 1);
        assert_eq!(original[0].1[0] & 0x80, 0, "the lost packet was 1-RTT");
        assert_eq!(backoff(), 0);
        assert!(acknowledged().is_pending());

        let mut received = None;
        let mut accepting = server_streams.accept_bi::<Intent, role::Server>();
        for elapsed in 1..=3_000 {
            advance_to(sent_at + ms(elapsed));
            assert!(co.poll(&mut **client.borrow_mut()).is_pending());
            let sent = common::take_sent();
            if backoff() == 0 {
                assert!(sent.is_empty(), "the stream cannot be resent before PTO");
            }
            for (_, datagram) in sent {
                assert_eq!(datagram[0] & 0x80, 0, "the retransmission was 1-RTT");
                sr.deliver(datagram, sl);
            }
            poll_and_deliver(so, &mut **server.borrow_mut(), cr, cl);
            // Wait for the incoming frame to construct the receiving set.
            // Calling accept before that would construct it ourselves.
            if received.is_none()
                && server_count.load(Ordering::Relaxed) != 0
                && let Poll::Ready(accepted) = poll_now(&mut accepting)
            {
                let (reply, mut reader) = accepted.expect("the server is still connected");
                assert_eq!(reply.stream_id(), stream);
                let Poll::Ready(Ok(Some(data))) =
                    poll_now(reader.read_chunk_unpin(NonZeroUsize::new(DATA.len()).unwrap()))
                else {
                    panic!("the server received the retransmitted stream");
                };
                assert!(matches!(
                    poll_now(reader.read_chunk_unpin(NonZeroUsize::MIN)),
                    Poll::Ready(Ok(None))
                ));
                assert!(backoff() > 0, "PTO preceded stream delivery");
                // Both halves stay held, so that the server sends nothing on
                // the stream.
                received = Some((data, reply, reader));
            }
            if matches!(acknowledged(), Poll::Ready(Ok(_))) {
                break;
            }
        }
        let (data, _reply, _reader) = received.expect("the server received the stream after PTO");
        assert_eq!(bytes::Buf::chunk(&data.chunk), DATA);
        assert_eq!(client_count.load(Ordering::Relaxed), 1);
        assert_eq!(server_count.load(Ordering::Relaxed), 1);
        assert!(matches!(acknowledged(), Poll::Ready(Ok(_))));
        assert_eq!(backoff(), 0, "the ACK reset the sending path's PTO");
    });
}
