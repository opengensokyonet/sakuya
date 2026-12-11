//! Send 1-RTT stream data again after the original datagram was lost.

use std::{
    task::{Context, Waker},
    time::Duration,
};

use sakuya_connection::protocol::StreamResetsOfParts;
use sakuya_connection::v1::{
    CloseCauseOf,
    component_events::SendIntentsChanged,
    pto::ProbeTimeout,
    send::SendTypes,
    send_planning::{DriverLinkPathPlannerOf, PublisherOf, SendStrategyPublisher},
    streams::{
        StreamReaderCredential, StreamSet, StreamWriterCredential, StreamsOf,
        native_set::{DriverStreamSetOf, StreamSetPositions},
    },
};
use sakuya_stream_v1::send_options::destination::AnyActiveLinkPath;
use sakuya_wire_v1::stream_id::Directionality;

use super::*;

type Intent = <Parts as StreamSetPositions>::Intent;
type ClientPath = LogicalPath<ClientChoices, Parts>;
type ClientLink = LinkPath<ClientChoices, Parts>;
type ClientRecovery = sakuya_connection::kind::Recovery<ClientChoices, Parts>;
type ClientLayer = Established<ClientChoices, Parts>;
type ServerLayer = Established<ServerChoices, Parts>;
type Publisher<T> = SendStrategyPublisher<PublisherOf<T, Parts>>;

macro_rules! stream_set {
    ($choices:ty, $method:ident [$($parameters:tt)*]; $($arg:expr),+ $(,)?) => {
        <StreamsOf<$choices, Parts> as StreamSet<
            CloseCauseOf<$choices, Parts>,
            SendTypes<$choices, Parts>,
            StreamResetsOfParts<Parts>,
        >>::$method $($parameters)* ($($arg),+)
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

        let client_layer = KeyAddress::<ClientRoot, ClientRoot>::child::<ClientLayer, _>(());
        let server_layer = KeyAddress::<ServerRoot, ServerRoot>::child::<ServerLayer, _>(());
        let client_link = KeyAddress::<ClientRoot, ClientRoot>::below::<ClientPath, _, _>(
            SoleLogicalPath,
            KeyAddress::child::<ClientLink, _>(cl.clone()),
        );
        let recovery = KeyAddress::<ClientRoot, ClientRoot>::below::<ClientPath, _, _>(
            SoleLogicalPath,
            KeyAddress::below::<ClientLink, _, _>(
                cl.clone(),
                KeyAddress::child::<ClientRecovery, _>(()),
            ),
        );
        let mut cx = Context::from_waker(Waker::noop());
        let writer = client
            .operate(&client_layer, |view| {
                let list_pat![set, publisher] =
                    view.into_fields::<List![DriverStreamSetOf<ClientChoices, Parts>, Publisher<ClientChoices>]>();
                let set = set.streams_mut();
                let publish = publisher.publisher_mut();
                let stream = stream_set!(ClientChoices, open_held [::<Intent, _>];
                    set, publish, Directionality::Bidirectional, None,
                )
                    .expect("the server grants streams");
                let writer = StreamWriterCredential::new(stream);
                let mut input = Bytes::from_static(DATA);
                assert!(matches!(
                    stream_set!(ClientChoices, poll_write [::<Intent, _, _>];
                        set, publish,
                        &writer,
                        &mut cx,
                        &mut input,
                        &Default::default(),
                        &AnyActiveLinkPath,
                    ),
                    Poll::Ready(Ok(_))
                ));
                assert!(input.is_empty());
                stream_set!(ClientChoices, close [::<Intent, _>]; set, publish, &writer).unwrap();
                assert!(publisher.take_changed().is_some());
                writer
            })
            .unwrap()
            .expect("the client has an established layer");
        client
            .operate(&client_link, |view| {
                let planner =
                    ViewField::<DriverLinkPathPlannerOf<ClientChoices, Parts>>::into_field(view);
                v1::operations::WakeLinkPlanners::<
                    ClientChoices,
                    Parts,
                    SendIntentsChanged,
                    HandshakeConfirmation,
                >::wake(std::iter::once(planner));
            })
            .unwrap()
            .expect("the client has a sending path");

        let backoff = |client: &mut ConnectionDriver<ClientDriver>| {
            client
                .operate(&recovery, |view| {
                    ViewField::<ProbeTimeout<Duration>>::field(&view).backoff()
                })
                .unwrap()
                .expect("the client has recovery state")
        };
        let acknowledged = |client: &mut ConnectionDriver<ClientDriver>, cx: &mut Context<'_>| {
            client
                .operate(&client_layer, |view| {
                    let set =
                        ViewField::<DriverStreamSetOf<ClientChoices, Parts>>::into_field(view)
                            .streams_mut();
                    stream_set!(ClientChoices, poll_all_acknowledged []; set, &writer, cx)
                })
                .unwrap()
                .expect("the client has an established layer")
        };

        let sent_at = common::now() + ms(1);
        advance_to(sent_at);
        assert!(co.poll(client).is_pending());
        let original = common::take_sent();
        assert_eq!(original.len(), 1);
        assert_eq!(original[0].1[0] & 0x80, 0, "the lost packet was 1-RTT");
        assert_eq!(backoff(client), 0);
        assert!(acknowledged(client, &mut cx).is_pending());

        let mut received = None;
        for elapsed in 1..=3_000 {
            advance_to(sent_at + ms(elapsed));
            assert!(co.poll(client).is_pending());
            let sent = common::take_sent();
            if backoff(client) == 0 {
                assert!(sent.is_empty(), "the stream cannot be resent before PTO");
            }
            for (_, datagram) in sent {
                assert_eq!(datagram[0] & 0x80, 0, "the retransmission was 1-RTT");
                sr.deliver(datagram, sl);
            }
            poll_and_deliver(so, server, cr, cl);
            if received.is_none() {
                received = server
                    .operate(&server_layer, |view| {
                        let list_pat![set, publisher] = view.into_fields::<
                            List![DriverStreamSetOf<ServerChoices, Parts>, Publisher<ServerChoices>],
                        >();
                        let set = set.streams_mut();
                        let stream = match stream_set!(ServerChoices, poll_accept_held []; set, &mut cx, Directionality::Bidirectional) {
                            Poll::Ready(stream) => stream.expect("the server is still connected"),
                            Poll::Pending => return None,
                        };
                        assert_eq!(stream, writer.stream_id());
                        let reader = StreamReaderCredential::new(stream);
                        let publish = publisher.publisher_mut();
                        let Poll::Ready(Ok(Some(data))) = stream_set!(ServerChoices, poll_read_chunk [::<Intent, _>];
                            set, publish, &reader, &mut cx, NonZeroUsize::new(DATA.len()).unwrap(),
                        ) else {
                            panic!("the server received the retransmitted stream");
                        };
                        assert!(matches!(
                            stream_set!(ServerChoices, poll_read_chunk [::<Intent, _>];
                                set, publish, &reader, &mut cx, NonZeroUsize::MIN,
                            ),
                            Poll::Ready(Ok(None))
                        ));
                        Some(data)
                    })
                    .unwrap()
                    .expect("the server has an established layer");
                if received.is_some() {
                    assert!(backoff(client) > 0, "PTO preceded stream delivery");
                }
            }
            if matches!(acknowledged(client, &mut cx), Poll::Ready(Ok(()))) {
                break;
            }
        }
        let data = received.expect("the server received the stream after PTO");
        assert_eq!(bytes::Buf::chunk(&data), DATA);
        assert!(matches!(acknowledged(client, &mut cx), Poll::Ready(Ok(()))));
        assert_eq!(backoff(client), 0, "the ACK reset the sending path's PTO");
    });
}
