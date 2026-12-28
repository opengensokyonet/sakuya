//! The connection, not the component chooser, determines which early inputs survive.

use super::*;
use kasen_handshake::client::checks::encrypted_extensions::EarlyDataOutcome;
use sakuya_connection::{
    shared::SharedConnectionDriver,
    v1::{
        application_handles::stream::StreamWriter,
        continuation::{ContinueFrom, Start},
        streams::{
            locked::LockedStreamSetFamily,
            native_set::StreamSetPositions,
            owner::{HeldReader, HeldStream, HeldWriter, SelectedStreams, StreamStart},
            send::StreamIntent,
        },
    },
};
use sakuya_stream_v1::connection::LayerEnd;
use sakuya_wire_v1::{encryption_level::EncryptionLevel, stream_id::Directionality};
use std::{num::NonZeroUsize, pin::Pin};

type Early = SelectedStreams<LateChoices, Parts, OwnedStreamSetFamily>;
type Intent = <Parts as StreamSetPositions>::Intent;

struct Keep {
    used: bool,
}

impl ContinueFrom<LateChoices, Parts, Early> for Keep {
    type Next = Early;

    fn continue_from(
        self,
        previous: Option<Early>,
        _: &mut Start<'_, LateChoices, Parts>,
    ) -> Early {
        let prior = previous.expect("even an unused early selection must survive acceptance");
        let active = std::cell::Cell::new(None);
        let next = prior.map::<OwnedStreamSetFamily>(
            |config, intake| {
                assert!(active.replace(Some(false)).is_none());
                StreamStart { config, intake }
            },
            |set| {
                assert!(active.replace(Some(true)).is_none());
                set
            },
        );
        assert_eq!(active.get(), Some(self.used));
        next
    }
}

// Only selected after the connection has reported rejection to the host.
struct ReplaceRejected;

impl ContinueFrom<LateChoices, Parts, Early> for ReplaceRejected {
    type Next = SelectedStreams<LateChoices, Parts, LockedStreamSetFamily>;

    fn continue_from(
        self,
        previous: Option<Early>,
        start: &mut Start<'_, LateChoices, Parts>,
    ) -> Self::Next {
        assert!(
            previous.is_none(),
            "a rejected stream set cannot be inherited"
        );
        SelectedStreams::new(
            Default::default(),
            start.intake::<LockedStreamSetFamily, StreamIntent<Urgency>, Intent>(),
        )
    }
}

struct Held {
    writer: HeldWriter<LateChoices, Parts>,
    reader: HeldReader<LateChoices, Parts>,
}

fn first_stream(stream: HeldStream<LateChoices, Parts>) -> Held {
    let HeldStream::Bidirectional { writer, reader } = stream else {
        panic!("the bidirectional stream must have both halves")
    };
    assert_eq!(writer.stream_id(), reader.stream_id());
    assert_eq!(writer.stream_id().index(), 0);
    assert!(writer.end().is_none() && reader.end().is_none());
    Held { writer, reader }
}

fn write<W>(writer: &mut W, mut bytes: &[u8], finish: bool)
where
    W: StreamSendOptions<Parameters = Urgency, Destination = AnyActiveLinkPath>
        + CloseStream
        + Unpin
        + nitori_call::Receiver<Family = W>
        + nitori_io::Write<
            sakuya_stream_v1::send_options::SendOptions<Urgency, AnyActiveLinkPath>,
            Report = (),
        >,
{
    let mut writer = StreamWriter::new(writer);
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(matches!(
        Pin::new(&mut writer).poll_write(&mut cx, &mut bytes, &()),
        Poll::Ready(Ok(_))
    ));
    assert!(bytes.is_empty());
    if finish {
        assert!(writer.close().is_ok());
    }
}

#[test]
fn accepted_early_stream_is_continued_by_the_original_writer() {
    resume(EarlyDataOutcome::Accepted, true);
}

#[test]
fn accepted_unused_selection_moves_only_the_start_and_opens_its_first_stream_later() {
    resume(EarlyDataOutcome::Accepted, false);
}

#[test]
fn rejected_early_stream_ends_and_a_different_set_starts_at_stream_zero() {
    resume(EarlyDataOutcome::Rejected, true);
}

fn resume(expected: EarlyDataOutcome, write_early: bool) {
    let clock = tls_clock();
    let client_store = client_tickets(&clock);
    let server_store = server_tickets(&clock);
    let target = ServerTarget::from_host_name("example.com").unwrap();
    let scope = version_resumption_scope(sakuya_wire_v1::header::VERSION);
    drop(loopback::handshake_with_configurations(
        client_configuration_with_tickets(&clock, 1, client_store.clone()),
        server_configuration_with_tickets(&clock, server_store.clone()),
        extension,
        |_| {
            let Some(ticket) = client_store.take(&target, &scope) else {
                return false;
            };
            assert!(ticket.early_data);
            client_store.store(&target, &scope, ticket);
            true
        },
    ));

    common::reset_links();
    events::reset();
    advance_to(ms(0));
    let (client_link, server_link) = (link(), link());
    let (client_route, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let input = args::<LateChoices, Parts>(
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &client_route,
        first_local(&CLIENT_CID, 0xc1),
    );
    let started = LateClient::connection(
        TestClock,
        list![input, extension::<()>(Role::Client)],
        SoleLogicalPath,
        TestLink(client_link.clone()),
    );
    let mut tls: DirectFunction<LateClient> =
        client_configuration_with_tickets(&clock, 1, client_store)
            .run_direct(HandshakeIo::new(started.handshake));
    let shared = Rc::new(RefCell::new(started.driver));
    let observer = ConnectionHandle::new(shared.clone());
    let mut client = Running::new(SharedConnectionDriver::new(shared));
    let outer = Outer::new();
    let mut cx = Context::from_waker(outer.waker());
    let early = until("early writes", || poll_client!(client, tls, cx));
    assert_eq!(early.unwrap(), Selection::EarlyWrite);
    let mut client = client
        .select(
            UseStreams::<OwnedStreamSetFamily>::new(Default::default()),
            InDriver,
        )
        .unwrap();
    let mut first = until("client first flight", || {
        assert!(poll_client!(client, tls, cx).is_pending());
        let packets = common::take_sent();
        if packets.is_empty() {
            Poll::Pending
        } else {
            Poll::Ready(packets)
        }
    });
    let Poll::Ready(Ok(Some(old))) = poll_now(observer.early()) else {
        panic!("the client offered an early layer")
    };
    assert!(poll_now(old.ended()).is_pending());
    let held = write_early.then(|| {
        let held = client
            .with_stream_access(|access| {
                let held = first_stream(
                    access
                        .open_held(Directionality::Bidirectional, None)
                        .unwrap(),
                );
                let mut writer = access
                    .writer(&held.writer)
                    .expect("the original writer belongs to the early set");
                write(&mut writer, b"early/", false);
                held
            })
            .expect("the early layer can write");
        until("a real 0-RTT stream packet before any server reply", || {
            assert!(poll_client!(client, tls, cx).is_pending());
            first.extend(common::take_sent());
            if events::recorded(Role::Client).iter().any(|event| {
                matches!(
                    event,
                    events::Recorded::Sent {
                        level: EncryptionLevel::ZeroRtt,
                        whole: true,
                        ..
                    }
                )
            }) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        });
        held
    });

    // Both runs retain their original server ticket store. Only one
    // server advertises a lower DATAGRAM limit than the client remembered.
    let mut server_extension = extension(Role::Server);
    if expected == EarlyDataOutcome::Rejected {
        server_extension.transport_parameters =
            list![Some(MaxDatagramFrameSize::new(VarInt::from_u32(1200)))];
    }
    let (server_route, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let started = new_server(
        args::<ServerChoices, Parts>(
            ServerOnlyStart::new(common::TestNewTokenIssuer),
            AddressValidation::NotValidated,
            server_capacities(),
            FirstFlight::Datagrams(
                first
                    .into_iter()
                    .map(|(_, bytes)| arrived(bytes, &server_link))
                    .collect(),
            ),
            receiver,
            &server_route,
            first_local(&SERVER_CID, 0x5e),
        ),
        server_extension,
        TestLink(server_link.clone()),
    );
    let mut server = driving::share(
        started,
        server_configuration_with_tickets(&clock, server_store),
        |driver| Rc::new(RefCell::new(driver)),
    );
    let handle = ConnectionHandle::new(server.connection);
    let server_outer = Outer::new();
    let mut poll_server = || {
        assert!(server_outer.poll(&mut server.driver).is_pending());
        deliver(&client_route, &client_link);
    };
    let established = until("established selection", || {
        poll_server();
        let step = poll_client!(client, tls, cx);
        deliver(&server_route, &server_link);
        step
    });
    assert_eq!(established.unwrap(), Selection::Established);
    let Poll::Ready(Ok(facts)) = poll_now(observer.handshake_completed()) else {
        panic!("the client must publish the handshake result before selection")
    };
    assert_eq!(facts.early_data, expected);

    // The two successors have different static types. Both use the same
    // transport and ticket reader through to the peer's receipt of FIN.
    macro_rules! check_peer {
        ($running:ident, $expected_bytes:expr) => {{
            let mut step = || {
                poll_server();
                assert!(poll_client!($running, tls, cx).is_pending());
                deliver(&server_route, &server_link);
            };
            let layer = until("the server's established layer", || {
                step();
                poll_now(handle.established())
            })
            .unwrap();
            let (_response, mut reader) = until("the client's stream", || {
                step();
                poll_now(layer.accept_bi())
            })
            .unwrap();
            let mut observed = Vec::new();
            until("all stream bytes and FIN", || {
                step();
                match poll_now(reader.read_chunk_unpin(NonZeroUsize::new(64).unwrap())) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Ok(Some(segment))) => {
                        observed.extend_from_slice(&segment.chunk);
                        Poll::Pending
                    }
                    Poll::Ready(Ok(None)) => Poll::Ready(()),
                    Poll::Ready(Err(error)) => panic!("stream read failed: {error:?}"),
                }
            });
            assert_eq!(observed, $expected_bytes);
            assert_eq!(
                reader.received_zero_rtt(),
                write_early && expected == EarlyDataOutcome::Accepted
            );
            let Poll::Ready(Ok(current)) = poll_now(observer.established()) else {
                panic!("the client must have an established layer")
            };
            assert_eq!(
                old.reach().id() == current.reach().id(),
                expected == EarlyDataOutcome::Accepted
            );
        }};
    }
    let datagrams = UseDatagrams::<QueueFamily>::new(Default::default());
    match facts.early_data {
        EarlyDataOutcome::Accepted => {
            let mut client = client
                .select(Keep { used: write_early }, datagrams)
                .unwrap();
            let live = client
                .with_stream_access(|access| {
                    let live = held.unwrap_or_else(|| {
                        first_stream(
                            access
                                .open_held(Directionality::Bidirectional, None)
                                .unwrap(),
                        )
                    });
                    assert!(access.reader(&live.reader).is_some());
                    let mut writer = access
                        .writer(&live.writer)
                        .expect("map must preserve both the active set and its layer's identity");
                    write(&mut writer, b"later", true);
                    live
                })
                .expect("the selected stream set");
            let expected_bytes: &[u8] = if write_early {
                b"early/later"
            } else {
                b"later"
            };
            check_peer!(client, expected_bytes);
            assert!(live.writer.end().is_none() && live.reader.end().is_none());
            drop(live);
            assert!(poll_now(old.ended()).is_pending());
        }
        EarlyDataOutcome::Rejected => {
            let mut client = client.select(ReplaceRejected, datagrams).unwrap();
            let end = until("the old layer ends", || {
                poll_server();
                assert!(poll_client!(client, tls, cx).is_pending());
                deliver(&server_route, &server_link);
                poll_now(old.ended())
            });
            assert!(matches!(end, LayerEnd::ZeroRttRejected));
            let rejected = held.expect("the client opened an early stream");
            assert!(matches!(
                rejected.writer.end(),
                Some(LayerEnd::ZeroRttRejected)
            ));
            assert!(matches!(
                rejected.reader.end(),
                Some(LayerEnd::ZeroRttRejected)
            ));
            let fresh = client
                .with_stream_access(|access| {
                    let new = first_stream(
                        access
                            .open_held(Directionality::Bidirectional, None)
                            .unwrap(),
                    );
                    assert_eq!(new.writer.stream_id(), rejected.writer.stream_id());
                    assert_eq!(new.reader.stream_id(), rejected.reader.stream_id());
                    assert!(access.writer(&rejected.writer).is_none());
                    assert!(access.reader(&rejected.reader).is_none());
                    new
                })
                .expect("a fresh locked set after rejection");
            // Dropping both old halves must not reclaim the new stream
            // with the same number. Borrow again to flush any pending returns.
            assert!(matches!(
                rejected.writer.end(),
                Some(LayerEnd::ZeroRttRejected)
            ));
            assert!(matches!(
                rejected.reader.end(),
                Some(LayerEnd::ZeroRttRejected)
            ));
            drop(rejected);
            client
                .with_stream_access(|access| {
                    assert!(access.reader(&fresh.reader).is_some());
                    let mut writer = access
                        .writer(&fresh.writer)
                        .expect("the new writer is still live");
                    write(&mut writer, b"fresh", true);
                })
                .expect("the new layer remains accessible");
            check_peer!(client, b"fresh");
        }
        EarlyDataOutcome::NotOffered => panic!("the client sent early stream data"),
    }
}
