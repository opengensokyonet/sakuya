use std::{num::NonZeroUsize, task::Poll, time::Duration};

use bytes::Bytes;
use kasen_handshake::engine::HandshakeError;
use nitori_driver::structure::KeyAddress;
use nitori_hetero::{List, list_pat};
use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
use sakuya_connection::{
    kind::{LinkPath, LogicalPath},
    prelude::*,
    role::LinkPathRole,
    share::SoleLogicalPath,
    v1::{
        CloseCauseOf,
        advancing::ConnectionExporter,
        application_handles::{connection::ExporterOf, established_layer::TryOpenStreamError},
        close::LocalCloseCause,
        close_packet::ClosePacket,
        events::{CloseTrigger, EventInitiator},
        keys::{HandshakeKeys, InitialKeys},
    },
};
use sakuya_packet_protection_ring::RingBackend;
use sakuya_stream_v1::{
    connection::{AbortCause, CloseReason, ImmediateClose, LayerEnd},
    receive::read::ReadError,
    send::{finish::CloseError, write::WriteError},
};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel, role::Role, transport_error::TransportErrorCode,
};

use super::{
    ClientChoices, Parts,
    common::{self, events::Recorded},
    fixtures::{Waiting, panicked, poll_now, ready},
    loopback::{ClientRoot, Options, Run, handshake, panic_on_client_send},
};

struct ClosingEvents {
    client: Vec<Recorded>,
    server: Vec<Recorded>,
}

impl ClosingEvents {
    fn recorded() -> Self {
        Self {
            client: common::events::recorded(Role::Client),
            server: common::events::recorded(Role::Server),
        }
    }
}

fn peer_closed(run: &Run) -> bool {
    run.server_handle().is_some_and(|server| {
        matches!(poll_now(server.closed()), Poll::Ready(CloseReason::Peer(_)))
    })
}

fn discarded_keys(events: &[Recorded]) -> Vec<(EncryptionLevel, Role)> {
    events
        .iter()
        .filter_map(|event| match event {
            Recorded::KeyDiscarded(key) => Some((key.level, key.sender)),
            _ => None,
        })
        .collect()
}

fn closing_with_handshake_receive_keys(run: &Run) -> Duration {
    type Path = LogicalPath<ClientChoices, Parts>;
    type Link = LinkPath<ClientChoices, Parts>;
    let link = KeyAddress::<ClientRoot, ClientRoot>::below::<Path, _, _>(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::child::<Link, _>(run.client_link.clone()),
    );
    let mut client = run.client.borrow_mut();
    let (role, sealed) = client
        .operate(&link, |view| {
            let list_pat![role, packet] =
                view.into_fields::<List![LinkPathRole<Duration>, ClosePacket]>();
            (*role, packet.is_sealed())
        })
        .unwrap()
        .expect("the closing link still exists");
    let LinkPathRole::Closing(deadline) = role else {
        panic!("the client is closing: {role:?}");
    };
    assert!(sealed, "the peer received the client's sealed close packet");

    client
        .operate(&KeyAddress::<ClientRoot, ClientRoot>::here(), |view| {
            let list_pat![initial, handshake, exporter] = view.into_fields::<List![
                InitialKeys<RingBackend>,
                HandshakeKeys<RingBackend>,
                ConnectionExporter<ExporterOf<ClientChoices>>,
            ]>();
            assert!(matches!(initial, InitialKeys::Discarded));
            assert!(matches!(handshake, HandshakeKeys::ReceiveOnly(_)));
            assert!(exporter.exporter().is_none());
        })
        .unwrap()
        .expect("the client's root is still closing");
    deadline
}

fn assert_initial_keys_retired(events: &[Recorded]) {
    let discarded = discarded_keys(events);
    assert_eq!(discarded.len(), 2, "{discarded:?}");
    for sender in [Role::Client, Role::Server] {
        assert!(discarded.contains(&(EncryptionLevel::Initial, sender)));
    }
}

fn assert_client_close_key_events(closing: &[Recorded], ended: &[Recorded]) {
    use EncryptionLevel::Handshake;
    use Role::{Client, Server};

    // The client retires both Initial keys with its first Handshake packet (RFC 9001 §4.9.1).
    let handshake = closing
        .iter()
        .position(|event| {
            matches!(
                event,
                Recorded::Sent {
                    level: Handshake,
                    number: 0,
                    whole: true
                }
            )
        })
        .expect("the client sent its first Handshake packet");
    let closed = closing
        .iter()
        .position(|event| matches!(event, Recorded::Closed { .. }))
        .expect("the client wrote the TLS close");
    assert!(handshake < closed, "{closing:#?}");
    assert!(discarded_keys(&closing[..handshake]).is_empty());
    let after_first_send = &closing[handshake + 1..closed];
    let next_packet = after_first_send
        .iter()
        .position(|event| matches!(event, Recorded::Sent { .. } | Recorded::Received { .. }))
        .unwrap_or(after_first_send.len());
    assert_initial_keys_retired(&after_first_send[..next_packet]);
    assert!(discarded_keys(&after_first_send[next_packet..]).is_empty());
    assert_eq!(discarded_keys(&closing[closed..]), [(Handshake, Client)]);
    assert!(ended.starts_with(closing), "{ended:#?}");
    assert_eq!(
        discarded_keys(&ended[closing.len()..]),
        [(Handshake, Server)]
    );
}

struct TlsClose {
    deadline: Duration,
    events: ClosingEvents,
}

fn run_tls_alert() -> (Run, ClosingEvents) {
    let mut close: Option<TlsClose> = None;
    let mut checked_last_tick = false;
    let run = handshake(
        Options {
            root_seed: 3,
            ..Options::default()
        },
        |run| {
            if run.client_ended() {
                let close = close.as_ref().expect("the server received a close");
                assert!(
                    checked_last_tick,
                    "the receive keys were present just before expiry"
                );
                assert_eq!(common::now(), close.deadline);
                return true;
            }
            if !peer_closed(run) {
                return false;
            }
            let deadline = closing_with_handshake_receive_keys(run);
            let close = close.get_or_insert_with(|| {
                assert!(
                    !run.server_ended,
                    "the server stays alive when it starts draining"
                );
                TlsClose {
                    deadline,
                    events: ClosingEvents::recorded(),
                }
            });
            assert_eq!(deadline, close.deadline);
            assert!(common::now() < deadline);
            checked_last_tick = common::now() + common::ms(1) == deadline;
            false
        },
    );
    let closing = close.expect("the server received a close").events;
    assert_client_close_key_events(&closing.client, &common::events::recorded(Role::Client));
    (run, closing)
}

#[test]
fn a_client_that_fails_to_verify_the_server_closes_with_the_alert() {
    let (run, closing) = run_tls_alert();
    let reason = ready(run.client_handle.closed());
    let CloseReason::Local(cause) = reason else {
        panic!("the client closed for a local reason: {reason:?}");
    };
    let LocalCloseCause::Handshake(error @ HandshakeError::Alert { .. }) = &*cause else {
        panic!("the client closed with a TLS alert: {cause:?}");
    };
    let alert = error.alert().expect("the failure carries an alert").get();
    let peer = ready(run.server_handle().unwrap().closed());
    let CloseReason::Peer(ImmediateClose::Transport(close)) = peer else {
        panic!("the server received a transport close: {peer:?}");
    };
    assert_eq!(close.code, TransportErrorCode::crypto_error(alert));
    assert_eq!(
        close.code.get().get(),
        0x0100 + u64::from(alert),
        "CRYPTO_ERROR with the alert"
    );
    // a Frame Type of 0
    assert_eq!(close.frame_type, None);
    assert!(
        ready(run.client_handle.exporter()).is_err(),
        "the handshake never supplied an exporter"
    );
    let first_handshake = closing
        .server
        .iter()
        .position(|event| {
            matches!(
                event,
                Recorded::Received {
                    level: EncryptionLevel::Handshake,
                    number: 0,
                    whole: true
                }
            )
        })
        .expect("the server processed the client's first Handshake packet");
    let peer_close = closing
        .server
        .iter()
        .position(|event| matches!(event, Recorded::Closed { .. }))
        .expect("the server starts draining");
    assert!(first_handshake < peer_close);
    // The server retires both Initial keys on processing that packet (RFC 9001 §4.9.1).
    assert!(discarded_keys(&closing.server[..first_handshake]).is_empty());
    assert_initial_keys_retired(&closing.server[first_handshake..peer_close]);
    assert_eq!(
        discarded_keys(&closing.server[peer_close..]),
        [
            (EncryptionLevel::Handshake, Role::Server),
            (EncryptionLevel::Handshake, Role::Client),
            (EncryptionLevel::OneRtt, Role::Server),
        ]
    );
    // each side's events say who closed and why, once
    let closed = |role| {
        common::events::recorded(role)
            .into_iter()
            .filter(|event| matches!(event, Recorded::Closed { .. }))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        closed(Role::Client),
        [Recorded::Closed {
            initiator: EventInitiator::Local,
            trigger: CloseTrigger::Error,
        }]
    );
    assert_eq!(
        closed(Role::Server),
        [Recorded::Closed {
            initiator: EventInitiator::Remote,
            trigger: CloseTrigger::PeerClose,
        }]
    );
}

#[test]
fn a_client_that_only_closes_discards_its_receiving_halves_when_its_closing_period_ends() {
    let (run, _) = run_tls_alert();
    assert!(run.client_ended(), "the client's closing period ended");
}

#[test]
fn an_application_close_is_an_event_on_both_sides() {
    let mut asked = false;
    let mut closing_events = None;
    handshake(Options::default(), |run| {
        if !asked && run.client_confirmed() {
            asked = true;
            run.client_handle.close(common::AppClose(7));
        }
        if peer_closed(run) {
            closing_events = Some(ClosingEvents::recorded());
            true
        } else {
            false
        }
    });
    // the client, closing, drops the sending half of its 1-RTT keys; the
    // server, draining, both
    let closing = closing_events.expect("the server saw the close");
    let one_rtt_discarded = |events: &[Recorded]| {
        discarded_keys(events)
            .into_iter()
            .filter_map(|(level, sender)| (level == EncryptionLevel::OneRtt).then_some(sender))
            .collect::<Vec<_>>()
    };
    assert_eq!(one_rtt_discarded(&closing.client), [Role::Client]);
    assert_eq!(
        one_rtt_discarded(&closing.server),
        [Role::Server, Role::Client]
    );
    let closed = |role| {
        common::events::recorded(role)
            .into_iter()
            .filter(|event| matches!(event, Recorded::Closed { .. }))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        closed(Role::Client),
        [Recorded::Closed {
            initiator: EventInitiator::Local,
            trigger: CloseTrigger::Application,
        }]
    );
    assert_eq!(
        closed(Role::Server),
        [Recorded::Closed {
            initiator: EventInitiator::Remote,
            trigger: CloseTrigger::PeerClose,
        }]
    );
}
/// A client completes the handshake and
/// opens a stream; then its link ends. The connection ends at once, with
/// the link's end as its reason, which the layer and the stream report
/// too, and the client sends nothing more.
#[test]
fn a_client_whose_link_ends_reports_the_end_everywhere_and_sends_nothing_more() {
    let mut stream = None;
    let mut layer = None;
    let mut sent_before_end = None;
    let run = handshake(Options::default(), |run| {
        if stream.is_none()
            && let Poll::Ready(established) = poll_now(run.client_handle.established())
        {
            let established = established.expect("the client's handshake completed");
            stream = Some(
                established
                    .try_open_bi()
                    .expect("the server grants streams"),
            );
            layer = Some(established);
            sent_before_end = Some(run.client_sent.len());
            common::end_link(&run.client_link);
        }
        run.client_ended()
    });
    assert!(run.client_ended(), "the client's connection ended");
    assert_eq!(
        Some(run.client_sent.len()),
        sent_before_end,
        "nothing is sent once the link ended"
    );
    let link_ended = |reason: &CloseReason<CloseCauseOf<ClientChoices, Parts>>| {
        matches!(
            reason,
            CloseReason::Local(cause) if matches!(**cause, LocalCloseCause::LinkEnded(()))
        )
    };
    let closed = ready(run.client_handle.closed());
    assert!(link_ended(&closed), "{closed:?}");
    let layer = layer.expect("the client's layer");
    assert!(matches!(
        ready(layer.ended()),
        LayerEnd::ConnectionClosed(reason) if link_ended(&reason)
    ));
    let (mut writer, _) = stream.expect("the client's stream");
    let Poll::Ready(Err(error)) = poll_now(writer.write_all_unpin(Bytes::from_static(b"late"), ()))
    else {
        panic!("the write fails at once");
    };
    assert!(
        matches!(
            error.host_error(),
            Some(WriteError::LayerEnded { source })
                if matches!(source.end(), LayerEnd::ConnectionClosed(reason) if link_ended(reason))
        ),
        "{error:?}"
    );
}

/// Over the tests' in-memory link, a client completes the handshake and
/// waits on its layer: to read a stream, to write past the stream's limit,
/// to open a stream past the server's limit, and to accept one. Then a
/// poll of the client's connection panics, the host catches the panic and
/// drops the driver, which runs no end action: every wait that was pending
/// is woken and ends with the layer's end, the driver's panic.
#[test]
fn a_panic_in_the_clients_poll_ends_every_wait_on_its_streams() {
    let maximum = NonZeroUsize::new(64).expect("not zero");
    let mut layer = None;
    let mut read = None;
    let mut write = None;
    let mut open = None;
    let mut accept = None;
    let mut others = Vec::new();
    let run = handshake(Options::default(), |run| {
        if run.client_panicked() {
            return true;
        }
        if layer.is_some() {
            return false;
        }
        let Poll::Ready(Ok(client)) = poll_now(run.client_handle.established()) else {
            return false;
        };
        let (mut writer, mut reader) = client.try_open_bi().expect("the server grants streams");
        // the server grants four bidirectional streams
        for _ in 0..3 {
            others.push(client.try_open_bi().expect("the server grants streams"));
        }
        let mut reading = Waiting::new(async move { reader.read_chunk_unpin(maximum).await });
        // past the 16 KiB the server grants the stream
        let mut writing = Waiting::new(async move {
            writer
                .write_all_unpin(Bytes::from(vec![7; 20_000]), ())
                .await
        });
        let mut opening = Waiting::new(client.open_bi_owned());
        let mut accepting = Waiting::new(client.accept_bi_owned());
        assert!(reading.poll().is_pending(), "the server sent nothing");
        assert!(writing.poll().is_pending(), "the stream's limit holds it");
        assert!(opening.poll().is_pending(), "the server's limit holds it");
        assert!(accepting.poll().is_pending(), "the server opened nothing");
        panic_on_client_send();
        (read, write, open, accept) =
            (Some(reading), Some(writing), Some(opening), Some(accepting));
        layer = Some(client);
        false
    });
    assert!(run.client_panicked(), "the client's poll panicked");
    let (mut read, mut write, mut open, mut accept) = (
        read.expect("waits"),
        write.expect("waits"),
        open.expect("waits"),
        accept.expect("waits"),
    );
    assert!(matches!(
        ready(run.client_handle.closed()),
        CloseReason::Aborted(AbortCause::Panicked)
    ));
    let layer = layer.expect("the client's layer");
    assert!(panicked(&ready(layer.ended())));
    for (wait, wakes) in [
        ("read", read.wakes()),
        ("write", write.wakes()),
        ("open", open.wakes()),
        ("accept", accept.wakes()),
    ] {
        assert!(wakes > 0, "the {wait} is woken");
    }
    let Poll::Ready(Err(error)) = read.poll() else {
        panic!("the read ends");
    };
    assert!(
        matches!(&error, ReadError::LayerEnded { source } if panicked(source.end())),
        "{error:?}"
    );
    let Poll::Ready(Err(error)) = write.poll() else {
        panic!("the write ends");
    };
    assert!(
        matches!(error.host_error(), Some(WriteError::LayerEnded { source }) if panicked(source.end())),
        "{error:?}"
    );
    assert!(matches!(open.poll(), Poll::Ready(Err(error)) if panicked(error.end())));
    assert!(matches!(accept.poll(), Poll::Ready(Err(error)) if panicked(error.end())));
    // every later operation reports the end at once
    let (mut writer, _) = others.pop().expect("a stream");
    assert!(matches!(
        writer.close(),
        Err(CloseError::LayerEnded { source }) if panicked(source.end())
    ));
    assert!(matches!(
        layer.try_open_uni(),
        Err(TryOpenStreamError::LayerEnded { source }) if panicked(source.end())
    ));
}
