use std::{
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};

use bytes::Bytes;
use nitori_driver::structure::KeyAddress;
use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
use nitori_sync::{IntoShared, SyncShare};
use sakuya_connection::{
    kind::{LinkPath, LogicalPath},
    prelude::*,
    share::SoleLogicalPath,
};

use super::{
    ClientChoices, Parts,
    common::{self, ms},
    fixtures::{poll_now, ready},
    loopback::{Options, Run, handshake},
    stream_io::{exchange_measurement, read_now},
};

/// Give this test a scoped role change so it runs the link path's reactions.
mod client {
    pub type Q = sakuya_v1_test_client::Composition<crate::ClientChoices>;
}

pub(super) use client::Q as ClientDriver;

fn set_role(run: &Run, settling: Option<Duration>) {
    use nitori_hetero::list_pat;
    type Path = LogicalPath<ClientChoices, Parts>;
    type Link = LinkPath<ClientChoices, Parts>;

    let at = Path::below(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::child::<Link, _>(run.client_link.clone()),
    );
    run.client
        .borrow_mut()
        .operate_named(|mut operations| {
            operations.change_role(&at, |steps| {
                let ((active_changed, expiry_changed), notify) =
                    steps.next(|list_pat![id, active, expiry]| {
                        let mut active_changed = false;
                        if let Some(until) = settling {
                            if let Some(active) = active {
                                active_changed = active.clear_if(&id);
                            }
                            (active_changed, expiry.set_settling(until).is_some())
                        } else {
                            if let Some(active) = active {
                                active_changed = !active.is_active(&id);
                                active.set(Some(id));
                            }
                            (active_changed, expiry.clear_settling().is_some())
                        }
                    });
                let ((), notify) = notify.next(|mut firing| {
                    if active_changed {
                        firing.fire(());
                    }
                });
                notify.next(|mut firing| {
                    if expiry_changed {
                        firing.fire(());
                    }
                });
            })
        })
        .unwrap()
        .unwrap()
        .expect("the client link path still exists");
}

exchange_measurement!(measure_exchanges_on_the_locked_stream_set);

fn fins(id: sakuya_wire_v1::stream_id::StreamId) -> usize {
    use common::events::{SharedRecorded, shared_recorded};
    use sakuya_connection::v1::events::DataMovedAdditionalInfo;
    use sakuya_wire_v1::role::Role;

    shared_recorded(Role::Client)
        .iter()
        .filter(|event| {
            matches!(event, SharedRecorded::StreamDataMoved(moved)
                if moved.stream_id == id
                    && moved.additional_info == Some(DataMovedAdditionalInfo::FinSet))
        })
        .count()
}

#[test]
fn shared_connection_defers_stream_events_until_unlock() {
    handshake(Options::default(), |run| {
        let Poll::Ready(Ok(layer)) = poll_now(run.client_handle.established()) else {
            return false;
        };
        let (mut writer, _reader) = layer.try_open_bi().unwrap();
        let id = writer.stream_id();
        let before = fins(id);
        run.client_handle
            .lend_connection::<nitori_driver::nitori_hetero::List![], (), _>(|_| {
                writer.close().unwrap();
                assert_eq!(fins(id), before);
            });
        assert_eq!(fins(id), before + 1);
        true
    });
}

#[test]
fn direct_owner_defers_stream_events_until_the_outer_loan_ends() {
    handshake(Options::default(), |run| {
        let Poll::Ready(Ok(layer)) = poll_now(run.client_handle.established()) else {
            return false;
        };
        let (mut writer, _reader) = layer.try_open_bi().unwrap();
        let id = writer.stream_id();
        let before = fins(id);
        run.client.borrow_mut().with_driver(|driver| {
            writer.close().unwrap();
            assert_eq!(fins(id), before);
            driver
                .lend::<_, nitori_driver::nitori_hetero::List![], _>(
                    &nitori_driver::structure::KeyAddress::here(),
                    |_| (),
                )
                .unwrap();
            assert_eq!(fins(id), before);
        });
        assert_eq!(fins(id), before + 1);
        true
    });
}

#[test]
fn direct_operation_defers_stream_events_until_the_tree_is_released() {
    handshake(Options::default(), |run| {
        let Poll::Ready(Ok(layer)) = poll_now(run.client_handle.established()) else {
            return false;
        };
        let (mut writer, _reader) = layer.try_open_bi().unwrap();
        let id = writer.stream_id();
        let before = fins(id);
        run.client
            .borrow_mut()
            .operate_named(|_| {
                writer.close().unwrap();
                assert_eq!(fins(id), before);
            })
            .unwrap();
        assert_eq!(fins(id), before + 1);
        true
    });
}

#[test]
fn direct_poll_defers_stream_events_from_a_packet_callback() {
    use sakuya_wire_v1::role::Role;

    handshake(Options::default(), |run| {
        if !run.confirmed() {
            return false;
        }
        let layer = ready(run.client_handle.established()).unwrap();
        let (mut send, _response) = layer.try_open_bi().unwrap();
        let (mut writer, _reader) = layer.try_open_bi().unwrap();
        ready(send.write_all_unpin(Bytes::from_static(b"ping"), ())).unwrap();
        let id = writer.stream_id();
        let before = fins(id);
        common::events::on_packet_sent(Role::Client, move || {
            writer.close().unwrap();
            assert_eq!(fins(id), before);
        });
        assert!(
            common::Outer::new()
                .poll(run.client_driver.borrow_mut().as_mut().unwrap())
                .is_pending()
        );
        assert_eq!(fins(id), before + 1);
        true
    });
}

/// A request and its answer on a stream through the shared connection
/// of the locked set: the layer's handle opens and accepts it.
#[test]
fn a_client_and_a_server_exchange_a_request_and_its_answer_through_the_connection() {
    let mut client_stream = None;
    let mut server_layer = None;
    let mut server_stream = None;
    let (mut request, mut answer) = (Vec::new(), Vec::new());
    let mut answered = false;
    let mut done = false;
    handshake(Options::default(), |run| {
        if client_stream.is_none()
            && let Poll::Ready(Ok(layer)) = poll_now(run.client_handle.established())
        {
            let (mut writer, reader) = layer.try_open_bi().expect("the server grants streams");
            ready(writer.write_all_unpin(Bytes::from_static(b"ping"), ())).expect("written");
            writer.close().expect("the request ends");
            client_stream = Some((writer, reader));
        }
        if server_layer.is_none()
            && let Poll::Ready(layer) = run.server_established()
        {
            server_layer = Some(layer);
        }
        if server_stream.is_none()
            && let Some(layer) = &server_layer
            && let Poll::Ready(stream) = poll_now(layer.accept_bi())
        {
            server_stream = Some(stream.expect("the client's stream is accepted"));
        }
        if let Some((writer, reader)) = &mut server_stream
            && !answered
            && read_now!(reader, request)
        {
            ready(writer.write_all_unpin(Bytes::from_static(b"pong"), ())).expect("written");
            writer.close().expect("the answer ends");
            answered = true;
        }
        if let Some((_, reader)) = &mut client_stream
            && !done
        {
            done = read_now!(reader, answer);
        }
        done
    });
    assert!(done, "the client read the answer's end within 3 s");
    assert_eq!(request, b"ping");
    assert_eq!(answer, b"pong");
}

/// The client's strategy ends the intent of a stream's data when the
/// client's link path changes role: the intent goes back to the stream,
/// whose destination falls back and publishes it again at once, and the
/// data reaches the server. While the link path is settling the data waits
/// with the strategy; it is the return to the active role that ends it.
/// The client's strategy keeps only what is published through its intake,
/// as the locked set publishes.
#[test]
fn a_stream_intent_the_strategy_ends_is_published_again_and_its_data_arrives() {
    let mut step = 0;
    let mut client_stream = None;
    let mut published = (0, 0);
    let mut server_layer = None;
    let mut server_stream = None;
    let mut read = Vec::new();
    let mut done = false;
    handshake(Options::default(), |run| {
        let Poll::Ready(Ok(client)) = poll_now(run.client_handle.established()) else {
            return false;
        };
        match step {
            0 => set_role(run, Some(common::now() + ms(60_000))),
            1 => {
                common::ending::end_at_next_role_change("Stream {");
                let (mut writer, reader) = client.try_open_bi().expect("the server grants streams");
                ready(writer.write_all_unpin(Bytes::from_static(b"hello"), ()))
                    .expect("the data is written");
                writer.close().expect("the stream ends");
                client_stream = Some((writer, reader));
                published.0 = common::ending::published("Stream {");
                set_role(run, None);
            }
            2 => published.1 = common::ending::published("Stream {"),
            _ => {}
        }
        step += 1;
        if server_layer.is_none()
            && let Poll::Ready(layer) = run.server_established()
        {
            server_layer = Some(layer);
        }
        if server_stream.is_none()
            && let Some(layer) = &server_layer
            && let Poll::Ready(stream) = poll_now(layer.accept_bi())
        {
            server_stream = Some(stream.expect("the client's stream is accepted"));
        }
        if let Some((_, reader)) = &mut server_stream
            && !done
        {
            done = read_now!(reader, read);
        }
        done
    });
    assert!(
        published.0 > 0,
        "the data's intent is published while settling"
    );
    assert_eq!(
        published.1,
        2 * published.0,
        "each intent ended is published again at once"
    );
    assert!(done, "the server read the stream's end within 3 s");
    assert_eq!(read, b"hello");
}

/// The client's reader is shared, and a copy of it reads the answer.
#[test]
fn a_client_and_a_server_exchange_a_request_and_its_answer_with_a_shared_reader() {
    let mut client_stream = None;
    let mut server_layer = None;
    let mut server_stream = None;
    let (mut request, mut answer) = (Vec::new(), Vec::new());
    let mut answered = false;
    let mut done = false;
    handshake(Options::default(), |run| {
        if client_stream.is_none()
            && let Poll::Ready(Ok(layer)) = poll_now(run.client_handle.established())
        {
            let (mut writer, reader) = layer.try_open_bi().expect("the server grants streams");
            ready(writer.write_all_unpin(Bytes::from_static(b"ping"), ())).expect("written");
            writer.close().expect("the request ends");
            client_stream = Some((writer, IntoShared::<SyncShare>::into_shared(reader)));
        }
        if server_layer.is_none()
            && let Poll::Ready(layer) = run.server_established()
        {
            server_layer = Some(layer);
        }
        if server_stream.is_none()
            && let Some(layer) = &server_layer
            && let Poll::Ready(stream) = poll_now(layer.accept_bi())
        {
            server_stream = Some(stream.expect("the client's stream is accepted"));
        }
        if let Some((writer, reader)) = &mut server_stream
            && !answered
            && read_now!(reader, request)
        {
            ready(writer.write_all_unpin(Bytes::from_static(b"pong"), ())).expect("written");
            writer.close().expect("the answer ends");
            answered = true;
        }
        if let Some((_, reader)) = &mut client_stream
            && !done
        {
            let mut clone = reader.clone();
            done = read_now!(clone, answer);
        }
        done
    });
    assert!(done, "the client read the answer's end within 3 s");
    assert_eq!(request, b"ping");
    assert_eq!(answer, b"pong");
}

#[derive(Default)]
struct CountingWake(AtomicUsize);

impl Wake for CountingWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn switching_back_to_an_active_link_path_does_not_revive_its_ping() {
    use super::loopback::ClientRoot;
    use nitori_driver::{driver::ViewField, request::NodeRequest};
    use sakuya_connection::{kind::ConnectionRequest, v1::send::PendingProbePings};
    use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind::ApplicationData;

    handshake(Options::default(), |run| {
        if !run.confirmed() {
            return false;
        }
        let here = KeyAddress::<ClientRoot, ClientRoot>::here();
        let at = LogicalPath::<ClientChoices, Parts>::below(
            SoleLogicalPath,
            KeyAddress::child::<LinkPath<ClientChoices, Parts>, _>(run.client_link.clone()),
        );
        let pending = || {
            run.client
                .borrow_mut()
                .operate(&at, |view| {
                    ViewField::<PendingProbePings>::field(&view).is_pending(ApplicationData)
                })
                .unwrap()
                .unwrap()
        };
        run.client
            .borrow_mut()
            .operate(&here, |view| {
                view.requests.push(NodeRequest::new(
                    here.clone(),
                    ConnectionRequest::PingPath {
                        path: SoleLogicalPath,
                    },
                ));
            })
            .unwrap()
            .unwrap();
        assert!(pending());
        set_role(run, Some(common::now() + ms(60_000)));
        assert!(!pending());
        set_role(run, None);
        assert!(!pending());
        true
    });
}

#[test]
fn cancelling_one_accept_leaves_the_other_registered() {
    let mut tested = false;
    handshake(Options::default(), |run| {
        let Poll::Ready(Ok(layer)) = poll_now(run.client_handle.established()) else {
            return false;
        };
        let wake = Arc::new(CountingWake::default());
        let waker = Waker::from(wake.clone());
        let mut cx = Context::from_waker(&waker);
        let mut kept = Box::pin(layer.accept_uni());
        let mut cancelled = Box::pin(layer.accept_uni());
        assert!(kept.as_mut().poll(&mut cx).is_pending());
        assert!(cancelled.as_mut().poll(&mut cx).is_pending());
        drop(cancelled);
        assert_eq!(Arc::strong_count(&wake), 3);
        drop(kept);
        assert_eq!(Arc::strong_count(&wake), 2);
        tested = true;
        true
    });
    assert!(tested);
}
