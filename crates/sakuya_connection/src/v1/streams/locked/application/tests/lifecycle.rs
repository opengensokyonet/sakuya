use super::*;

/// The client's bidirectional stream 0: its request is acknowledged, and
/// the reader's read of the answer's end reclaims it while the application
/// still holds both handles. The reader then returns the same end again,
/// and a write reports that the stream was closed. A stream of this side
/// lets the peer open no more streams.
#[test]
fn a_reclaimed_stream_leaves_its_handles_with_their_last_results() {
    let (mut set, layer, intake, mut publish) = client(100, 1000);
    let (mut writer, mut reader) = layer.try_open_bi().expect("a stream");
    now(writer.write_all_unpin(Bytes::from_static(b"ping"), ())).expect("written");
    writer.close().expect("open");
    send_and_acknowledge(&mut set, &mut publish, &writer);
    assert_eq!(
        writer.share.part.lock().sender.terminal_state(),
        Some(SendTerminalState::DataRecvd)
    );
    assert!(!is_reclaimed(&set, 0), "the answer was not read");
    lent(&mut set)
        .on_stream_frame(&mut publish, EncryptionLevel::OneRtt, fin_frame(0, 0, 4))
        .expect("the answer");
    intake.published();
    let maximum = NonZeroUsize::new(64).expect("not zero");
    let chunk = now(reader.read_chunk_unpin(maximum))
        .expect("read")
        .expect("data")
        .chunk;
    assert_eq!(*chunk, [7; 4]);
    assert!(!is_reclaimed(&set, 0), "the end was not read");
    assert_eq!(now(reader.read_chunk_unpin(maximum)).expect("read"), None);
    assert!(is_reclaimed(&set, 0));
    assert!(
        !intake
            .published()
            .iter()
            .any(|key| matches!(key, StreamIntentKey::MaxStreams(_))),
        "a stream of this side gives the peer no more streams"
    );

    // what the handles hold is only the last result
    assert_eq!(now(reader.read_chunk_unpin(maximum)).expect("read"), None);
    let mut writer = writer.with_send_options(Urgency::default(), AnyActiveLinkPath);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        Pin::new(&mut writer).poll_write(&mut cx, &mut Bytes::from_static(b"more"), &()),
        Poll::Ready(Err(WriteError::Closed))
    ));
    assert!(matches!(
        now(writer.confirmation()),
        Ok(crate::v1::application_handles::stream::SendConfirmation {
            end: sakuya_stream_v1::send::ConfirmedEnd::Fin,
            ..
        })
    ));
    // a late frame of the stream is ignored
    lent(&mut set)
        .on_stream_frame(&mut publish, EncryptionLevel::OneRtt, fin_frame(0, 0, 4))
        .expect("ignored");
    assert!(is_reclaimed(&set, 0));
    drop((writer, reader));
    assert!(is_reclaimed(&set, 0));
    assert_eq!(intake.published(), []);
}

/// A unidirectional stream of this side has only its sending part: once
/// its data and FIN are acknowledged, it is reclaimed, and the peer gets no
/// more streams for it.
#[test]
fn a_unidirectional_stream_of_this_side_is_reclaimed_once_acknowledged() {
    let (mut set, layer, intake, mut publish) = client(100, 1000);
    let mut writer = layer.try_open_uni().expect("a stream");
    now(writer.write_all_unpin(Bytes::from_static(b"data"), ())).expect("written");
    writer.close().expect("open");
    intake.published();
    send_and_acknowledge(&mut set, &mut publish, &writer);
    assert!(is_reclaimed(&set, 2));
    for directionality in [
        Directionality::Bidirectional,
        Directionality::Unidirectional,
    ] {
        assert_eq!(
            lock(&set.shared.set).ledger.max_streams(directionality),
            None
        );
    }
    assert!(
        !intake
            .published()
            .iter()
            .any(|key| matches!(key, StreamIntentKey::MaxStreams(_)))
    );
}

/// The peer's stream 1 with its final size known and the answer
/// acknowledged: dropping the reader without reading reclaims it, and the
/// peer may open one more stream.
#[test]
fn dropping_the_reader_of_a_received_stream_reclaims_it() {
    let (mut set, layer, intake, mut publish) = client(100, 1000);
    lent(&mut set)
        .on_stream_frame(&mut publish, EncryptionLevel::OneRtt, fin_frame(1, 0, 5))
        .expect("taken");
    let (mut writer, reader) = now(layer.accept_bi()).expect("stream 1");
    writer.close().expect("open");
    send_and_acknowledge(&mut set, &mut publish, &writer);
    assert!(!is_reclaimed(&set, 1), "the reader is still there");
    intake.published();
    drop(reader);
    assert!(is_reclaimed(&set, 1));
    assert_eq!(
        intake.published(),
        [StreamIntentKey::MaxStreams(Directionality::Bidirectional)]
    );
    assert_eq!(
        lock(&set.shared.set)
            .ledger
            .max_streams(Directionality::Bidirectional),
        Some(count(4))
    );
    drop(writer);
    assert_eq!(intake.published(), [], "the done writer gives nothing up");
}

/// A close that waits for a loan moves the stream's end after the data the
/// loan brings.
#[test]
fn the_end_moves_after_the_data_a_close_waited_for() {
    use DataLocation::Application;

    let events = Recording::default();
    let (_set, layer, _intake, _publish) = made_with(
        Role::Client,
        None::<kasen_handshake::extension::alpn::ProtocolName<Bytes>>,
        100,
        1000,
        1000,
        events.clone(),
    );
    let (writer, _reader) = layer.try_open_bi().expect("a stream");
    let mut writer = IntoShared::<SyncShare>::into_shared(writer);
    let mut other = writer.clone();
    events.taken();
    let written = Pin::new(&mut writer).poll_write_lent(
        &mut Context::from_waker(Waker::noop()),
        NonZeroUsize::new(10).expect("a few"),
        |lent| {
            other.close().expect("open");
            assert_eq!(events.taken(), [], "the end is not known yet");
            lent.buffer().put_bytes(1, 4);
            Ok::<_, ()>(Filled {
                value: (),
                options: (),
            })
        },
    );
    assert!(matches!(
        written,
        Poll::Ready(Ok(Some(nitori_io::LentOutcome::Kept(_))))
    ));
    let fin = Some(DataMovedAdditionalInfo::FinSet);
    assert_eq!(
        events.taken(),
        [
            moved(0, 0, 4, Application, None),
            moved(0, 4, 0, Application, fin)
        ]
    );
}

/// The client's stream 0, from its opening to its reclaim: each part leaves
/// idle as this side's; the write and the close move the data and the end
/// to the transport; the first supply sends the data, the second the FIN,
/// and the acknowledgment of the FIN, the peer's, receives it all. The
/// peer's answer and its FIN arrive at once; the read of the data moves it
/// to the application, the read of the end reads the part, and the stream
/// is reclaimed with both parts' last states.
#[test]
fn a_stream_of_this_side_gives_each_change_of_its_parts_and_its_data() {
    use DataLocation::{Application, Transport};
    use EventInitiator::{Local, Remote};
    use ReceiveStreamState as R;
    use SendStreamState as S;

    let events = Recording::default();
    let (mut set, layer, _intake, mut publish) = made_with(
        Role::Client,
        None::<kasen_handshake::extension::alpn::ProtocolName<Bytes>>,
        100,
        1000,
        1000,
        events.clone(),
    );
    let (mut writer, mut reader) = layer.try_open_bi().expect("a stream");
    assert_eq!(
        events.taken(),
        [
            sending(0, None, Some(S::Ready), Local),
            receiving(0, None, Some(R::Recv), Local),
        ]
    );
    now(writer.write_all_unpin(Bytes::from_static(b"ping"), ())).expect("written");
    assert_eq!(events.taken(), [moved(0, 0, 4, Application, None)]);

    let data = supplied(&mut set, 0);
    assert_eq!(
        events.taken(),
        [sending(0, Some(S::Ready), Some(S::Send), Local)]
    );
    writer.close().expect("open");
    assert_eq!(
        events.taken(),
        [moved(
            0,
            4,
            0,
            Application,
            Some(DataMovedAdditionalInfo::FinSet)
        )]
    );
    writer.close().expect("closed already");
    assert_eq!(events.taken(), [], "a second close moves nothing");
    let fin = supplied(&mut set, 0);
    assert_eq!(fin.len(), 1);
    assert!(fin[0].fin);
    assert_eq!(
        events.taken(),
        [sending(0, Some(S::Send), Some(S::DataSent), Local)]
    );
    for summary in data.into_iter().chain(fin) {
        lent(&mut set).on_frame_delivered(&mut publish, StreamSetFrameSummary::Stream(summary));
    }
    assert_eq!(
        events.taken(),
        [sending(0, Some(S::DataSent), Some(S::DataRecvd), Remote)]
    );

    lent(&mut set)
        .on_stream_frame(&mut publish, EncryptionLevel::OneRtt, fin_frame(0, 0, 3))
        .expect("the answer");
    assert_eq!(
        events.taken(),
        [receiving(0, Some(R::Recv), Some(R::DataRecvd), Remote)]
    );
    let maximum = NonZeroUsize::new(64).expect("not zero");
    now(reader.read_chunk_unpin(maximum))
        .expect("read")
        .expect("data");
    assert_eq!(events.taken(), [moved(0, 0, 3, Transport, None)]);
    assert_eq!(now(reader.read_chunk_unpin(maximum)).expect("read"), None);
    assert_eq!(
        events.taken(),
        [
            receiving(0, Some(R::DataRecvd), Some(R::DataRead), Local),
            sending(0, Some(S::DataRecvd), None, Local),
            receiving(0, Some(R::DataRead), None, Local),
        ],
        "the read of the end gives no move, and reclaims the stream"
    );
    assert!(is_reclaimed(&set, 0));
    drop(writer);
    assert_eq!(events.taken(), [], "the done writer gives nothing up");
    drop(reader);
}

/// The peer's stream 1: its first frame makes both parts as the peer's;
/// reads move the data from where the earlier ones ended; the peer's reset
/// moves to the application with the read that first gives it, and a read
/// that gives it again moves nothing.
#[test]
fn a_stream_of_the_peer_gives_its_parts_as_the_peers_and_its_reset_once() {
    use DataLocation::Transport;
    use EventInitiator::{Local, Remote};
    use ReceiveStreamState as R;
    use SendStreamState as S;

    let events = Recording::default();
    let (mut set, layer, _intake, mut publish) = made_with(
        Role::Client,
        None::<kasen_handshake::extension::alpn::ProtocolName<Bytes>>,
        100,
        1000,
        1000,
        events.clone(),
    );
    lent(&mut set)
        .on_stream_frame(&mut publish, EncryptionLevel::OneRtt, stream_frame(1, 0, 6))
        .expect("taken");
    assert_eq!(
        events.taken(),
        [
            receiving(1, None, Some(R::Recv), Remote),
            sending(1, None, Some(S::Ready), Remote),
        ]
    );
    let (_writer, mut reader) = now(layer.accept_bi()).expect("stream 1");
    let four = NonZeroUsize::new(4).expect("not zero");
    now(reader.read_chunk_unpin(four))
        .expect("read")
        .expect("data");
    now(reader.read_chunk_unpin(four))
        .expect("read")
        .expect("data");
    assert_eq!(
        events.taken(),
        [
            moved(1, 0, 4, Transport, None),
            moved(1, 4, 2, Transport, None)
        ]
    );

    let reset = sakuya_wire_v1::frame::reset_stream::ResetStreamFrame::new(
        VarIntField::shortest(id(1)),
        VarIntField::shortest(ApplicationErrorCode::new(v(2))),
        VarIntField::shortest(v(10)),
    );
    lent(&mut set)
        .on_reset_stream(&mut publish, reset)
        .expect("taken");
    assert_eq!(
        events.taken(),
        [receiving(1, Some(R::Recv), Some(R::ResetRecvd), Remote)]
    );
    let maximum = NonZeroUsize::new(64).expect("not zero");
    assert!(matches!(
        now(reader.read_chunk_unpin(maximum)),
        Err(ReadError::Reset { .. })
    ));
    assert_eq!(
        events.taken(),
        [
            moved(
                1,
                6,
                0,
                Transport,
                Some(DataMovedAdditionalInfo::StreamReset)
            ),
            receiving(1, Some(R::ResetRecvd), Some(R::ResetRead), Local),
        ]
    );
    assert!(matches!(
        now(reader.read_chunk_unpin(maximum)),
        Err(ReadError::Reset { .. })
    ));
    assert_eq!(events.taken(), [], "the same reset again moves nothing");
}

/// With the default handle, which records nothing, the set gives nothing
/// and works as it does with one that records.
#[test]
fn a_set_without_events_reclaims_as_one_with_them() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    let mut writer = layer.try_open_uni().expect("a stream");
    now(writer.write_all_unpin(Bytes::from_static(b"data"), ())).expect("written");
    writer.close().expect("open");
    for summary in supplied(&mut set, 2) {
        lent(&mut set).on_frame_delivered(&mut publish, StreamSetFrameSummary::Stream(summary));
    }
    assert!(is_reclaimed(&set, 2));
}

// The set wakes acceptors after publishing the end and before visiting
// either direction. Hold the driver there while another thread observes.
#[test]
fn publication_covers_live_and_reclaimed_directions() {
    use crate::v1::application_handles::stream::{PeerReceive, ReadProgress, ResetWhen};
    use nitori_io::PollReadExt as _;
    struct Pause(mpsc::Sender<()>, Mutex<mpsc::Receiver<()>>);
    impl Wake for Pause {
        fn wake(self: Arc<Self>) {
            self.0.send(()).unwrap();
            self.1
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
        }
    }
    enum Scenario {
        Normal(LayerEnd<()>),
        PanicRepoll,
        PanicDrop,
    }
    for scenario in [
        Scenario::Normal(idle_end()),
        Scenario::Normal(LayerEnd::ZeroRttRejected),
        Scenario::PanicRepoll,
        Scenario::PanicDrop,
    ] {
        let cancel = matches!(scenario, Scenario::PanicDrop);
        for wait in [
            WriteWait::StreamCredit,
            WriteWait::ConnectionCredit,
            WriteWait::Admission,
        ] {
            let end = match &scenario {
                Scenario::Normal(end) => end.clone(),
                Scenario::PanicRepoll | Scenario::PanicDrop => idle_end(),
            };
            let (mut set, layer, intake, mut publish) = match wait {
                WriteWait::StreamCredit => client(100, 1000),
                WriteWait::ConnectionCredit => client(1000, 100),
                WriteWait::Admission => client_with_budget(1000, 1000, fixed(100)),
                _ => unreachable!(),
            };
            let (mut writer, mut reader) = layer.try_open_bi().unwrap();
            writer.close().unwrap();
            send_and_acknowledge(&mut set, &mut publish, &writer);
            lent(&mut set)
                .on_stream_frame(&mut publish, EncryptionLevel::OneRtt, fin_frame(0, 0, 4))
                .unwrap();
            assert!(
                now(reader.read_chunk_unpin(NonZeroUsize::MAX))
                    .unwrap()
                    .is_some()
            );
            assert!(
                now(reader.read_chunk_unpin(NonZeroUsize::MAX))
                    .unwrap()
                    .is_none()
            );
            assert!(is_reclaimed(&set, 0));
            let mut active = layer.try_open_bi().unwrap();
            let [(peer, p), (confirm, c), (stop, s), (read, r), (write, w)] =
                core::array::from_fn(|_| counting());
            now(active.0.write_all_unpin(Bytes::from(vec![1; 100]), ())).unwrap();
            assert!(
                Pin::new(&mut active.0)
                    .poll_write(&mut Context::from_waker(&w), &mut &b"x"[..], &())
                    .is_pending()
            );
            assert!(
                Pin::new(&mut active.1)
                    .poll_read(&mut Context::from_waker(&r), &mut Vec::new())
                    .is_pending()
            );
            assert!(
                active
                    .1
                    .poll_peer_reset(&mut Context::from_waker(&p), ResetWhen::Any)
                    .is_pending()
            );
            assert!(
                active
                    .0
                    .poll_confirmed(&mut Context::from_waker(&c))
                    .is_pending()
            );
            assert!(
                active
                    .0
                    .poll_stopped(&mut Context::from_waker(&s))
                    .is_pending()
            );
            drop((p, c, s, r, w));
            // A shared wait owns both a direction task and a registry task.
            let waiting = [peer, confirm, stop, read, write];
            assert!(waiting[..4].iter().all(|task| Arc::strong_count(task) == 2));
            assert_eq!(
                Arc::strong_count(&waiting[4]),
                if wait == WriteWait::StreamCredit {
                    2
                } else {
                    3
                },
                "{wait:?}"
            );
            let (started, observed) = mpsc::channel();
            let (resume, paused) = mpsc::channel();
            let task = Waker::from(Arc::new(Pause(started, Mutex::new(paused))));
            let mut accept = pin!(layer.accept_bi());
            assert!(poll_once(accept.as_mut(), &task).is_pending());
            let expected = LayerEndedError::new(end.clone());
            let observer = thread::spawn(move || {
                observed.recv_timeout(Duration::from_secs(5)).unwrap();
                let halves = if cancel {
                    // Only the waits may change while the driver is stopped.
                    let send = active.0.share.part.clone();
                    let receive = active.1.part.clone();
                    let shared = active.0.share.shared.clone();
                    let used = shared.send_buffer_budget.used();
                    assert!(used > 0);
                    let sending = send.lock().sender.send_state();
                    let receiving = receive.lock().receiver.receive_state();
                    intake.published();
                    drop(active);
                    assert_eq!(send.lock().sender.send_state(), sending);
                    assert_eq!(receive.lock().receiver.receive_state(), receiving);
                    assert_eq!(shared.send_buffer_budget.used(), used);
                    assert!(intake.published().is_empty());
                    None
                } else {
                    let cx = &mut Context::from_waker(Waker::noop());
                    let mut halves = [(writer, reader), active];
                    let (send, receive) = &mut halves[1];
                    assert!(matches!(
                        Pin::new(send).poll_write(cx, &mut &b"x"[..], &()),
                        Poll::Ready(Err(WriteError::LayerEnded { source })) if source == expected
                    ));
                    assert!(matches!(
                        Pin::new(receive).poll_read(cx, &mut Vec::new()),
                        Poll::Ready(Err(ReadError::LayerEnded { source })) if source == expected
                    ));
                    for (send, receive) in &mut halves {
                        assert_eq!(send.poll_confirmed(cx), Poll::Ready(Err(expected.clone())));
                        assert_eq!(
                            receive.poll_peer_end(cx),
                            Poll::Ready(Err(expected.clone()))
                        );
                        assert_eq!(receive.delivered_end(), Err(expected.clone()));
                        assert_eq!(receive.accounted_end(), Err(expected.clone()));
                        assert_eq!(receive.reading_ended(), Err(expected.clone()));
                        assert_eq!(
                            receive.poll_beyond(cx, v(0)),
                            Poll::Ready(Err(expected.clone()))
                        );
                        assert_eq!(
                            receive.poll_peer_reset(cx, ResetWhen::Any),
                            Poll::Ready(Err(expected.clone()))
                        );
                        assert_eq!(send.poll_final_size(cx), Poll::Ready(Err(expected.clone())));
                        assert_eq!(send.poll_stopped(cx), Poll::Ready(Err(expected.clone())));
                    }
                    Some(halves)
                };
                for (i, task) in waiting.iter().enumerate() {
                    assert_eq!(Arc::strong_count(task), 1, "{wait:?}, slot {i}");
                    assert_eq!(task.count(), 0, "{wait:?}, slot {i}");
                }
                resume.send(()).unwrap();
                (halves, waiting)
            });
            if !matches!(scenario, Scenario::Normal(_)) {
                lent(&mut set).driver_panicked(end);
            } else {
                lent(&mut set).layer_ended(&mut publish, end);
            }
            let (_halves, waiting) = observer.join().unwrap();
            assert!(waiting.iter().all(|task| task.count() == 0));
        }
    }
}
