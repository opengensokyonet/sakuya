use super::*;
// ---- the borrowed halves of a selected set ----

/// The halves keep no registration: the stream keeps their waker once the
/// borrow of the set ends, one for each wait, until the next poll or until
/// the holder gives the half back.
pub(super) fn the_borrowed_halves_keep_their_waits_in_the_stream<S>()
where
    S: ComparedSet + HeldEnds<(), TestTypes, ExtensionTestResets, SendParameters = Urgency>,
{
    let harness = Harness::<S>::new();
    harness.data(PEER_UNI, 0, 10, false);
    let accepted = harness.drive(|set, _| {
        set.poll_accept_held(
            Directionality::Unidirectional,
            StreamWaiter::new(&mut None, Waker::noop()),
        )
    });
    let Poll::Ready(Ok(receiving)) = accepted else {
        panic!("the peer opened a stream");
    };
    let sending = harness.drive(|set, publish| {
        set.open_held::<_, _>(publish, Directionality::Unidirectional, None)
            .expect("a stream")
    });
    let remote = |task: &Task| {
        harness.drive(|set, _| set.poll_peer(receiving, &mut task.cx(), Target::FinalSize))
    };
    let further = |task: &Task, offset| {
        harness.drive(|set, _| set.poll_peer(receiving, &mut task.cx(), Target::Beyond(v(offset))))
    };
    let local = |task: &Task| {
        harness.drive(|set, _| set.poll_send(sending, &mut task.cx(), SendTarget::FinalSize))
    };

    let [replaced, end, beyond, size] = core::array::from_fn(|_| Task::new());
    assert!(remote(&replaced).is_pending());
    assert!(remote(&end).is_pending());
    assert!(further(&beyond, 10).is_pending());
    assert!(local(&size).is_pending());
    assert!(!replaced.kept(), "a later poll takes its place");
    assert!(!end.kept() && beyond.kept() && size.kept());

    harness.data(PEER_UNI, 10, 10, false);
    assert_eq!((end.woken(), beyond.woken()), (0, 1));
    assert!(remote(&end).is_pending());
    harness.data(PEER_UNI, 20, 10, true);
    assert_eq!(end.woken(), 1);
    assert!(
        matches!(remote(&end), Poll::Ready(Ok(Outcome::FinalSize(answer))) if answer == fin(30))
    );
    harness.drive(|set, publish| {
        set.reset::<_, _>(publish, sending, ApplicationErrorCode::new(v(7)))
            .expect("open");
    });
    assert_eq!(size.woken(), 1);
    assert!(
        matches!(local(&size), Poll::Ready(Ok(SendProgress::Fixed{final_size})) if final_size==v(0))
    );

    // given back with a wait under way: nobody is woken, nothing is kept
    let abandoned = Task::new();
    assert!(
        harness
            .drive(|set, _| set.poll_peer(
                receiving,
                &mut abandoned.cx(),
                Target::Reset(ResetWhen::Any)
            ))
            .is_pending()
    );
    harness.drive(|set, publish| set.reclaim_reader::<_, _>(publish, receiving));
    assert_eq!(abandoned.woken(), 0);
    assert!(!abandoned.kept());
    let sending = harness.drive(|set, publish| {
        set.open_held::<_, _>(publish, Directionality::Unidirectional, None)
            .expect("a stream")
    });
    let stop = Task::new();
    assert!(
        harness
            .drive(|set, _| set.poll_stopped(sending, &mut stop.cx()))
            .is_pending()
    );
    let abandoned = Task::new();
    assert!(
        harness
            .drive(|set, _| set.poll_send(sending, &mut abandoned.cx(), SendTarget::FinalSize))
            .is_pending()
    );
    assert!(stop.kept() && abandoned.kept());
    harness.drive(|set, publish| set.reclaim_writer::<_, _>(publish, sending));
    assert!(!stop.kept());
    assert_eq!(stop.woken(), 0);
    assert_eq!(abandoned.woken(), 0);
    assert!(!abandoned.kept());
}

/// Asked again for something that is there already, a borrowed half has its
/// answer and waits no more.
pub(super) fn an_answer_to_a_borrowed_half_ends_its_wait<S>()
where
    S: ComparedSet + HeldEnds<(), TestTypes, ExtensionTestResets, SendParameters = Urgency>,
{
    let harness = Harness::<S>::new();
    harness.data(PEER_UNI, 0, 10, false);
    let accepted = harness.drive(|set, _| {
        set.poll_accept_held(
            Directionality::Unidirectional,
            StreamWaiter::new(&mut None, Waker::noop()),
        )
    });
    let Poll::Ready(Ok(receiving)) = accepted else {
        panic!("the peer opened a stream");
    };
    let further = |task: &Task, offset| {
        harness.drive(|set, _| set.poll_peer(receiving, &mut task.cx(), Target::Beyond(v(offset))))
    };
    let remote = |task: &Task, known: Option<PeerEnd<Reset>>| {
        harness.drive(|set, _| {
            set.poll_peer(
                receiving,
                &mut task.cx(),
                if known.is_some() {
                    Target::Reset(ResetWhen::Any)
                } else {
                    Target::FinalSize
                },
            )
        })
    };

    let [beyond, changed, asks] = core::array::from_fn(|_| Task::new());
    assert!(further(&beyond, 10).is_pending());
    assert!(
        matches!(further(&asks, 9), Poll::Ready(Ok(Outcome::Beyond(OffsetProgress::Reached(end)))) if end == v(10))
    );
    assert!(!beyond.kept());
    // the FIN is behind a gap: the data in it may still come
    harness.data(PEER_UNI, 20, 10, true);
    assert_eq!(beyond.woken(), 0);

    assert!(remote(&changed, Some(fin(30))).is_pending());
    assert!(
        matches!(remote(&asks, None), Poll::Ready(Ok(Outcome::FinalSize(answer))) if answer == fin(30))
    );
    assert!(!changed.kept());
    harness.end(false);
    assert_eq!(changed.woken(), 0);
    assert!(!asks.kept());
}

/// The end of the layer wakes the waits the streams keep for borrowed halves.
pub(super) fn the_layers_end_ends_the_waits_of_borrowed_halves<S>()
where
    S: ComparedSet + HeldEnds<(), TestTypes, ExtensionTestResets, SendParameters = Urgency>,
{
    for panicked in [false, true] {
        let harness = Harness::<S>::new();
        harness.data(PEER_UNI, 0, 10, false);
        let accepted = harness.drive(|set, _| {
            set.poll_accept_held(
                Directionality::Unidirectional,
                StreamWaiter::new(&mut None, Waker::noop()),
            )
        });
        let Poll::Ready(Ok(receiving)) = accepted else {
            panic!("the peer opened a stream");
        };
        let sending = harness.drive(|set, publish| {
            set.open_held::<_, _>(publish, Directionality::Unidirectional, None)
                .expect("a stream")
        });
        let [end, beyond, size] = core::array::from_fn(|_| Task::new());
        harness.drive(|set, _| {
            assert!(
                set.poll_peer(receiving, &mut end.cx(), Target::FinalSize)
                    .is_pending()
            );
            assert!(
                set.poll_peer(receiving, &mut beyond.cx(), Target::Beyond(v(10)))
                    .is_pending()
            );
            assert!(
                set.poll_send(sending, &mut size.cx(), SendTarget::FinalSize)
                    .is_pending()
            );
        });
        harness.end(panicked);
        assert_eq!((end.woken(), beyond.woken(), size.woken()), (0, 1, 1));
        // the lent halves come from a layer that goes on: the set answers
        // with its end all the same
        harness.drive(|set, _| {
            assert!(matches!(
                set.poll_peer(receiving, &mut end.cx(), Target::FinalSize),
                Poll::Ready(Err(_))
            ));
            assert!(set.accounted_end(receiving).is_err());
            assert!(matches!(
                set.poll_send(sending, &mut size.cx(), SendTarget::FinalSize),
                Poll::Ready(Err(_))
            ));
        });
    }
}

/// A borrowed half finds its part by the stream's ID also once the stream was
/// reclaimed: what was settled is answered, and what can still be waited for
/// is ended by the layer's end.
pub(super) fn the_borrowed_halves_of_a_reclaimed_stream_still_answer_and_wait<S>()
where
    S: ComparedSet + HeldEnds<(), TestTypes, ExtensionTestResets, SendParameters = Urgency>,
{
    for panicked in [false, true] {
        let harness = Harness::<S>::new();
        harness.data(PEER_UNI, 0, 10, true);
        let accepted = harness.drive(|set, _| {
            set.poll_accept_held(
                Directionality::Unidirectional,
                StreamWaiter::new(&mut None, Waker::noop()),
            )
        });
        let Poll::Ready(Ok(receiving)) = accepted else {
            panic!("the peer opened a stream");
        };
        for expected in [10, 0] {
            harness.drive(|set, publish| {
                let mut into = Vec::new();
                let read = set.poll_read_into(
                    publish,
                    receiving,
                    &mut Context::from_waker(Waker::noop()),
                    &mut into,
                );
                assert!(matches!(read, Poll::Ready(Ok(len)) if len == expected));
            });
        }
        assert!(harness.reclaimed_a_peer_stream());

        let [end, further] = core::array::from_fn(|_| Task::new());
        harness.drive(|set, _| {
            assert!(matches!(
                set.poll_peer(receiving,&mut end.cx(),Target::FinalSize),
                Poll::Ready(Ok(Outcome::FinalSize(answer))) if answer == fin(10)
            ));
            assert!(matches!(set.accounted_end(receiving), Ok(at) if at == v(10)));
            assert!(matches!(
                set.poll_peer(receiving,&mut further.cx(),Target::Beyond(v(9))),
                Poll::Ready(Ok(Outcome::Beyond(OffsetProgress::Reached(at)))) if at == v(10)
            ));
            assert_eq!(
                set.poll_peer(receiving, &mut end.cx(), Target::Reset(ResetWhen::Any)),
                Poll::Ready(Ok(Outcome::Reset(None)))
            );
            assert_eq!(
                set.poll_peer(receiving, &mut further.cx(), Target::Beyond(v(10))),
                Poll::Ready(Ok(Outcome::Beyond(OffsetProgress::FinalSize(v(10)))))
            );
            assert_eq!(set.delivered_end(receiving).unwrap(), v(10));
            assert!(set.reading_ended(receiving).unwrap());
        });
        assert!(!end.kept() && !further.kept());

        harness.end(panicked);
        assert_eq!((end.woken(), further.woken()), (0, 0));
        harness.drive(|set, _| {
            assert!(matches!(
                set.poll_peer(receiving, &mut end.cx(), Target::Reset(ResetWhen::Any)),
                Poll::Ready(Err(_))
            ));
            assert!(matches!(
                set.poll_peer(receiving, &mut further.cx(), Target::Beyond(v(10))),
                Poll::Ready(Err(_))
            ));
        });
    }

    // the sending half: all of it is settled once the stream is reclaimed
    let harness = Harness::<S>::new();
    let sending = harness.drive(|set, publish| {
        set.open_held::<_, _>(publish, Directionality::Unidirectional, None)
            .expect("a stream")
    });
    let task = Task::new();
    harness.drive(|set, publish| {
        let written = set.poll_write(
            publish,
            sending,
            &mut task.cx(),
            &mut None,
            &mut Bytes::from_static(b"sealed"),
            &SendOptions::default(),
        );
        assert!(matches!(written, Poll::Ready(Ok(_))));
        set.close::<_, _>(publish, sending).expect("open");
    });
    harness.send_and_acknowledge(2);
    harness.drive(|set, _| {
        assert!(matches!(
            set.poll_send(sending, &mut task.cx(),SendTarget::FinalSize),
            Poll::Ready(Ok(SendProgress::Confirmed{final_size,..})) if final_size==v(6)
        ));
    });
    assert!(!task.kept());
}
