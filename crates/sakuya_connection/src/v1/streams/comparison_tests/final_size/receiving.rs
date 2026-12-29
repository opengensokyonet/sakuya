use super::*;
// ---- receiving ----

pub(super) fn a_fin_behind_a_gap_is_told_and_leaves_the_reading_as_it_is<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let mut reader = harness.reader(10);
    let task = Task::new();
    assert_eq!(answer(&mut reader, &task, None), None);
    harness.data(PEER_UNI, 20, 5, false);
    assert_eq!(task.woken(), 0, "more data says nothing of the end");
    harness.data(PEER_UNI, 25, 5, true);
    assert_eq!(task.woken(), 1);
    assert_eq!(answer(&mut reader, &task, None), Some(fin(30)));
    assert_eq!(answer(&mut reader, &task, Some(fin(30))), None);
    assert!(!reader.reading_ended().unwrap());
    assert_eq!(
        read(&mut reader, &Task::new()),
        None,
        "the gap is still there"
    );

    harness.data(PEER_UNI, 0, 10, false);
    let mut read_all = 0;
    while let Some(len) = read(&mut reader, &Task::new()) {
        if len == 0 {
            break;
        }
        read_all += len;
    }
    assert_eq!(read_all, 20 + 10, "the data, then the normal end");
    assert!(reader.reading_ended().unwrap());
}

pub(super) fn a_reset_after_the_fin_changes_the_answer<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let mut reader = harness.reader(10);
    harness.data(PEER_UNI, 20, 10, true);
    let task = Task::new();
    assert_eq!(answer(&mut reader, &task, None), Some(fin(30)));
    assert_eq!(answer(&mut reader, &task, Some(fin(30))), None);
    harness.data(PEER_UNI, 20, 10, true);
    assert_eq!(task.woken(), 0, "the FIN again says nothing new");
    harness.reset(PEER_UNI, 30);
    assert_eq!(task.woken(), 1);
    assert_eq!(answer(&mut reader, &task, Some(fin(30))), Some(reset(30)));
    assert_eq!(answer(&mut reader, &task, Some(reset(30))), None);
    harness.reset(PEER_UNI, 30);
    assert_eq!(task.woken(), 1, "the reset again says nothing new");
    assert_eq!(answer(&mut reader, &task, Some(reset(30))), None);
}

pub(super) fn a_reset_owes_nothing<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let mut reader = harness.reader(0);
    let task = Task::new();
    assert_eq!(answer(&mut reader, &task, None), None);
    harness.reset(PEER_UNI, 40);
    assert_eq!(task.woken(), 1);
    assert_eq!(answer(&mut reader, &task, None), Some(reset(40)));
    assert_eq!(accounted(&reader), v(40));
}

pub(super) fn the_waits_go_on_once_reading_is_given_up<S: ComparedSet>() {
    for abandon in [false, true] {
        let harness = Harness::<S>::new();
        let mut reader = harness.reader(0);
        let mut copy = reader.clone();
        let (end, further) = (Task::new(), Task::new());
        assert_eq!(answer(&mut reader, &end, None), None);
        assert_eq!(beyond(&mut copy, &further, 10), None);
        if abandon {
            reader.abort_reading(ApplicationErrorCode::new(v(7)));
        } else {
            reader.stop(ApplicationErrorCode::new(v(7))).expect("open");
        }
        assert_eq!((end.woken(), further.woken()), (0, 0));
        assert!(end.kept() && further.kept());
        harness.data(PEER_UNI, 10, 10, false);
        assert_eq!(further.woken(), 1);
        assert_eq!(beyond(&mut copy, &further, 10), Some(v(20)));
        harness.reset(PEER_UNI, 30);
        assert_eq!(end.woken(), 1);
        assert_eq!(answer(&mut reader, &end, None), Some(reset(30)));
        assert_eq!(accounted(&reader), v(30));
    }
}

pub(super) fn the_accounted_end_is_the_farthest_data<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let mut reader = harness.reader(10);
    assert_eq!(accounted(&reader), v(20), "gaps before the data count");
    let task = Task::new();
    assert_eq!(beyond(&mut reader, &task, 19), Some(v(20)));
    assert_eq!(beyond(&mut reader, &task, 20), None, "equal is not beyond");
    harness.data(PEER_UNI, 0, 10, false);
    harness.data(PEER_UNI, 10, 10, false);
    assert_eq!(task.woken(), 0);
    assert_eq!(read(&mut reader, &Task::new()), Some(20));
    assert_eq!(accounted(&reader), v(20), "reading does not change it");
    assert_eq!(task.woken(), 0);
    harness.data(PEER_UNI, 30, 1, false);
    assert_eq!(task.woken(), 1);
    assert_eq!(beyond(&mut reader, &task, 20), Some(v(31)));

    // two shares wait for different offsets
    let mut other = reader.clone();
    let (near, far) = (Task::new(), Task::new());
    assert_eq!(beyond(&mut other, &near, 40), None);
    assert_eq!(beyond(&mut reader, &far, 60), None);
    harness.data(PEER_UNI, 40, 1, false);
    assert_eq!(near.woken(), 1);
    assert_eq!(beyond(&mut other, &near, 40), Some(v(41)));
    assert_eq!(beyond(&mut reader, &far, 60), None, "it registers again");
    harness.data(PEER_UNI, 60, 1, false);
    assert_eq!(beyond(&mut reader, &far, 60), Some(v(61)));
}

pub(super) fn known_size_terminates_beyond<S: ComparedSet>() {
    let h = Harness::<S>::new();
    let mut r = h.reader(0);
    let t = Task::new();
    assert_eq!(beyond(&mut r, &t, 20), None);
    h.data(PEER_UNI, 10, 10, true);
    assert_eq!(t.woken(), 1);
    for n in [20, 21] {
        assert_eq!(
            r.poll_beyond(&mut t.cx(), v(n)),
            Poll::Ready(Ok(OffsetProgress::FinalSize(v(20))))
        );
    }
    assert!(!t.kept());
}
pub(super) fn one_target_per_share<S: ComparedSet>() {
    let h = Harness::<S>::new();
    let mut r = h.reader(0);
    let mut other = r.clone();
    let [a, b, c] = core::array::from_fn(|_| Task::new());
    assert!(r.poll_peer_end(&mut a.cx()).is_pending());
    assert!(r.poll_peer_reset(&mut b.cx(), ResetWhen::Any).is_pending());
    assert!(!a.kept() && b.kept());
    assert!(other.poll_peer_end(&mut c.cx()).is_pending());
    h.data(PEER_UNI, 10, 10, false);
    assert_eq!((a.woken(), b.woken(), c.woken()), (0, 0, 0));
    r.withdraw_peer_wait();
    assert!(!b.kept() && c.kept());
    assert!(r.poll_peer_reset(&mut b.cx(), ResetWhen::Any).is_pending());
    h.data(PEER_UNI, 20, 0, true);
    assert_eq!((b.woken(), c.woken()), (0, 1));
    assert!(r.poll_peer_end(&mut a.cx()).is_ready());
    assert!(!b.kept());
}

pub(super) fn a_dropped_share_withdraws_its_waits<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let mut reader = harness.reader(0);
    let mut other = reader.clone();
    let [end, further, other_end, other_further] = core::array::from_fn(|_| Task::new());
    assert_eq!(answer(&mut reader, &end, None), None);
    assert_eq!(beyond(&mut reader, &further, 10), None);
    // a clone starts with no registration: dropping it takes none
    drop(reader.clone());
    assert!(!end.kept() && further.kept());
    assert_eq!(answer(&mut other, &other_end, None), None);
    assert_eq!(beyond(&mut other, &other_further, 10), None);
    drop(reader);
    assert!(!end.kept() && !further.kept());
    harness.data(PEER_UNI, 10, 10, true);
    assert_eq!((end.woken(), further.woken()), (0, 0));
    assert_eq!((other_end.woken(), other_further.woken()), (0, 1));

    let (mut writer, _) = harness.writer();
    let mut other = writer.clone();
    let (mine, theirs) = (Task::new(), Task::new());
    assert_eq!(sent!(writer, mine), None);
    drop(writer.clone());
    assert!(mine.kept());
    assert_eq!(sent!(other, theirs), None);
    drop(writer);
    assert!(!mine.kept());
    other.close().expect("open");
    assert_eq!((mine.woken(), theirs.woken()), (0, 1));
}

pub(super) fn a_share_takes_along_the_waits_of_the_handle_it_was<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    harness.data(PEER_UNI, 0, 10, false);
    let mut reader = harness.accept_uni();
    let (end, further) = (Task::new(), Task::new());
    assert_eq!(answer(&mut reader, &end, None), None);
    assert_eq!(beyond(&mut reader, &further, 10), None);
    let _shared: Reader<S> = reader.into_shared();
    assert!(!end.kept() && further.kept());
    harness.data(PEER_UNI, 10, 10, true);
    assert_eq!((end.woken(), further.woken()), (0, 1));

    let mut writer = harness.open_uni();
    let task = Task::new();
    assert_eq!(sent!(writer, task), None);
    let mut shared: Writer<S> = writer.into_shared();
    assert!(task.kept());
    shared.close().expect("open");
    assert_eq!(task.woken(), 1);
}

pub(super) fn empty_fin_can_still_be_reset<S: ComparedSet>() {
    let h = Harness::<S>::new();
    h.data(PEER_UNI, 0, 0, true);
    let mut r: Reader<S> = h.accept_uni().into_shared();
    let mut any = r.clone();
    let [first, second] = core::array::from_fn(|_| Task::new());
    assert_eq!(r.poll_peer_end(&mut first.cx()), Poll::Ready(Ok(fin(0))));
    assert_eq!(
        r.poll_peer_reset(&mut first.cx(), ResetWhen::OwedBelow(v(0))),
        Poll::Ready(Ok(None))
    );
    assert!(!first.kept());
    assert!(
        any.poll_peer_reset(&mut second.cx(), ResetWhen::Any)
            .is_pending()
    );
    h.reset(PEER_UNI, 0);
    assert_eq!((first.woken(), second.woken()), (0, 1));
    assert_eq!(
        any.poll_peer_reset(&mut second.cx(), ResetWhen::Any)
            .map_ok(|value| value.map(PeerEnd::Reset)),
        Poll::Ready(Ok(Some(reset(0))))
    );
}
