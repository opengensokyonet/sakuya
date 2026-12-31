use super::*;

#[test]
fn unrelated_sets_on_one_thread_drain_independently() {
    use crate::v1::streams::{comparison_tests::final_size::write, credit::LayerNotifications};
    let first = Harness::<Owned>::new();
    let second = Harness::<Owned>::new();
    let (mut held, _) = first.writer();
    let (mut independent, _) = second.writer();
    start();
    let outer = first.drive(|set, _| LayerNotifications::event_scope(set).unwrap());
    let inner = first.drive(|set, _| LayerNotifications::event_scope(set).unwrap());
    write(&mut held, 1);
    drop(inner);
    assert!(APPENDED.take().is_empty());
    write(&mut independent, 2);
    assert_eq!(APPENDED.take(), [0]);
    drop(outer);
    assert_eq!(APPENDED.take(), [0]);
}

#[test]
fn owned_end_during_panicking_fill_drains_transferred_loan() {
    let h = Harness::<Owned>::with_credit(5000, 5000);
    let (mut writer, stream) = h.writer();
    let options = TestOptions::default();
    start();
    catch_fill(|| {
        let mut view = visit(&mut writer, &options);
        assert!(write_with::<Owned>(&mut view, Waker::noop(), 1024));
        fill::<Owned>(&mut view, || {
            h.send(stream);
            h.end(false);
            assert!(APPENDED.take().is_empty());
            assert!(CHANGES.take().is_empty());
        });
    });
    assert_eq!(APPENDED.take(), [0]);
    assert_eq!(CHANGES.take(), [sending(Ready, Some(Send))]);
}

#[test]
fn nested_borrow_drains_ended_connection_after_fill_unwinds() {
    let h = Harness::<Owned>::with_credit(5000, 5000);
    let (mut writer, stream) = h.writer();
    let options = TestOptions::default();
    start();
    catch_fill(|| {
        use crate::v1::streams::delivery;
        delivery::within(|scope| {
            *scope =
                h.drive(|set, _| crate::v1::streams::credit::LayerNotifications::event_scope(set));
            {
                let mut view = visit(&mut writer, &options);
                assert!(write_with::<Owned>(&mut view, Waker::noop(), 1024));
                fill::<Owned>(&mut view, || {
                    h.send(stream);
                    h.end(false);
                    assert!(APPENDED.take().is_empty());
                    assert!(CHANGES.take().is_empty());
                });
            }
        });
    });
    assert_eq!(APPENDED.take(), [0]);
    assert_eq!(CHANGES.take(), [sending(Ready, Some(Send))]);
}

#[test]
fn nested_unwind_drains_ordinary_owned_return_at_layer_end() {
    let h = Harness::<Owned>::with_credit(5000, 5000);
    let (mut writer, _) = h.writer();
    start();
    catch_fill(|| {
        use crate::v1::streams::delivery;
        delivery::within(|scope| {
            *scope =
                h.drive(|set, _| crate::v1::streams::credit::LayerNotifications::event_scope(set));
            {
                for _ in 0..2 {
                    let mut view = visit(&mut writer, &TestOptions::default());
                    assert!(write_with::<Owned>(&mut view, Waker::noop(), 6));
                }
                h.end(false);
                assert!(APPENDED.take().is_empty());
                assert!(CHANGES.take().is_empty());
                panic!("the fill panics")
            }
        })
    });
    assert_eq!(APPENDED.take(), [0, 6]);
    assert!(CHANGES.take().is_empty());
}

#[test]
fn nested_unwind_drains_locked_directions_at_layer_end() {
    use crate::v1::streams::delivery;
    let h = Harness::<Locked>::with_credit(5000, 5000);
    let (mut writer, _) = h.writer();
    start();
    catch_fill(|| {
        delivery::within(|scope| {
            *scope =
                h.drive(|set, _| crate::v1::streams::credit::LayerNotifications::event_scope(set));
            {
                for _ in 0..2 {
                    let mut view = visit(&mut writer, &TestOptions::default());
                    assert!(write_with::<Locked>(&mut view, Waker::noop(), 6));
                }
                drop(writer);
                h.data(PEER_BI, 0, 4, false);
                h.end(false);
                assert!(APPENDED.take().is_empty());
                assert!(CHANGES.take().is_empty());
                panic!("the fill panics");
            }
        })
    });
    assert_eq!(APPENDED.take(), [0, 6]);
    assert!(
        CHANGES
            .take()
            .iter()
            .any(|change| matches!(change, StreamStateChange::Receiving { .. }))
    );
}

#[test]
fn nested_unwind_drains_locked_reclaim_without_layer_end() {
    use crate::v1::streams::delivery;
    let h = Harness::<Locked>::with_credit(5000, 5000);
    let (mut writer, stream) = h.writer();
    start();
    FIN_SET.take();
    catch_fill(|| {
        delivery::within(|scope| {
            *scope =
                h.drive(|set, _| crate::v1::streams::credit::LayerNotifications::event_scope(set));
            {
                let mut view = visit(&mut writer, &TestOptions::default());
                assert!(write_with::<Locked>(&mut view, Waker::noop(), 6));
            }
            writer.close().unwrap();
            drop(writer);
            h.send_and_acknowledge(stream);
            assert!(APPENDED.take().is_empty());
            assert!(CHANGES.take().is_empty());
            panic!("the fill panics");
        })
    });
    assert_eq!(APPENDED.take(), [0, 6]);
    assert_eq!(FIN_SET.take(), 1);
    assert_eq!(
        CHANGES.take(),
        [
            sending(Ready, Some(DataSent)),
            sending(DataSent, Some(DataRecvd)),
            sending(DataRecvd, None)
        ]
    );
}

#[test]
fn unwinding_writer_drains_locked_events_after_layer_end_on_another_thread() {
    use crate::v1::streams::delivery;
    use std::sync::mpsc::channel;

    let h = Harness::<Locked>::with_credit(5000, 5000);
    let writer = h.open_uni();
    start();
    let (released, writer_gone) = channel();
    let (ended, layer_gone) = channel();
    let batches = h.drive(|set, _| set.event_batches());
    let writing = std::thread::spawn(move || {
        let mut writer = nitori_sync::IntoShared::<nitori_sync::LocalShare>::into_shared(writer);
        start();
        catch_fill(|| {
            delivery::within(|scope| {
                *scope = batches.scope();
                {
                    for _ in 0..2 {
                        let mut view = visit(&mut writer, &TestOptions::default());
                        assert!(write_with::<Locked>(&mut view, Waker::noop(), 6));
                    }
                    drop(writer);
                    // Only this thread's ordinary borrow barriers remain.
                    released.send(()).unwrap();
                    layer_gone.recv().unwrap();
                    assert!(APPENDED.take().is_empty());
                    assert!(CHANGES.take().is_empty());
                    panic!("the fill panics");
                }
            })
        });
        assert_eq!(APPENDED.take(), [0, 6]);
        assert!(CHANGES.take().is_empty());
    });

    writer_gone.recv().unwrap();
    h.end(false);
    assert!(APPENDED.take().is_empty());
    assert!(CHANGES.take().is_empty());
    ended.send(()).unwrap();
    writing.join().unwrap();
}

#[test]
fn overlapping_normal_and_panicking_scopes_preserve_committed_events() {
    use crate::v1::streams::{
        comparison_tests::final_size::write, credit::LayerNotifications, delivery,
    };

    // Path A1: normal scope #0 exits while panicking scope #1 is still active.
    let h = Harness::<Owned>::new();
    let (mut writer, _) = h.writer();
    start();
    let first = h.drive(|set, _| LayerNotifications::event_scope(set).unwrap());
    write(&mut writer, 1);
    let second = h.drive(|set, _| LayerNotifications::event_scope(set).unwrap());
    drop(first);
    assert_eq!(APPENDED.take(), [0]);
    second.finish(true);
    assert!(APPENDED.take().is_empty());

    // Path A2: scope #1 exits normally into scope #0 which then fails with required_only.
    let h = Harness::<Owned>::new();
    let (mut writer, _) = h.writer();
    start();
    catch_fill(|| {
        delivery::within(|outer| {
            *outer = h.drive(|set, _| LayerNotifications::event_scope(set));
            let inner = h.drive(|set, _| LayerNotifications::event_scope(set).unwrap());
            write(&mut writer, 1);
            drop(inner);
            assert!(APPENDED.take().is_empty());
            panic!("the fill panics");
        })
    });
    assert_eq!(APPENDED.take(), [0]);
}

#[test]
fn overlapping_normal_and_unwinding_scopes_preserve_committed_events() {
    use crate::v1::streams::{comparison_tests::final_size::write, credit::LayerNotifications};

    // Path B1: normal scope #0 exits while unwinding scope #1 is still active.
    let h = Harness::<Owned>::new();
    let (mut writer, _) = h.writer();
    start();
    let first = h.drive(|set, _| LayerNotifications::event_scope(set).unwrap());
    write(&mut writer, 1);
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _unwinding = h.drive(|set, _| LayerNotifications::event_scope(set).unwrap());
        drop(first);
        assert_eq!(APPENDED.take(), [0]);
        panic!("unrelated unwind");
    }));

    // Path B2: scope #1 exits normally into scope #0 which later drops during unwind.
    let h = Harness::<Owned>::new();
    let (mut writer, _) = h.writer();
    start();
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _unwinding = h.drive(|set, _| LayerNotifications::event_scope(set).unwrap());
        let normal = h.drive(|set, _| LayerNotifications::event_scope(set).unwrap());
        write(&mut writer, 1);
        drop(normal);
        assert!(APPENDED.take().is_empty());
        panic!("outer unwind");
    }));
    assert_eq!(APPENDED.take(), [0]);
}
