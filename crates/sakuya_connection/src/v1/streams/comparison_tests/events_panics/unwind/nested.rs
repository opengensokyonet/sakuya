use super::*;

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
    let outer = Harness::<Owned>::new();
    let h = Harness::<Owned>::with_credit(5000, 5000);
    let (mut writer, stream) = h.writer();
    let options = TestOptions::default();
    start();
    catch_fill(|| {
        use crate::v1::streams::delivery;
        delivery::within(Some(delivery::scope()), || {
            outer.drive(|_, _| {
                let mut view = visit(&mut writer, &options);
                assert!(write_with::<Owned>(&mut view, Waker::noop(), 1024));
                fill::<Owned>(&mut view, || {
                    h.send(stream);
                    h.end(false);
                    assert!(APPENDED.take().is_empty());
                    assert!(CHANGES.take().is_empty());
                });
            })
        });
    });
    assert_eq!(APPENDED.take(), [0]);
    assert_eq!(CHANGES.take(), [sending(Ready, Some(Send))]);
}

#[test]
fn nested_unwind_drains_ordinary_owned_return_at_layer_end() {
    let outer = Harness::<Owned>::new();
    let h = Harness::<Owned>::with_credit(5000, 5000);
    let (mut writer, _) = h.writer();
    start();
    catch_fill(|| {
        use crate::v1::streams::delivery;
        delivery::within(Some(delivery::scope()), || {
            outer.drive(|_, _| {
                for _ in 0..2 {
                    let mut view = visit(&mut writer, &TestOptions::default());
                    assert!(write_with::<Owned>(&mut view, Waker::noop(), 6));
                }
                h.end(false);
                assert!(APPENDED.take().is_empty());
                assert!(CHANGES.take().is_empty());
                panic!("the fill panics")
            })
        })
    });
    assert_eq!(APPENDED.take(), [0, 6]);
    assert!(CHANGES.take().is_empty());
}

#[test]
fn nested_unwind_drains_locked_directions_at_layer_end() {
    use crate::v1::streams::delivery;
    let outer = Harness::<Owned>::new();
    let h = Harness::<Locked>::with_credit(5000, 5000);
    let (mut writer, _) = h.writer();
    start();
    catch_fill(|| {
        delivery::within(Some(delivery::scope()), || {
            outer.drive(|_, _| {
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
            })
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
        delivery::within(Some(delivery::scope()), || {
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
    let writing = std::thread::spawn(move || {
        let outer = Harness::<Owned>::new();
        let mut writer = nitori_sync::IntoShared::<nitori_sync::LocalShare>::into_shared(writer);
        start();
        catch_fill(|| {
            delivery::within(Some(delivery::scope()), || {
                outer.drive(|_, _| {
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
                })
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
