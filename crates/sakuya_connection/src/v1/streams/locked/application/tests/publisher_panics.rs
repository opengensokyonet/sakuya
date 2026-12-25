//! The strategy's intake panics in an operation that had taken out who waits
//! on the locked set.

use std::panic::{AssertUnwindSafe, catch_unwind};

use super::{
    wakes::{every_lock_is_free, probe},
    *,
};
use crate::v1::streams::send::ResetStreamSummary;

/// What a view holds of the send buffer budget goes back as the view is
/// dropped, to a stream reset and acknowledged since. Who waits for the
/// budget hears of it also when the set then panics publishing, with the
/// stream's lock let go; here it publishes a STREAMS_BLOCKED that did not go
/// out before.
#[test]
fn a_panic_after_a_write_still_wakes_who_waits_for_the_budget() {
    let (mut set, layer, intake, mut publish) = client_with_budget(10_000, 10_000, fixed(1100));
    let writer = layer.try_open_uni().expect("a stream");
    let waiting = layer.try_open_uni().expect("a stream");
    let mut waiting = waiting.with_send_options(Urgency::default(), AnyActiveLinkPath);
    let _others: [_; 2] = core::array::from_fn(|_| layer.try_open_uni().expect("a stream"));
    let mut writer = IntoShared::<SyncShare>::into_shared(
        writer.with_send_options(Urgency::default(), AnyActiveLinkPath),
    );
    let mut other = writer.clone();
    let mut view = nitori_call::Receiver::view(Pin::new(&mut writer));
    let mut input = Bytes::from_static(b"data");
    let written = &<<Writer as IntoShared<SyncShare>>::Shared as nitori_io::Write<()>>::poll_write(
        Pin::new(&mut view),
        &mut Context::from_waker(Waker::noop()),
        &mut input,
        &(),
    );
    assert!(written.is_ready() && input.is_empty());
    other
        .reset(ApplicationErrorCode::new(v(3)))
        .expect("still open");
    let key = StreamIntentKey::ResetStream(id(2));
    super::super::super::tests::written(&mut set, key, 100, false);
    lent(&mut set).on_frame_delivered(
        &mut publish,
        StreamSetFrameSummary::ResetStream(ResetStreamSummary {
            stream_id: id(2),
            final_size: v(0),
            reliable_size: v(0),
        }),
    );
    assert!(is_reclaimed(&set, 2));
    let (seen, waker) = probe(&layer);
    let mut input = Bytes::from(vec![2; 1000]);
    while poll_write(&mut waiting, &mut input, &waker).is_ready() {}
    assert!(!input.is_empty());
    intake.panics.store(true, Ordering::Relaxed);
    assert!(catch_unwind(AssertUnwindSafe(|| layer.try_open_uni())).is_err());
    let before = seen.count();

    assert!(catch_unwind(AssertUnwindSafe(|| drop(view))).is_err());
    intake.panics.store(false, Ordering::Relaxed);

    assert!(
        seen.count() > before,
        "who waits for the budget was not woken"
    );
    seen.assert_outside();
    assert!(every_lock_is_free(&layer.shared));
}

/// The last reader gives the stream up: the wakers its share's clones left
/// are dropped with no lock held, also when publishing STOP_SENDING panics.
#[test]
fn a_panic_as_the_last_reader_gives_up_drops_wakers_outside_the_locks() {
    let (_set, layer, intake, _publish) = client(100, 1000);
    let (_writer, reader) = layer.try_open_bi().expect("a stream");
    let reader = IntoShared::<SyncShare>::into_shared(reader);
    let other = reader.clone();
    let (seen, waker) = probe(&layer);
    assert!(
        other
            .clone()
            .access()
            .poll_read_chunk(&mut Context::from_waker(&waker), NonZeroUsize::MAX)
            .is_pending()
    );
    drop(waker);
    drop(other);
    // the waker the share keeps looks at what is seen too
    assert_eq!(Arc::strong_count(&seen), 2);
    intake.panics.store(true, Ordering::Relaxed);
    assert!(catch_unwind(AssertUnwindSafe(|| drop(reader))).is_err());
    intake.panics.store(false, Ordering::Relaxed);
    assert_eq!(Arc::strong_count(&seen), 1, "the waker was not dropped");
    seen.assert_outside();
}

/// The end of the layer has no one taken out while it withdraws the intents:
/// the driver's panic that follows wakes whoever still waits.
#[test]
fn a_panic_as_the_layer_ends_leaves_nobody_waiting() {
    for withdrawn in 0..2 {
        let (mut set, layer, intake, mut publish) = client(4, 1000);
        let mut writers: [_; 2] = core::array::from_fn(|_| open_writer(&layer));
        let waiting = writers.each_mut().map(|writer| {
            let (seen, waker) = probe(&layer);
            let mut input = Bytes::from(vec![1; 100]);
            while poll_write(writer, &mut input, &waker).is_ready() {}
            seen
        });
        intake
            .panicking_withdrawal
            .store(withdrawn + 1, Ordering::Relaxed);
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            lent(&mut set).layer_ended(&mut publish, idle_end());
        }));
        intake.panicking_withdrawal.store(0, Ordering::Relaxed);
        assert!(unwound.is_err(), "too little was withdrawn: {withdrawn}");
        lent(&mut set).driver_panicked(idle_end());
        for seen in waiting {
            seen.assert_woken_outside();
        }
    }
}
