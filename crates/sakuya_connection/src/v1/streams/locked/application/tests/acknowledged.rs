//! Waiting for the acknowledgment of what a stream sent.

use super::*;

#[test]
fn dropped_waits_for_acknowledgment_leave_no_waker() {
    let (_set, layer, _intake, _publish) = client(100, 1000);
    let mut writer = open_writer(&layer);
    writer.close().expect("open");
    let kept: Vec<_> = (0..1000)
        .map(|_| {
            let (wakes, waker) = counting();
            assert!(poll_once(pin!(writer.confirmation()), &waker).is_pending());
            wakes
        })
        .filter(|wakes| Arc::strong_count(wakes) > 1)
        .collect();
    assert_eq!(
        kept.len(),
        0,
        "the stream keeps the wakers of dropped waits"
    );
}
