//! A task that polls a wait again is kept once, whatever address the table of
//! its waker's copies has, and is woken once.

use sakuya_test_support::measure::TwoTableTask;

use super::*;

/// The task polls again each time another stream has data for it.
#[test]
fn a_read_polled_again_is_woken_once() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    let (_writer, reader) = layer.try_open_bi().expect("a stream");
    let maximum = NonZeroUsize::new(64).expect("not zero");
    let task = TwoTableTask::default();
    for _ in 0..3 {
        assert!(
            reader
                .access()
                .poll_read_chunk(&mut Context::from_waker(&task.waker()), maximum)
                .is_pending()
        );
    }
    lent(&mut set)
        .on_stream_frame(
            &mut publish,
            EncryptionLevel::OneRtt,
            stream_frame(0, 0, 10),
        )
        .expect("taken");
    assert_eq!(task.wakes(), 1);
}

#[test]
fn a_write_polled_again_is_woken_once() {
    let (mut set, layer, _intake, mut publish) = client(40, 1000);
    let (writer, _reader) = layer.try_open_bi().expect("a stream");
    let mut writer = writer.with_send_options(Urgency::default(), AnyActiveLinkPath);
    let task = TwoTableTask::default();
    let mut input = Bytes::from(vec![1; 100]);
    assert_eq!(
        poll_write(&mut writer, &mut input, &task.waker()),
        Poll::Ready(40)
    );
    for _ in 0..3 {
        assert!(poll_write(&mut writer, &mut input, &task.waker()).is_pending());
    }
    lent(&mut set)
        .on_max_stream_data(&mut publish, max_stream_data(0, 100))
        .expect("taken");
    assert_eq!(task.wakes(), 1);
}
