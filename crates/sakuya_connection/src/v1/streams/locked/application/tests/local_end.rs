//! An end the application commits through one share of a writer reaches what
//! waits through the others.

use super::*;
use sakuya_stream_v1::send::{EndSource, StreamResetError};

/// The limit of the stream, or the credit of the connection, holds the
/// second write back.
const LIMITS: [(u32, u32); 2] = [(2, 1000), (1000, 2)];

#[test]
fn a_reset_wakes_a_write_that_waits_through_another_share() {
    for (stream, connection) in LIMITS {
        let (_set, layer, _intake, _publish) = client(stream, connection);
        let (writer, _reader) = layer.try_open_bi().expect("a stream");
        let mut first = IntoShared::<SyncShare>::into_shared(writer);
        let mut second = first.clone();
        let (wakes, waker) = counting();
        let mut cx = Context::from_waker(&waker);
        let mut input = Bytes::from_static(b"abc");
        assert!(
            Pin::new(&mut second)
                .poll_write(&mut cx, &mut input, &())
                .is_ready()
        );
        assert!(
            Pin::new(&mut second)
                .poll_write(&mut cx, &mut input, &())
                .is_pending()
        );

        let reset_code = ApplicationErrorCode::new(v(3));
        first.reset(reset_code).expect("the stream was open");
        // freed connection credit may wake it once more
        assert!(wakes.count() >= 1);
        let expected = StreamResetError::Local {
            reset_code,
            initiated_by: EndSource::Application,
        };
        assert!(matches!(
            Pin::new(&mut second).poll_write(&mut cx, &mut input, &()),
            Poll::Ready(Err(WriteError::Reset { source })) if source == expected
        ));
        assert_eq!(&input[..], b"c");
    }
}

#[test]
fn a_close_wakes_a_write_that_waits_through_another_share() {
    for (stream, connection) in LIMITS {
        let (_set, layer, _intake, _publish) = client(stream, connection);
        let (writer, _reader) = layer.try_open_bi().expect("a stream");
        let mut first = IntoShared::<SyncShare>::into_shared(writer);
        let mut second = first.clone();
        let (wakes, waker) = counting();
        let mut cx = Context::from_waker(&waker);
        let mut input = Bytes::from_static(b"abc");
        assert!(
            Pin::new(&mut second)
                .poll_write(&mut cx, &mut input, &())
                .is_ready()
        );
        assert!(
            Pin::new(&mut second)
                .poll_write(&mut cx, &mut input, &())
                .is_pending()
        );

        first.close().expect("the stream was open");
        assert_eq!(wakes.count(), 1);
        assert!(matches!(
            Pin::new(&mut second).poll_write(&mut cx, &mut input, &()),
            Poll::Ready(Err(WriteError::Closed))
        ));
    }
}

#[test]
fn a_reset_ends_a_wait_for_acknowledgment_through_another_share() {
    let (_set, layer, _intake, _publish) = client(100, 1000);
    let (writer, _reader) = layer.try_open_bi().expect("a stream");
    let mut first = IntoShared::<SyncShare>::into_shared(writer);
    let mut second = first.clone();
    first.close().expect("the stream was open");
    let (wakes, waker) = counting();
    let mut acknowledged = pin!(second.all_acknowledged());
    assert!(poll_once(acknowledged.as_mut(), &waker).is_pending());

    let reset_code = ApplicationErrorCode::new(v(3));
    first.reset(reset_code).expect("not acknowledged yet");
    assert_eq!(wakes.count(), 1);
    assert_eq!(
        poll_once(acknowledged, &waker),
        Poll::Ready(Err(AllAcknowledgedError::Reset {
            source: StreamResetError::Local {
                reset_code,
                initiated_by: EndSource::Application,
            }
        }))
    );
}
