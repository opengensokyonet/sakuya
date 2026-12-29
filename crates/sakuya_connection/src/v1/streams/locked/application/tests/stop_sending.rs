use super::*;

use sakuya_stream_v1::send::StreamResetError;
use sakuya_wire_v1::frame::stop_sending::StopSendingFrame;

fn stop(code: u32) -> StopSendingFrame {
    StopSendingFrame::new(
        VarIntField::shortest(id(0)),
        VarIntField::shortest(ApplicationErrorCode::new(v(code))),
    )
}

#[test]
fn a_blocked_write_wakes_and_keeps_the_first_stop_code() {
    let (mut set, layer, _intake, mut publish) = client(2, 1000);
    let (mut writer, mut reader) = layer.try_open_bi().unwrap();
    let (wakes, waker) = counting();
    let mut cx = Context::from_waker(&waker);
    let mut input = Bytes::from_static(b"abc");
    assert!(matches!(
        Pin::new(&mut writer).poll_write(&mut cx, &mut input, &()),
        Poll::Ready(Ok(_))
    ));
    assert_eq!(&input[..], b"c");
    assert!(
        Pin::new(&mut writer)
            .poll_write(&mut cx, &mut input, &())
            .is_pending()
    );
    lent(&mut set)
        .on_stop_sending(&mut publish, stop(7))
        .unwrap();
    assert!(wakes.count() > 0);
    lent(&mut set)
        .on_stop_sending(&mut publish, stop(9))
        .unwrap();
    let expected = StreamResetError::ForStopSending {
        reset_code: ApplicationErrorCode::new(v(7)),
        stop_sending_code: ApplicationErrorCode::new(v(7)),
    };
    assert!(matches!(
        Pin::new(&mut writer).poll_write(&mut cx, &mut input, &()),
        Poll::Ready(Err(WriteError::Reset { source })) if source == expected
    ));
    assert_eq!(&input[..], b"c");
    assert_eq!(
        writer.close(),
        Err(CloseError::AlreadyReset { source: expected })
    );
    assert_eq!(
        now(writer.flush()),
        Err(FlushError::Reset { source: expected })
    );
    assert_eq!(
        writer.poll_stopped(&mut cx),
        Poll::Ready(Ok(Some(ApplicationErrorCode::new(v(7)))))
    );
    assert!(writer.poll_confirmed(&mut cx).is_pending());
    assert!(poll_once(pin!(reader.read_chunk_unpin(NonZeroUsize::MAX)), &waker).is_pending());
}

#[test]
fn a_later_stop_does_not_replace_the_applications_reset() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    let (mut writer, _reader) = layer.try_open_bi().unwrap();
    let reset_code = ApplicationErrorCode::new(v(3));
    writer.reset(reset_code).unwrap();
    lent(&mut set)
        .on_stop_sending(&mut publish, stop(7))
        .unwrap();
    assert_eq!(
        writer.poll_stopped(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Ok(Some(ApplicationErrorCode::new(v(7)))))
    );
    assert!(
        matches!(now(writer.flush()),Err(FlushError::Reset{source:StreamResetError::Local{reset_code:code,..}}) if code==reset_code)
    );
}
