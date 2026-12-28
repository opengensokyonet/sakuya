//! A writer outside the connection crate uses just the public capabilities.
use bytes::{Buf, BufMut};
use nitori_call::{Receiver, ReceiverFamily};
use nitori_io::{
    Filled, LentBuffer, LentOutcome, LentSegment, Write, WriteLent, WriteLentResult, WriteResult,
    WriteSegment,
};
use sakuya_connection::v1::application_handles::stream::{StreamSendOptions, StreamWriter};
use sakuya_stream_v1::send_options::{SendOptions, destination::AnyActiveLinkPath};
use std::{
    num::NonZeroUsize,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};

#[derive(Default)]
struct External(Vec<(u8, u8)>);
type Options = SendOptions<u8, AnyActiveLinkPath>;
impl StreamSendOptions for External {
    type Parameters = u8;
    type Destination = AnyActiveLinkPath;
}
impl ReceiverFamily for External {
    type ReceiverView<'v> = &'v mut Self;
}
impl Receiver for External {
    type Family = Self;
    fn view<'v>(self: Pin<&'v mut Self>) -> &'v mut Self
    where
        Self: 'v,
    {
        self.get_mut()
    }
}
impl Write<Options> for External {
    type Error = ();
    type Report = ();
    fn poll_write<'v, B: Buf + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
        input: &mut B,
        options: &Options,
    ) -> Poll<WriteResult<Self, Options>>
    where
        Self: 'v,
    {
        Poll::Ready(Ok(input.has_remaining().then(|| {
            host.get_mut()
                .0
                .push((input.get_u8(), *options.parameters()));
            WriteSegment {
                count: NonZeroUsize::MIN,
                report: (),
            }
        })))
    }
}
impl WriteLent<Options> for External {
    type Buffer<'l> = &'l mut [u8];
    fn poll_write_lent<'v, T, A, F>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
        _: NonZeroUsize,
        fill: F,
    ) -> Poll<WriteLentResult<Self, Options, T, A>>
    where
        Self: 'v,
        F: for<'l> FnOnce(&mut LentBuffer<Self::Buffer<'l>>) -> Result<Filled<T, Options>, A>,
    {
        let mut byte = [0u8];
        let mut buf = LentBuffer::new(&mut byte[..], NonZeroUsize::MIN).unwrap();
        let outcome = match fill(&mut buf) {
            Ok(Filled { value, options }) if buf.filled() == 1 => {
                host.get_mut().0.push((byte[0], *options.parameters()));
                LentOutcome::Kept(LentSegment {
                    count: NonZeroUsize::MIN,
                    value,
                    report: (),
                })
            }
            Ok(f) => LentOutcome::NotKept(f.value),
            Err(e) => LentOutcome::GaveUp(e),
        };
        Poll::Ready(Ok(Some(outcome)))
    }
}
#[test]
fn external_writer_supports_default_and_explicit_writes_and_loans() {
    type Writer = StreamWriter<External>;
    let mut writer = Writer::new(External::default()).with_send_options(7, AnyActiveLinkPath);
    let cx = &mut Context::from_waker(Waker::noop());
    {
        let mut view = pin!(Pin::new(&mut writer).view());
        let options = SendOptions::new(9, AnyActiveLinkPath);
        assert!(matches!(
            <Writer as Write<()>>::poll_write(view.as_mut(), cx, &mut &b"a"[..], &()),
            Poll::Ready(Ok(Some(_)))
        ));
        assert!(matches!(
            <Writer as WriteLent<()>>::poll_write_lent(view.as_mut(), cx, NonZeroUsize::MIN, |b| {
                b.buffer().put_u8(b'b');
                Ok::<_, ()>(Filled {
                    value: (),
                    options: (),
                })
            }),
            Poll::Ready(Ok(Some(LentOutcome::Kept(_))))
        ));
        assert!(matches!(
            <Writer as Write<Options>>::poll_write(view.as_mut(), cx, &mut &b"c"[..], &options),
            Poll::Ready(Ok(Some(_)))
        ));
        assert!(matches!(
            <Writer as WriteLent<Options>>::poll_write_lent(
                view.as_mut(),
                cx,
                NonZeroUsize::MIN,
                |b| {
                    b.buffer().put_u8(b'd');
                    Ok::<_, ()>(Filled { value: (), options })
                }
            ),
            Poll::Ready(Ok(Some(LentOutcome::Kept(_))))
        ));
    }
    assert_eq!(writer.share.0, [(b'a', 7), (b'b', 7), (b'c', 9), (b'd', 9)]);
}
