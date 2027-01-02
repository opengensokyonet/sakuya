//! One inner view per visit, shared by default and explicit writes.
use super::{Options, StreamSendOptions, StreamWriter};
use core::{
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll},
};
use nitori_io::{Filled, LentBuffer, Write, WriteLent, WriteLentResult, WriteResult};

nitori_io::declare_capabilities!(for [E: StreamSendOptions] StreamWriter<E>, inner E {
    Write: own,
    WriteLent: own,
    Flush: pass,
    Read: none,
    ReadChunk: none,
    Skip: none,
    AtEnd: none,
    ExactLen: none,
    ReceiveItem: none,
    SendItem: none,
});

impl<E> Write<()> for StreamWriter<E>
where
    E: StreamSendOptions + Write<Options<E>, Report = ()>,
{
    type Report = ();
    type Error = E::Error;
    fn poll_write<'v, B: bytes::Buf + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        input: &mut B,
        _: &(),
    ) -> Poll<WriteResult<Self, ()>>
    where
        Self: 'v,
    {
        let view = host.project();
        *view.defaults = false;
        let result = E::poll_write(view.inner, cx, input, view.options);
        *view.defaults = matches!(result, Poll::Ready(Ok(Some(_))));
        result
    }
}

impl<E> WriteLent<()> for StreamWriter<E>
where
    E: StreamSendOptions + WriteLent<Options<E>, Report = ()>,
    Options<E>: Clone,
{
    type Buffer<'l> = E::Buffer<'l>;
    fn poll_write_lent<'v, T, A, Fill>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        wanted: NonZeroUsize,
        fill: Fill,
    ) -> Poll<WriteLentResult<Self, (), T, A>>
    where
        Self: 'v,
        Fill: for<'l> FnOnce(&mut LentBuffer<Self::Buffer<'l>>) -> Result<Filled<T, ()>, A>,
    {
        E::poll_fill_defaults(host, cx, wanted, fill)
    }
}

impl<E> Write<Options<E>> for StreamWriter<E>
where
    E: StreamSendOptions + Write<Options<E>, Report = ()>,
{
    type Report = ();
    type Error = E::Error;
    fn poll_write<'v, B: bytes::Buf + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        input: &mut B,
        options: &Options<E>,
    ) -> Poll<WriteResult<Self, Options<E>>>
    where
        Self: 'v,
    {
        E::poll_write(host.get_pin_mut(), cx, input, options)
    }
}

impl<E> WriteLent<Options<E>> for StreamWriter<E>
where
    E: StreamSendOptions + WriteLent<Options<E>, Report = ()>,
{
    type Buffer<'l> = E::Buffer<'l>;
    fn poll_write_lent<'v, T, A, Fill>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        wanted: NonZeroUsize,
        fill: Fill,
    ) -> Poll<WriteLentResult<Self, Options<E>, T, A>>
    where
        Self: 'v,
        Fill: for<'l> FnOnce(&mut LentBuffer<Self::Buffer<'l>>) -> Result<Filled<T, Options<E>>, A>,
    {
        E::poll_write_lent(host.get_pin_mut(), cx, wanted, fill)
    }
}

pub(in crate::v1) struct ProjectedWriter<
    'a,
    'v,
    E: StreamSendOptions + nitori_call::ReceiverFamily + 'v,
> {
    pub(in crate::v1) inner: Pin<&'a mut E::ReceiverView<'v>>,
    pub(in crate::v1) options: &'v Options<E>,
    pub(in crate::v1) defaults: &'a mut bool,
}

impl<'v, E: StreamSendOptions + nitori_call::ReceiverFamily> super::StreamWriterView<'v, E> {
    fn get_pin_mut(self: Pin<&mut Self>) -> Pin<&mut E::ReceiverView<'v>> {
        let view = self.project();
        *view.defaults = false;
        view.inner
    }

    pub(in crate::v1) fn project(self: Pin<&mut Self>) -> ProjectedWriter<'_, 'v, E> {
        #[allow(unsafe_code)]
        // SAFETY: inner is structurally pinned. All fields are private, the
        // view has no Drop implementation and is Unpin only if inner is.
        let this = unsafe { self.get_unchecked_mut() };
        #[allow(unsafe_code)]
        // SAFETY: the projection borrows the pinned field without moving it.
        let inner = unsafe { Pin::new_unchecked(&mut this.inner) };
        ProjectedWriter {
            inner,
            options: this.options,
            defaults: &mut this.defaults,
        }
    }
}

// All three built-in families lend the same storage. Keep the marker
// bookkeeping here so they cannot disagree on when reuse is valid.
macro_rules! reuse_default_markers {
    () => {
        fn poll_fill_defaults<'v, Value, Abort, Fill>(
            host: core::pin::Pin<
                &mut $crate::v1::application_handles::stream::StreamWriterView<'v, Self>,
            >,
            cx: &mut core::task::Context<'_>,
            wanted: core::num::NonZeroUsize,
            fill: Fill,
        ) -> core::task::Poll<
            nitori_io::WriteLentResult<
                Self,
                $crate::v1::application_handles::stream::Options<Self>,
                Value,
                Abort,
            >,
        >
        where
            Self: 'v,
            Fill: for<'l> FnOnce(
                &mut nitori_io::LentBuffer<&'l mut bytes::BytesMut>,
            ) -> Result<nitori_io::Filled<Value, ()>, Abort>,
        {
            let view = host.project();
            let result = view
                .inner
                .get_mut()
                .fill_default(
                    cx,
                    wanted,
                    view.options,
                    core::mem::take(view.defaults),
                    fill,
                )
                .map_ok(Some);
            *view.defaults = matches!(
                result,
                core::task::Poll::Ready(Ok(Some(nitori_io::LentOutcome::Kept(_))))
            );
            result
        }
    };
}
pub(crate) use reuse_default_markers;
