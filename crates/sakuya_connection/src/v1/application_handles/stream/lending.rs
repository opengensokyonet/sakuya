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
        let (inner, options_default, defaults) = host.project();
        *defaults = false;
        let result = E::poll_write(inner, cx, input, options_default);
        *defaults = matches!(result, Poll::Ready(Ok(Some(_))));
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
        let (inner, options, defaults) = host.project();
        let result = <E::ReceiverView<'v> as FillDefaults<E>>::fill_defaults(
            inner,
            cx,
            wanted,
            options,
            core::mem::take(defaults),
            fill,
        );
        *defaults = matches!(
            result,
            Poll::Ready(Ok(Some(nitori_io::LentOutcome::Kept(_))))
        );
        result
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
        let (inner, _, defaults) = host.project();
        *defaults = false;
        E::poll_write(inner, cx, input, options)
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
        let (inner, _, defaults) = host.project();
        *defaults = false;
        E::poll_write_lent(inner, cx, wanted, fill)
    }
}

impl<'v, E: StreamSendOptions + nitori_call::ReceiverFamily> super::StreamWriterView<'v, E> {
    fn get_pin_mut(self: Pin<&mut Self>) -> Pin<&mut E::ReceiverView<'v>> {
        let (inner, _, defaults) = self.project();
        *defaults = false;
        inner
    }

    fn project(self: Pin<&mut Self>) -> (Pin<&mut E::ReceiverView<'v>>, &'v Options<E>, &mut bool) {
        // SAFETY: inner is structurally pinned. All fields are private, the
        // view has no Drop implementation and is Unpin only if inner is.
        let this = unsafe { self.get_unchecked_mut() };
        (
            unsafe { Pin::new_unchecked(&mut this.inner) },
            this.options,
            &mut this.defaults,
        )
    }
}

// Dispatch by view. External families need only the public WriteLent
// contract. Only the built-in view can reuse its prepared default markers.
trait FillDefaults<'v, E: StreamSendOptions + WriteLent<Options<E>, Report = ()> + 'v> {
    fn fill_defaults<T, A, Fill>(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        wanted: NonZeroUsize,
        options: &Options<E>,
        same: bool,
        fill: Fill,
    ) -> Poll<WriteLentResult<E, Options<E>, T, A>>
    where
        Fill: for<'l> FnOnce(&mut LentBuffer<E::Buffer<'l>>) -> Result<Filled<T, ()>, A>;
}

impl<'v, E, V> FillDefaults<'v, E> for V
where
    E: StreamSendOptions
        + WriteLent<Options<E>, Report = ()>
        + nitori_call::ReceiverFamily<ReceiverView<'v> = V>
        + 'v,
    Options<E>: Clone,
{
    default fn fill_defaults<T, A, Fill>(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        wanted: NonZeroUsize,
        options: &Options<E>,
        _: bool,
        fill: Fill,
    ) -> Poll<WriteLentResult<E, Options<E>, T, A>>
    where
        Fill: for<'l> FnOnce(&mut LentBuffer<E::Buffer<'l>>) -> Result<Filled<T, ()>, A>,
    {
        E::poll_write_lent(self, cx, wanted, |buffer| {
            let options = options.clone();
            fill(buffer).map(|f| Filled {
                value: f.value,
                options,
            })
        })
    }
}

use crate::v1::streams::lending::{LentStorageView, StorageLender};
impl<'v, E> FillDefaults<'v, E> for LentStorageView<'v, E>
where
    E: StorageLender + nitori_call::ReceiverFamily<ReceiverView<'v> = Self> + 'v,
{
    fn fill_defaults<T, A, Fill>(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        wanted: NonZeroUsize,
        options: &Options<E>,
        same: bool,
        fill: Fill,
    ) -> Poll<WriteLentResult<E, Options<E>, T, A>>
    where
        Fill: for<'l> FnOnce(&mut LentBuffer<E::Buffer<'l>>) -> Result<Filled<T, ()>, A>,
    {
        self.get_mut()
            .fill_default(cx, wanted, options, same, fill)
            .map_ok(Some)
    }
}
