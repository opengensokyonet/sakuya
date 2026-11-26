//! Lend the connection's CRYPTO components to the handshake engine.

use core::{
    marker::PhantomData,
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::{Buf, BufMut};
use frunk_core::{
    hlist::HCons,
    indices::{Here, There},
};
use kasen_handshake::engine::{CryptoInput, CryptoLevel, CryptoOutput};
use nitori_call::{Compose, Lent, ReceiverFamily, ViewLoan};
use nitori_driver::{
    call::{CallFamily, CallKind, LoanNeeds},
    need::{Branches, Cap, Mut, Plus},
};
use nitori_io::{Read, ReadSegment, Write, WriteSegment};
use sakuya_wire::parts::CoprodInjector;

use crate::{
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    v1::{
        Choices, CryptoReceiveBufferOf, CryptoSendBufferOf,
        component_events::CryptoOutputChanged,
        crypto::{CryptoReceiver, send::CryptoSender},
        error::{ConnectionError, V1ConnectionErrorOf},
        receive::v1_error,
    },
};

type Input<T> = Mut<CryptoReceiver<CryptoReceiveBufferOf<T>>>;
type Output<T> = Mut<CryptoSender<CryptoSendBufferOf<T>>>;
type Changed = Cap<CryptoOutputChanged>;
pub(super) type HandshakeNeeds<T, Rest> =
    Plus<HCons<Input<T>, HCons<Output<T>, HCons<Changed, Rest>>>>;

/// The engine's family adapts the current driver loan at each access.
#[allow(clippy::type_complexity)]
pub(super) struct HandshakeCrypto<W, T, P, Rest, I, Transport>(
    PhantomData<fn() -> (W, T, P, Rest, I, Transport)>,
);

impl<W, T, P, Rest, I, Transport> HandshakeCrypto<W, T, P, Rest, I, Transport> {
    pub(super) fn new() -> Self {
        Self(PhantomData)
    }
}

impl<W: CallFamily, T, P, Rest, I, Transport> ReceiverFamily
    for HandshakeCrypto<W, T, P, Rest, I, Transport>
{
    type ReceiverView<'v>
        = ViewLoan<'v, W>
    where
        Self: 'v;
}

impl<W: CallFamily, T, P, Rest, I, Transport> Compose<Lent<W>>
    for HandshakeCrypto<W, T, P, Rest, I, Transport>
{
    type Family = Self;

    fn compose<'v>(self: Pin<&'v mut Self>, parent: ViewLoan<'v, W>) -> ViewLoan<'v, W>
    where
        Self::Family: 'v,
    {
        parent
    }
}

impl<W, T, P, Rest, I, Transport> Read for HandshakeCrypto<W, T, P, Rest, I, Transport>
where
    T: Choices,
    P: ConnectionErrorsOf,
    W: CallFamily,
    W::C: CallKind<W::Q, W::K, Needs = HandshakeNeeds<T, Rest>>,
    Rest: Branches,
{
    type Error = ConnectionErrorOf<P>;
    type Metadata = ();

    fn poll_read<'v, BufOut: BufMut + ?Sized>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        destination: &mut BufOut,
    ) -> Poll<Result<Option<ReadSegment<()>>, Self::Error>>
    where
        Self: 'v,
    {
        view.get_mut().with(|mut driver| {
            driver
                .needs()
                .take::<Input<T>, Here>()
                .poll_read(cx, destination)
                .map(|count| {
                    Ok(NonZeroUsize::new(count).map(|count| ReadSegment {
                        count,
                        metadata: (),
                    }))
                })
        })
    }
}

impl<W, T, P, Rest, I, Transport> CryptoInput for HandshakeCrypto<W, T, P, Rest, I, Transport>
where
    T: Choices,
    P: ConnectionErrorsOf<ConnectionErrors: CoprodInjector<V1ConnectionErrorOf<P>, I>>,
    W: CallFamily,
    W::C: CallKind<W::Q, W::K, Needs = HandshakeNeeds<T, Rest>>,
    Rest: Branches,
{
    type LevelError = ConnectionErrorOf<P>;

    fn move_input_to<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        level: CryptoLevel,
    ) -> Result<(), Self::LevelError>
    where
        Self: 'v,
    {
        view.get_mut().with(|mut driver| {
            driver
                .needs()
                .take::<Input<T>, Here>()
                .move_input_to(level)
                .map_err(|source| v1_error::<P, I>(ConnectionError::CryptoLevelMove { source }))
        })
    }
}

impl<W, T, P, Rest, I, Transport> Write<()> for HandshakeCrypto<W, T, P, Rest, I, Transport>
where
    T: Choices,
    P: ConnectionErrorsOf<ConnectionErrors: CoprodInjector<V1ConnectionErrorOf<P>, I>>,
    W: CallFamily,
    W::C: CallKind<W::Q, W::K, Needs = HandshakeNeeds<T, Rest>>,
    Rest: Branches,
{
    type Error = ConnectionErrorOf<P>;
    type Report = ();

    fn poll_write<'v, BufIn: Buf + ?Sized>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
        input: &mut BufIn,
        _: &(),
    ) -> Poll<Result<Option<WriteSegment<()>>, Self::Error>>
    where
        Self: 'v,
    {
        Poll::Ready(view.get_mut().with(|mut driver| {
            let needs = driver.needs();
            let (len, _) = needs
                .take::<Output<T>, There<Here>>()
                .write_from(input)
                .map_err(|source| v1_error::<P, I>(ConnectionError::CryptoDataEnd { source }))?;
            needs.take::<Changed, There<There<Here>>>().fire(());
            Ok(NonZeroUsize::new(len).map(|count| WriteSegment { count, report: () }))
        }))
    }
}

impl<W, T, P, Rest, I, Transport> CryptoOutput for HandshakeCrypto<W, T, P, Rest, I, Transport>
where
    T: Choices,
    P: ConnectionErrorsOf<ConnectionErrors: CoprodInjector<V1ConnectionErrorOf<P>, I>>,
    W: CallFamily,
    W::C: CallKind<W::Q, W::K, Needs = HandshakeNeeds<T, Rest>>,
    Rest: Branches,
{
    fn move_output_to<'v>(view: Pin<&mut Self::ReceiverView<'v>>, level: CryptoLevel)
    where
        Self: 'v,
    {
        view.get_mut().with(|mut driver| {
            driver
                .needs()
                .take::<Output<T>, There<Here>>()
                .move_output_to(level);
        });
    }
}
