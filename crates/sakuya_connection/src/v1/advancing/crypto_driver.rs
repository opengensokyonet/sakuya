//! Lend the connection's CRYPTO components to the handshake engine.

use core::{
    marker::PhantomData,
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::{Buf, BufMut};
use kasen_handshake::engine::{CryptoInput, CryptoLevel, CryptoOutput};
use nitori_call::{
    AccessPlan, Lent, LentAccess, ProvideAccess, ReceiverFamily, ViewLoan, ViewProjection,
    project_access,
};
use nitori_driver::call::{CallFamily, CallKind, LoanNeeds};
use nitori_io::{Read, ReadSegment, Write, WriteSegment};
use sakuya_wire::parts::Alternative;
use sakuya_wire_v1::{parameters::ParametersOf, transport_parameters::TransportParameterSpace};

use crate::{
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    kind,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices,
        error::{ConnectionError, V1ConnectionErrorOf},
        receive::v1_error,
    },
};

use super::phases::{HandshakeInputs, HandshakeNeeds, HandshakePlans};

/// Declares the root loans shared by the client's and server's handshake.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_handshake_root_phases {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        (local_parameters_sent, $choices:ty, $parts:ty)
    ) => {
        $($callback)+! {
            $($state)* => [
                reaction [FireLocalTransportParametersSent] [LocalTransportParametersSentFiring]
                    point [$crate::v1::component_events::LocalTransportParametersSent]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped {}
            ]
        }
    };
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($composition:ty, $choices:ty, $parts:ty, $row:ty;
            $($phase:ident => [$plan:ty] $(needs [$needs:ty])?),* $(,)?)
    ) => {
        $($callback)+! {
            $($state)* => [
                scoped [HandshakeCryptoInput] [&'a mut <$row as $crate::v1::ConnectionRootSlots>::crypto_receiver]
                    on [$crate::kind::Connection<$choices, $parts>] {
                    |root, at, context| {
                        type Kind = $crate::kind::Connection<$choices, $parts>;
                        let view = <$composition as ::nitori_driver::driver::OperationView<Kind>>::view(root, at, context)?;
                        Some(view.crypto_receiver)
                    }
                }
                scoped [HandshakeCryptoOutput] [&'a mut <$row as $crate::v1::ConnectionRootSlots>::crypto_sender]
                    on [$crate::kind::Connection<$choices, $parts>] {
                    |root, at, context| {
                        type Kind = $crate::kind::Connection<$choices, $parts>;
                        let view = <$composition as ::nitori_driver::driver::OperationView<Kind>>::view(root, at, context)?;
                        Some(view.crypto_sender)
                    }
                }
                scoped [HandshakeCloseRecord] [&'a mut <$row as $crate::v1::ConnectionRootSlots>::close_reason]
                    on [$crate::kind::Connection<$choices, $parts>] {
                    |root, at, context| {
                        type Kind = $crate::kind::Connection<$choices, $parts>;
                        let view = <$composition as ::nitori_driver::driver::OperationView<Kind>>::view(root, at, context)?;
                        Some(view.close_reason)
                    }
                }
                scoped [HandshakeRequests] [::nitori_driver::need::RequestBox<'a,
                    ::nitori_driver::request::NodeRequest<
                        $crate::kind::Connection<$choices, $parts>,
                        $crate::kind::Connection<$choices, $parts>,
                    >,
                >] on [$crate::kind::Connection<$choices, $parts>] {
                    |root, at, context| {
                        type Kind = $crate::kind::Connection<$choices, $parts>;
                        let view = <$composition as ::nitori_driver::driver::OperationView<Kind>>::view(root, at, context)?;
                        Some(view.requests)
                    }
                }
                scoped [HandshakeRootPhases] [HandshakeRootLoan<'a>]
                    on [$crate::kind::Connection<$choices, $parts>] {
                    phases {
                        crypto_input => [HandshakeCryptoInput],
                        crypto_output => [HandshakeCryptoOutput],
                        record_close => [HandshakeCloseRecord],
                        local_parameters => [HandshakeLocalParameters],
                        peer_ids => [HandshakePeerIds],
                        peer_parameters => [HandshakePeerParameters],
                        events => [HandshakeEvents],
                        handshake_keys => [InstallHandshakeKeys],
                        early_keys => [InstallEarlyKeys],
                        application_keys => [InstallApplicationKeys],
                        client_keys => [CompleteClientKeys],
                        handle => [HandshakeHandle],
                        completion => [HandshakeCompletion],
                        confirmation => [HandshakeConfirmationState],
                        side_state => [HandshakeSideState],
                        new_tokens => [HandshakeNewTokens],
                        active_peer => [HandshakeActivePeer],
                        requests => [HandshakeRequests],
                        $($phase => [$plan] $(needs [$needs])?,)*
                    }
                }
            ]
        }
    };
}

/// The engine's family adapts the current driver loan at each access.
#[allow(clippy::type_complexity)]
pub(super) struct HandshakeCrypto<W, T, P, I, Transport>(
    PhantomData<fn() -> (W, T, P, I, Transport)>,
);

impl<W: CallFamily, T, P, I, Transport> HandshakeCrypto<W, T, P, I, Transport> {
    pub(super) fn access(host: &mut impl LentAccess<Family = W>) -> impl LentAccess<Family = Self> {
        HandshakeCryptoAccess {
            host,
            state: (),
            projection: PhantomData::<fn() -> Self>,
        }
    }
}

/// A handshake engine's access through the current driver loan.
struct HandshakeCryptoAccess<A, C> {
    host: A,
    state: (),
    projection: PhantomData<fn() -> C>,
}

impl<A, C> ProvideAccess for HandshakeCryptoAccess<A, C>
where
    A: LentAccess,
    C: ViewProjection<Lent<A::Family>, State = ()>,
{
    type AccessFamily = C::Family;
    type Lentness = A::Lentness;

    fn access_plan(
        &mut self,
    ) -> impl AccessPlan<'_, Family = Self::AccessFamily, Lentness = Self::Lentness> {
        project_access::<_, C>(&mut self.host, &mut self.state)
    }
}

impl<W: CallFamily, T, P, I, Transport> ReceiverFamily for HandshakeCrypto<W, T, P, I, Transport> {
    type ReceiverView<'v>
        = ViewLoan<'v, W>
    where
        Self: 'v;
}

impl<W: CallFamily, T, P, I, Transport> ViewProjection<Lent<W>>
    for HandshakeCrypto<W, T, P, I, Transport>
{
    type Family = Self;
    type State = ();

    fn project<'v>(parent: ViewLoan<'v, W>, _: &'v mut Self::State) -> ViewLoan<'v, W>
    where
        Lent<W>: 'v,
        Self::Family: 'v,
    {
        parent
    }
}

impl<W, T, P, I, Transport> Read for HandshakeCrypto<W, T, P, I, Transport>
where
    T: Choices,
    P: ConnectionErrorsOf
        + LogicalPathKeys
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    W: CallFamily<K = kind::Connection<T, P>, Q: HandshakePlans<T, P>>,
    W::C: CallKind<W::Q, W::K, Needs = HandshakeNeeds<W::Q, T, P>>,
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
                .with_crypto_input(|receiver| receiver.poll_read(cx, destination))
                .map(|count| {
                    Ok(NonZeroUsize::new(count).map(|count| ReadSegment {
                        count,
                        metadata: (),
                    }))
                })
        })
    }
}

impl<W, T, P, I, Transport> CryptoInput for HandshakeCrypto<W, T, P, I, Transport>
where
    T: Choices,
    P: ConnectionErrorsOf<ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, I>>
        + LogicalPathKeys
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    W: CallFamily<K = kind::Connection<T, P>, Q: HandshakePlans<T, P>>,
    W::C: CallKind<W::Q, W::K, Needs = HandshakeNeeds<W::Q, T, P>>,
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
                .with_crypto_input(|receiver| receiver.move_input_to(level))
                .map_err(|source| v1_error::<P, I>(ConnectionError::CryptoLevelMove { source }))
        })
    }
}

impl<W, T, P, I, Transport> Write<()> for HandshakeCrypto<W, T, P, I, Transport>
where
    T: Choices,
    P: ConnectionErrorsOf<ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, I>>
        + LogicalPathKeys
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    W: CallFamily<K = kind::Connection<T, P>, Q: HandshakePlans<T, P>>,
    W::C: CallKind<W::Q, W::K, Needs = HandshakeNeeds<W::Q, T, P>>,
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
                .with_crypto_output(|sender| sender.write_from(input))
                .map_err(|source| v1_error::<P, I>(ConnectionError::CryptoDataEnd { source }))?;
            needs.notify_crypto_output();
            Ok(NonZeroUsize::new(len).map(|count| WriteSegment { count, report: () }))
        }))
    }
}

impl<W, T, P, I, Transport> CryptoOutput for HandshakeCrypto<W, T, P, I, Transport>
where
    T: Choices,
    P: ConnectionErrorsOf<ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, I>>
        + LogicalPathKeys
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    W: CallFamily<K = kind::Connection<T, P>, Q: HandshakePlans<T, P>>,
    W::C: CallKind<W::Q, W::K, Needs = HandshakeNeeds<W::Q, T, P>>,
{
    fn move_output_to<'v>(view: Pin<&mut Self::ReceiverView<'v>>, level: CryptoLevel)
    where
        Self: 'v,
    {
        view.get_mut().with(|mut driver| {
            driver
                .needs()
                .with_crypto_output(|sender| sender.move_output_to(level));
        });
    }
}
