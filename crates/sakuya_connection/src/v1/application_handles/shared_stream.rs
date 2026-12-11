//! The capabilities of a stream's parts through the shared connection
//! ([`SharedStreamSend`], [`SharedStreamReceive`]), and opening and
//! accepting streams with them on the handle of an established layer
//! ([`OpenStreams`], [`AcceptStreams`]).
//!
//! Such a capability holds the connection in its wrapper, the identity of
//! its layer and the pointer to the credential of what it holds
//! ([`CredentialPointer`]), which names the stream
//! ([`StreamWriterCredential`], [`StreamReaderCredential`]); each operation
//! borrows the connection once, is lent the established layer while it is
//! the capability's own, and finds the part by the stream's ID in the
//! stream set. The set keeps
//! the part for it until the credential comes back, with its last result
//! once the stream was reclaimed: the last holder
//! of it hands it back to the set ([`StreamSet::reclaim_writer`],
//! [`StreamSet::reclaim_reader`]) when it drops its capability, through
//! the connection as well; once the layer ended there is nothing to hand
//! it back to. Opening, accepting and what the capabilities do on a stream
//! are written once, for every stream set: an operation names the part to
//! the set by lending it the credential, and the set does it ([`StreamSet::poll_write`] and the
//! others), lent the send strategy's publisher.

use crate::protocol::{StreamResetsOf, StreamResetsOfParts};
use crate::v1::confirmation::HandshakeConfirmation;
use core::{
    fmt,
    future::{Future, poll_fn},
    marker::PhantomData,
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll},
};
use sakuya_stream_sets::resets::StreamResets;

use bytes::{Buf, BufMut};
use kasen_handshake::role;
use nitori_io::{ChunkSegment, Read, ReadChunk, ReadSegment};
use sakuya_stream_v1::{
    connection::LayerEndedError,
    receive::{read::ReadError, stop::StopError},
    send::{
        finish::{CloseError, ResetError},
        write::{FlushError, WriteError, WriteReport},
    },
    send_options::{NoSendOptions, destination::AnyActiveLinkPath},
};
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode,
    stream_id::{Directionality, StreamId},
};

use nitori_driver::{
    driver::Lend,
    need::{At, Fire, Mut, SequentialNeeds},
    nitori_hetero::{List, list_pat},
};

use super::{
    connection::ConnectionAccess,
    credential::CredentialPointer,
    established_layer::{
        AcceptStreams, EstablishedLayerHandle, LayerSelection, OpenStreams, SharedEstablishedLayer,
        TryOpenStreamError,
    },
    stream::{AllAcknowledgedError, StreamRead, StreamReader, StreamWrite, StreamWriter},
};
use crate::{
    connection_driver::ConnectionDriver,
    error::ConnectionErrorsOf,
    kind,
    share::LogicalPathKeys,
    shared::SharedConnection,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, SendParametersOf, StreamSetFamilyOf,
        component_events::SendIntentsChanged,
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendStrategyPublisher,
            StrategyPublisherFor,
        },
        streams::{
            OpenWaiterToken, StreamReaderCredential, StreamSet, StreamWriterCredential, StreamsOf,
            held_part_gone,
            native_set::{DriverStreamSetOf, StreamSetPositions},
            send::StreamIntent,
        },
    },
};

/// What hands a credential `Cr` back to the stream set: the layer it is of,
/// with its connection, and the credential, which names the stream.
type Reclaim<S, Cr> = fn(&SharedEstablishedLayer<S>, Cr);

/// The capability of a stream's sending part through the shared
/// connection (`SharedStreamSend`), which a [`StreamWriter`] holds.
///
/// `T` is the composition's choices, `L` its list of parts, `S` the
/// connection in the wrapper the host chose, `I` the place of the stream
/// intents in the composition's sum of intents, which follows from its
/// parts ([`StreamSetPositions`]), and `C` the pointer to the writer's
/// credential. It can be cloned where `C` can: opened or accepted
/// with the credential itself, it is turned into one with a shared
/// credential by [`into_shared`](Self::into_shared). Once the last holder
/// of the credential drops its capability, the writer gives the stream up.
pub struct SharedStreamSend<T, L, S, I, C: CredentialPointer<StreamWriterCredential>> {
    layer: SharedEstablishedLayer<S>,
    /// `None` only once it was handed back or moved on.
    credential: Option<C>,
    reclaim: Reclaim<S, StreamWriterCredential>,
    #[allow(clippy::type_complexity)] // a marker of three type parameters
    places: PhantomData<fn() -> (T, L, I)>,
}

/// The capability of a stream's receiving part through the shared
/// connection (`SharedStreamReceive`), which a [`StreamReader`] holds, as
/// [`SharedStreamSend`] is of a sending part.
///
/// `Ro` is the role of this side, [`role::Client`] or [`role::Server`]: a
/// server's reader also tells whether the stream had data in 0-RTT
/// packets.
///
/// [`role::Client`]: kasen_handshake::role::Client
/// [`role::Server`]: kasen_handshake::role::Server
pub struct SharedStreamReceive<T, L, S, I, C: CredentialPointer<StreamReaderCredential>, Ro> {
    layer: SharedEstablishedLayer<S>,
    credential: Option<C>,
    reclaim: Reclaim<S, StreamReaderCredential>,
    #[allow(clippy::type_complexity)] // a marker of four type parameters
    places: PhantomData<fn() -> (T, L, I, Ro)>,
}

impl<T, L, S, I, C: CredentialPointer<StreamWriterCredential>> SharedStreamSend<T, L, S, I, C> {
    /// The capability of the sending part `credential` names, on the
    /// layer `layer`, handed back through `reclaim`.
    fn new(
        layer: SharedEstablishedLayer<S>,
        credential: C,
        reclaim: Reclaim<S, StreamWriterCredential>,
    ) -> Self {
        Self {
            layer,
            credential: Some(credential),
            reclaim,
            places: PhantomData,
        }
    }

    /// The stream's ID, while the capability holds its credential.
    fn stream_id(&self) -> Option<StreamId> {
        Some(self.credential.as_ref()?.credential().stream_id())
    }
}

impl<T, L, S, I, C: CredentialPointer<StreamReaderCredential>, Ro>
    SharedStreamReceive<T, L, S, I, C, Ro>
{
    /// The capability of the receiving part `credential` names, as
    /// [`SharedStreamSend::new`].
    fn new(
        layer: SharedEstablishedLayer<S>,
        credential: C,
        reclaim: Reclaim<S, StreamReaderCredential>,
    ) -> Self {
        Self {
            layer,
            credential: Some(credential),
            reclaim,
            places: PhantomData,
        }
    }

    /// The stream's ID, while the capability holds its credential.
    fn stream_id(&self) -> Option<StreamId> {
        Some(self.credential.as_ref()?.credential().stream_id())
    }
}

impl<T, L, S: Clone, I> SharedStreamSend<T, L, S, I, StreamWriterCredential> {
    /// The same capability with the credential behind the shared pointer
    /// `Q` ([`Arc`](alloc::sync::Arc) or [`Rc`](alloc::rc::Rc)), so that it
    /// can be cloned.
    pub fn into_shared<Q>(mut self) -> SharedStreamSend<T, L, S, I, Q>
    where
        Q: CredentialPointer<StreamWriterCredential> + From<StreamWriterCredential>,
    {
        SharedStreamSend {
            layer: self.layer.clone(),
            credential: self.credential.take().map(Q::from),
            reclaim: self.reclaim,
            places: PhantomData,
        }
    }
}

impl<T, L, S: Clone, I, Ro> SharedStreamReceive<T, L, S, I, StreamReaderCredential, Ro> {
    /// The same capability with the credential behind the shared pointer
    /// `Q` ([`Arc`](alloc::sync::Arc) or [`Rc`](alloc::rc::Rc)), so that it
    /// can be cloned.
    pub fn into_shared<Q>(mut self) -> SharedStreamReceive<T, L, S, I, Q, Ro>
    where
        Q: CredentialPointer<StreamReaderCredential> + From<StreamReaderCredential>,
    {
        SharedStreamReceive {
            layer: self.layer.clone(),
            credential: self.credential.take().map(Q::from),
            reclaim: self.reclaim,
            places: PhantomData,
        }
    }
}

impl<T, L, S: Clone, I, C: CredentialPointer<StreamWriterCredential> + Clone> Clone
    for SharedStreamSend<T, L, S, I, C>
{
    fn clone(&self) -> Self {
        Self {
            layer: self.layer.clone(),
            credential: self.credential.clone(),
            reclaim: self.reclaim,
            places: PhantomData,
        }
    }
}

impl<T, L, S: Clone, I, C: CredentialPointer<StreamReaderCredential> + Clone, Ro> Clone
    for SharedStreamReceive<T, L, S, I, C, Ro>
{
    fn clone(&self) -> Self {
        Self {
            layer: self.layer.clone(),
            credential: self.credential.clone(),
            reclaim: self.reclaim,
            places: PhantomData,
        }
    }
}

/// Nothing of it is pinned.
impl<T, L, S, I, C: CredentialPointer<StreamWriterCredential>> Unpin
    for SharedStreamSend<T, L, S, I, C>
{
}

/// Nothing of it is pinned.
impl<T, L, S, I, C: CredentialPointer<StreamReaderCredential>, Ro> Unpin
    for SharedStreamReceive<T, L, S, I, C, Ro>
{
}

/// The last holder of the credential hands it back, and the writer gives
/// the stream up; once the layer ended, nothing is done.
impl<T, L, S, I, C: CredentialPointer<StreamWriterCredential>> Drop
    for SharedStreamSend<T, L, S, I, C>
{
    fn drop(&mut self) {
        if let Some(credential) = self.credential.take().and_then(C::into_credential) {
            (self.reclaim)(&self.layer, credential);
        }
    }
}

/// The last holder of the credential hands it back, and the reader gives
/// the reading up; once the layer ended, nothing is done.
impl<T, L, S, I, C: CredentialPointer<StreamReaderCredential>, Ro> Drop
    for SharedStreamReceive<T, L, S, I, C, Ro>
{
    fn drop(&mut self) {
        if let Some(credential) = self.credential.take().and_then(C::into_credential) {
            (self.reclaim)(&self.layer, credential);
        }
    }
}

impl<T, L, S, I, C: CredentialPointer<StreamWriterCredential>> fmt::Debug
    for SharedStreamSend<T, L, S, I, C>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedStreamSend")
            .field("id", &self.stream_id())
            .finish_non_exhaustive()
    }
}

impl<T, L, S, I, C: CredentialPointer<StreamReaderCredential>, Ro> fmt::Debug
    for SharedStreamReceive<T, L, S, I, C, Ro>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedStreamReceive")
            .field("id", &self.stream_id())
            .finish_non_exhaustive()
    }
}

/// A writer through the shared connection turns into one with a shared
/// credential, which can be cloned.
impl<T, L, S: Clone, I, O> StreamWriter<SharedStreamSend<T, L, S, I, StreamWriterCredential>, O> {
    /// The same writer with the credential behind the shared pointer `Q`
    /// ([`SharedStreamSend::into_shared`]).
    pub fn into_shared<Q>(self) -> StreamWriter<SharedStreamSend<T, L, S, I, Q>, O>
    where
        Q: CredentialPointer<StreamWriterCredential> + From<StreamWriterCredential>,
    {
        self.map_share(SharedStreamSend::into_shared)
    }
}

/// A reader through the shared connection turns into one with a shared
/// credential, which can be cloned.
impl<T, L, S: Clone, I, Ro>
    StreamReader<SharedStreamReceive<T, L, S, I, StreamReaderCredential, Ro>>
{
    /// The same reader with the credential behind the shared pointer `Q`
    /// ([`SharedStreamReceive::into_shared`]).
    pub fn into_shared<Q>(self) -> StreamReader<SharedStreamReceive<T, L, S, I, Q, Ro>>
    where
        Q: CredentialPointer<StreamReaderCredential> + From<StreamReaderCredential>,
    {
        StreamReader::new(self.share.into_shared())
    }
}

// ---- opening, accepting, and handing the credentials back ----

/// What the capabilities through the shared connection, and opening and
/// accepting with them, borrow of the established layer: the stream set
/// and the send strategy's publisher it is lent, and then, when the
/// publisher changed, the reactions to the changed send intents.
#[doc(hidden)]
pub type HeldSetNeeds<T, L> = SequentialNeeds<
    List![
        List![
            Mut<DriverStreamSetOf<T, L>>,
            Mut<SendStrategyPublisher<PublisherOf<T, L>>>,
        ],
        At<HandshakeConfirmation, Fire<SendIntentsChanged>>,
    ],
>;

/// A composition whose connections the streams through the shared
/// connection work with (`StreamAccess`): the connection handle works with
/// it ([`ConnectionAccess`]), and its established layer lends the stream
/// set with the send strategy's publisher, and the reactions to the
/// changed send intents ([`HeldSetNeeds`]). Every composition
/// `composition!` writes is one.
pub trait StreamAccess<T: Choices, L>:
    ConnectionAccess<T, L> + Lend<kind::Established<T, L>, HeldSetNeeds<T, L>>
where
    L: LogicalPathKeys + PartStarts<T, L> + ConnectionErrorsOf + StreamSetPositions + 'static,
    SendTypes<T, L>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, L>: 'static,
    PublisherOf<T, L>: 'static,
{
}

impl<Q, T, L> StreamAccess<T, L> for Q
where
    T: Choices,
    L: LogicalPathKeys + PartStarts<T, L> + ConnectionErrorsOf + StreamSetPositions + 'static,
    SendTypes<T, L>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, L>: 'static,
    PublisherOf<T, L>: 'static,
    Q: ConnectionAccess<T, L> + Lend<kind::Established<T, L>, HeldSetNeeds<T, L>>,
{
}

/// The sending capability the handle of an established layer opens and
/// accepts, with the stream intents at the place `I`.
type SendOf<T, L, S, I> = SharedStreamSend<T, L, S, I, StreamWriterCredential>;

/// The receiving capability, as [`SendOf`], on the side of the layer's
/// selection `A`.
type ReceiveOf<T, L, S, I, A> =
    SharedStreamReceive<T, L, S, I, StreamReaderCredential, <A as LayerSelection>::Role>;

/// Lend the layer `layer` once to `op`, with the stream set and the send
/// strategy's publisher it is lent; when the publisher changed there, the
/// reactions to the changed send intents run afterwards. Otherwise how the
/// layer ended.
fn with_held_set<T, L, Q, S, R, I>(
    layer: &SharedEstablishedLayer<S>,
    op: impl FnOnce(&mut StreamsOf<T, L>, &mut PublisherOf<T, L>) -> R,
) -> Result<R, LayerEndedError<CloseCauseOf<T, L>>>
where
    T: Choices,
    L: LogicalPathKeys
        + PartStarts<T, L>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions<Intent = I>
        + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: StreamAccess<T, L>,
    I: 'static,
    SendTypes<T, L>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, L>: StreamSet<
            CloseCauseOf<T, L>,
            SendTypes<T, L>,
            StreamResetsOfParts<L>,
            SendParameters = SendParametersOf<T>,
        >,
    PublisherOf<T, L>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, I>,
{
    layer
        .with_layer_needs::<T, L, Q, HeldSetNeeds<T, L>, _>(|needs| {
            let ((result, changed), notify) = needs.next(|list_pat![set, publisher]| {
                let result = op(set.streams_mut(), publisher.publisher_mut());
                (result, publisher.take_changed().is_some())
            });
            if changed {
                notify.next(|mut firing| firing.fire(()));
            }
            result
        })
        .map_err(LayerEndedError::new)
}

/// Opening, accepting and handing back, written once for every stream set.
///
/// `Q` is the composition of the connection, and `I` the place of the
/// stream intents in its sum of intents, which follows from its parts.
impl<T, L, S, A> EstablishedLayerHandle<T, L, S, A> {
    /// Hand the writer's `credential` back to the stream set.
    fn reclaim_writer<Q, I>(layer: &SharedEstablishedLayer<S>, credential: StreamWriterCredential)
    where
        T: Choices,
        L: LogicalPathKeys
            + PartStarts<T, L>
            + ConnectionErrorsOf
            + StreamResetsOf
            + StreamSetPositions<Intent = I>
            + 'static,
        S: SharedConnection<Driver = ConnectionDriver<Q>>,
        Q: StreamAccess<T, L>,
        I: 'static,
        SendTypes<T, L>: HostSendStrategyTypes,
        StreamSetFamilyOf<T>:
            ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
        StreamsOf<T, L>: StreamSet<
                CloseCauseOf<T, L>,
                SendTypes<T, L>,
                StreamResetsOfParts<L>,
                SendParameters = SendParametersOf<T>,
            >,
        PublisherOf<T, L>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, I>,
    {
        let _ = with_held_set::<T, L, Q, S, _, I>(layer, |set, publish| {
            set.reclaim_writer::<I, _>(publish, credential);
        });
    }

    /// Hand the reader's `credential` back to the stream set.
    fn reclaim_reader<Q, I>(layer: &SharedEstablishedLayer<S>, credential: StreamReaderCredential)
    where
        T: Choices,
        L: LogicalPathKeys
            + PartStarts<T, L>
            + ConnectionErrorsOf
            + StreamResetsOf
            + StreamSetPositions<Intent = I>
            + 'static,
        S: SharedConnection<Driver = ConnectionDriver<Q>>,
        Q: StreamAccess<T, L>,
        I: 'static,
        SendTypes<T, L>: HostSendStrategyTypes,
        StreamSetFamilyOf<T>:
            ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
        StreamsOf<T, L>: StreamSet<
                CloseCauseOf<T, L>,
                SendTypes<T, L>,
                StreamResetsOfParts<L>,
                SendParameters = SendParametersOf<T>,
            >,
        PublisherOf<T, L>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, I>,
    {
        let _ = with_held_set::<T, L, Q, S, _, I>(layer, |set, publish| {
            set.reclaim_reader::<I, _>(publish, credential);
        });
    }

    /// The writer of `id`.
    #[allow(clippy::type_complexity)] // a writer of five type parameters
    fn held_writer<Q, I>(&self, id: StreamId) -> StreamWriter<SendOf<T, L, S, I>, NoSendOptions>
    where
        T: Choices,
        L: LogicalPathKeys
            + PartStarts<T, L>
            + ConnectionErrorsOf
            + StreamResetsOf
            + StreamSetPositions<Intent = I>
            + 'static,
        S: SharedConnection<Driver = ConnectionDriver<Q>>,
        Q: StreamAccess<T, L>,
        I: 'static,
        SendTypes<T, L>: HostSendStrategyTypes,
        StreamSetFamilyOf<T>:
            ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
        StreamsOf<T, L>: StreamSet<
                CloseCauseOf<T, L>,
                SendTypes<T, L>,
                StreamResetsOfParts<L>,
                SendParameters = SendParametersOf<T>,
            >,
        PublisherOf<T, L>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, I>,
    {
        StreamWriter::new(SharedStreamSend::new(
            self.reach().clone(),
            StreamWriterCredential::new(id),
            Self::reclaim_writer::<Q, I>,
        ))
    }

    /// The reader of `credential`.
    #[allow(clippy::type_complexity)] // a reader of six type parameters
    fn held_reader<Q, I>(
        &self,
        credential: StreamReaderCredential,
    ) -> StreamReader<ReceiveOf<T, L, S, I, A>>
    where
        T: Choices,
        L: LogicalPathKeys
            + PartStarts<T, L>
            + ConnectionErrorsOf
            + StreamResetsOf
            + StreamSetPositions<Intent = I>
            + 'static,
        S: SharedConnection<Driver = ConnectionDriver<Q>>,
        Q: StreamAccess<T, L>,
        I: 'static,
        SendTypes<T, L>: HostSendStrategyTypes,
        StreamSetFamilyOf<T>:
            ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
        StreamsOf<T, L>: StreamSet<
                CloseCauseOf<T, L>,
                SendTypes<T, L>,
                StreamResetsOfParts<L>,
                SendParameters = SendParametersOf<T>,
            >,
        PublisherOf<T, L>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, I>,
        A: LayerSelection,
    {
        StreamReader::new(SharedStreamReceive::new(
            self.reach().clone(),
            credential,
            Self::reclaim_reader::<Q, I>,
        ))
    }

    /// Open a stream of `directionality` now, keeping any pending waiter
    /// registration in `waiter` for updates or cancellation.
    fn poll_open_held_now<Q, I>(
        &self,
        directionality: Directionality,
        waiter: &mut Option<OpenWaiterToken>,
        waker: &core::task::Waker,
    ) -> Result<StreamId, TryOpenStreamError<CloseCauseOf<T, L>>>
    where
        T: Choices,
        L: LogicalPathKeys
            + PartStarts<T, L>
            + ConnectionErrorsOf
            + StreamResetsOf
            + StreamSetPositions<Intent = I>
            + 'static,
        S: SharedConnection<Driver = ConnectionDriver<Q>>,
        Q: StreamAccess<T, L>,
        I: 'static,
        SendTypes<T, L>: HostSendStrategyTypes,
        StreamSetFamilyOf<T>:
            ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
        StreamsOf<T, L>: StreamSet<
                CloseCauseOf<T, L>,
                SendTypes<T, L>,
                StreamResetsOfParts<L>,
                SendParameters = SendParametersOf<T>,
            >,
        PublisherOf<T, L>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, I>,
    {
        with_held_set::<T, L, Q, S, _, I>(self.reach(), |set, publish| {
            set.poll_open_held::<I, _>(publish, directionality, waiter, waker)
        })
        .unwrap_or_else(|ended| {
            *waiter = None;
            Err(ended.into())
        })
    }

    /// Open a stream of `directionality` now; at the limit, keep `waker` if
    /// one is given.
    fn open_held_now<Q, I>(
        &self,
        directionality: Directionality,
        waker: Option<&core::task::Waker>,
    ) -> Result<StreamId, TryOpenStreamError<CloseCauseOf<T, L>>>
    where
        T: Choices,
        L: LogicalPathKeys
            + PartStarts<T, L>
            + ConnectionErrorsOf
            + StreamResetsOf
            + StreamSetPositions<Intent = I>
            + 'static,
        S: SharedConnection<Driver = ConnectionDriver<Q>>,
        Q: StreamAccess<T, L>,
        I: 'static,
        SendTypes<T, L>: HostSendStrategyTypes,
        StreamSetFamilyOf<T>:
            ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
        StreamsOf<T, L>: StreamSet<
                CloseCauseOf<T, L>,
                SendTypes<T, L>,
                StreamResetsOfParts<L>,
                SendParameters = SendParametersOf<T>,
            >,
        PublisherOf<T, L>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, I>,
    {
        with_held_set::<T, L, Q, S, _, I>(self.reach(), |set, publish| {
            set.open_held::<I, _>(publish, directionality, waker)
        })
        .unwrap_or_else(|ended| Err(ended.into()))
    }

    /// The next stream of `directionality` the peer opened, or `Pending`
    /// with the waker of `cx` kept.
    fn poll_accept_held_now<Q, I>(
        &self,
        cx: &mut core::task::Context<'_>,
        directionality: Directionality,
    ) -> Poll<Result<StreamReaderCredential, LayerEndedError<CloseCauseOf<T, L>>>>
    where
        T: Choices,
        L: LogicalPathKeys
            + PartStarts<T, L>
            + ConnectionErrorsOf
            + StreamResetsOf
            + StreamSetPositions<Intent = I>
            + 'static,
        S: SharedConnection<Driver = ConnectionDriver<Q>>,
        Q: StreamAccess<T, L>,
        I: 'static,
        SendTypes<T, L>: HostSendStrategyTypes,
        StreamSetFamilyOf<T>:
            ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
        StreamsOf<T, L>: StreamSet<
                CloseCauseOf<T, L>,
                SendTypes<T, L>,
                StreamResetsOfParts<L>,
                SendParameters = SendParametersOf<T>,
            >,
        PublisherOf<T, L>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, I>,
    {
        with_held_set::<T, L, Q, S, _, I>(self.reach(), |set, _| {
            set.poll_accept_held(cx, directionality).map_ok(|id| {
                let credential = StreamReaderCredential::new(id);
                if set.received_zero_rtt(&credential) {
                    credential.note_zero_rtt();
                }
                credential
            })
        })
        .unwrap_or_else(|ended| Poll::Ready(Err(ended)))
    }
}

/// What a wait to open gives for one try: at the limit it waits.
fn waited<X, C>(opened: Result<X, TryOpenStreamError<C>>) -> Poll<Result<X, LayerEndedError<C>>> {
    match opened {
        Ok(opened) => Poll::Ready(Ok(opened)),
        Err(TryOpenStreamError::AtLimit) => Poll::Pending,
        Err(TryOpenStreamError::LayerEnded { source }) => Poll::Ready(Err(source)),
    }
}

/// The handle of an established layer opens this side's streams through
/// the shared connection, whatever its stream set: each try, and each poll
/// of a wait, lends the layer once and has the set open a stream whose
/// parts it keeps for their holders, lent the send strategy's publisher, with
/// `I` the place of the stream intents, which follows from the
/// composition's parts. What it opens holds the connection, the layer's
/// identity, the stream's ID and the credential itself.
impl<T, L, S, A, Q, I> OpenStreams<I> for EstablishedLayerHandle<T, L, S, A>
where
    T: Choices,
    L: LogicalPathKeys
        + PartStarts<T, L>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions<Intent = I>
        + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: StreamAccess<T, L>,
    I: 'static,
    SendTypes<T, L>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, L>: StreamSet<
            CloseCauseOf<T, L>,
            SendTypes<T, L>,
            StreamResetsOfParts<L>,
            SendParameters = SendParametersOf<T>,
        >,
    PublisherOf<T, L>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, I>,
    A: LayerSelection,
{
    type SendCapability = SendOf<T, L, S, I>;
    type ReceiveCapability = ReceiveOf<T, L, S, I, A>;
    type CloseCause = CloseCauseOf<T, L>;

    fn open_bi(
        &self,
    ) -> impl Future<
        Output = Result<
            (
                StreamWriter<Self::SendCapability, NoSendOptions>,
                StreamReader<Self::ReceiveCapability>,
            ),
            LayerEndedError<CloseCauseOf<T, L>>,
        >,
    > {
        OpenHeldFuture {
            handle: self,
            directionality: Directionality::Bidirectional,
            waiter: None,
            completed: false,
            map: |handle, id| {
                (
                    handle.held_writer::<Q, I>(id),
                    handle.held_reader::<Q, I>(StreamReaderCredential::new(id)),
                )
            },
            _marker: PhantomData,
        }
    }

    fn open_uni(
        &self,
    ) -> impl Future<
        Output = Result<
            StreamWriter<Self::SendCapability, NoSendOptions>,
            LayerEndedError<CloseCauseOf<T, L>>,
        >,
    > {
        OpenHeldFuture {
            handle: self,
            directionality: Directionality::Unidirectional,
            waiter: None,
            completed: false,
            map: |handle, id| handle.held_writer::<Q, I>(id),
            _marker: PhantomData,
        }
    }

    fn try_open_bi(
        &self,
    ) -> Result<
        (
            StreamWriter<Self::SendCapability, NoSendOptions>,
            StreamReader<Self::ReceiveCapability>,
        ),
        TryOpenStreamError<CloseCauseOf<T, L>>,
    > {
        self.open_held_now::<Q, I>(Directionality::Bidirectional, None)
            .map(|id| {
                (
                    self.held_writer(id),
                    self.held_reader(StreamReaderCredential::new(id)),
                )
            })
    }

    fn try_open_uni(
        &self,
    ) -> Result<
        StreamWriter<Self::SendCapability, NoSendOptions>,
        TryOpenStreamError<CloseCauseOf<T, L>>,
    > {
        self.open_held_now::<Q, I>(Directionality::Unidirectional, None)
            .map(|id| self.held_writer(id))
    }
}

/// Future returned by [`OpenStreams::open_bi`] and [`OpenStreams::open_uni`]
/// that unregisters its pending waiter entry when dropped.
struct OpenHeldFuture<'a, T, L, S, A, Q, I, R>
where
    T: Choices,
    L: LogicalPathKeys
        + PartStarts<T, L>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions<Intent = I>
        + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: StreamAccess<T, L>,
    I: 'static,
    SendTypes<T, L>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, L>: StreamSet<
            CloseCauseOf<T, L>,
            SendTypes<T, L>,
            StreamResetsOfParts<L>,
            SendParameters = SendParametersOf<T>,
        >,
    PublisherOf<T, L>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, I>,
{
    handle: &'a EstablishedLayerHandle<T, L, S, A>,
    directionality: Directionality,
    waiter: Option<OpenWaiterToken>,
    completed: bool,
    map: fn(&EstablishedLayerHandle<T, L, S, A>, StreamId) -> R,
    _marker: PhantomData<fn() -> (Q, I)>,
}

impl<T, L, S, A, Q, I, R> Unpin for OpenHeldFuture<'_, T, L, S, A, Q, I, R>
where
    T: Choices,
    L: LogicalPathKeys
        + PartStarts<T, L>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions<Intent = I>
        + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: StreamAccess<T, L>,
    I: 'static,
    SendTypes<T, L>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, L>: StreamSet<
            CloseCauseOf<T, L>,
            SendTypes<T, L>,
            StreamResetsOfParts<L>,
            SendParameters = SendParametersOf<T>,
        >,
    PublisherOf<T, L>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, I>,
{
}

impl<T, L, S, A, Q, I, R> Future for OpenHeldFuture<'_, T, L, S, A, Q, I, R>
where
    T: Choices,
    L: LogicalPathKeys
        + PartStarts<T, L>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions<Intent = I>
        + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: StreamAccess<T, L>,
    I: 'static,
    SendTypes<T, L>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, L>: StreamSet<
            CloseCauseOf<T, L>,
            SendTypes<T, L>,
            StreamResetsOfParts<L>,
            SendParameters = SendParametersOf<T>,
        >,
    PublisherOf<T, L>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, I>,
{
    type Output = Result<R, LayerEndedError<CloseCauseOf<T, L>>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.completed {
            return Poll::Pending;
        }
        let this = &mut *self;
        let result = this.handle.poll_open_held_now::<Q, I>(
            this.directionality,
            &mut this.waiter,
            cx.waker(),
        );
        match waited(result) {
            Poll::Ready(Ok(id)) => {
                this.completed = true;
                this.waiter = None;
                Poll::Ready(Ok((this.map)(this.handle, id)))
            }
            Poll::Ready(Err(ended)) => {
                this.completed = true;
                this.waiter = None;
                Poll::Ready(Err(ended))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T, L, S, A, Q, I, R> Drop for OpenHeldFuture<'_, T, L, S, A, Q, I, R>
where
    T: Choices,
    L: LogicalPathKeys
        + PartStarts<T, L>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions<Intent = I>
        + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: StreamAccess<T, L>,
    I: 'static,
    SendTypes<T, L>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, L>: StreamSet<
            CloseCauseOf<T, L>,
            SendTypes<T, L>,
            StreamResetsOfParts<L>,
            SendParameters = SendParametersOf<T>,
        >,
    PublisherOf<T, L>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, I>,
{
    fn drop(&mut self) {
        if !self.completed
            && let Some(waiter) = self.waiter.take()
        {
            let next = with_held_set::<T, L, Q, S, _, I>(self.handle.reach(), |set, _| {
                set.cancel_open_wait(self.directionality, waiter)
            })
            .ok()
            .flatten();
            if let Some(waker) = next {
                waker.wake();
            }
        }
    }
}

/// The handle of an established layer accepts the peer's streams through
/// the shared connection, whatever its stream set, in the order their
/// first frames arrived; each poll lends the layer once, and `I` is as for
/// opening.
impl<T, L, S, A, Q, I> AcceptStreams<I> for EstablishedLayerHandle<T, L, S, A>
where
    T: Choices,
    L: LogicalPathKeys
        + PartStarts<T, L>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions<Intent = I>
        + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: StreamAccess<T, L>,
    I: 'static,
    SendTypes<T, L>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, L>: StreamSet<
            CloseCauseOf<T, L>,
            SendTypes<T, L>,
            StreamResetsOfParts<L>,
            SendParameters = SendParametersOf<T>,
        >,
    PublisherOf<T, L>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, I>,
    A: LayerSelection,
{
    type SendCapability = SendOf<T, L, S, I>;
    type ReceiveCapability = ReceiveOf<T, L, S, I, A>;
    type CloseCause = CloseCauseOf<T, L>;

    fn accept_bi(
        &self,
    ) -> impl Future<
        Output = Result<
            (
                StreamWriter<Self::SendCapability, NoSendOptions>,
                StreamReader<Self::ReceiveCapability>,
            ),
            LayerEndedError<CloseCauseOf<T, L>>,
        >,
    > {
        poll_fn(move |cx| {
            self.poll_accept_held_now::<Q, I>(cx, Directionality::Bidirectional)
                .map_ok(|credential| {
                    (
                        self.held_writer(credential.stream_id()),
                        self.held_reader(credential),
                    )
                })
        })
    }

    fn accept_uni(
        &self,
    ) -> impl Future<
        Output = Result<StreamReader<Self::ReceiveCapability>, LayerEndedError<CloseCauseOf<T, L>>>,
    > {
        poll_fn(move |cx| {
            self.poll_accept_held_now::<Q, I>(cx, Directionality::Unidirectional)
                .map_ok(|credential| self.held_reader(credential))
        })
    }
}

// ---- the operations of the capabilities ----

/// The stream set of `T` and `L`, as the capabilities name it.
type HeldSetOf<T, L> = StreamsOf<T, L>;

/// The failure of a read through the shared connection, in the stream set
/// of `T` and `L`.
type SharedReadErrorOf<T, L> =
    ReadError<
        <HeldSetOf<T, L> as StreamSet<
            CloseCauseOf<T, L>,
            SendTypes<T, L>,
            StreamResetsOfParts<L>,
        >>::ReceiveTerminationReason,
        CloseCauseOf<T, L>,
        <StreamResetsOfParts<L> as StreamResets>::Remote,
    >;

/// What the operations of a sending capability reach, whatever the stream
/// set: the layer is lent once, with the set and the send strategy's
/// publisher it is lent, and the set finds the part by the stream's ID the
/// credential lent to it names; when the set published there, the
/// reactions to the changed send intents run afterwards. Once the layer
/// ended, how it ended.
///
/// `C` lends the credential it points to
/// ([`CredentialPointer::credential`]), as the credential itself,
/// [`Arc`](alloc::sync::Arc) and [`Rc`](alloc::rc::Rc) do.
impl<T, L, S, C, Q, I> SharedStreamSend<T, L, S, I, C>
where
    T: Choices,
    L: LogicalPathKeys
        + PartStarts<T, L>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions<Intent = I>
        + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: StreamAccess<T, L>,
    I: 'static,
    C: CredentialPointer<StreamWriterCredential>,
    SendTypes<T, L>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, L>: StreamSet<
            CloseCauseOf<T, L>,
            SendTypes<T, L>,
            StreamResetsOfParts<L>,
            SendParameters = SendParametersOf<T>,
        >,
    PublisherOf<T, L>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, I>,
{
    /// Lend the layer once to `op`, with the stream set, the publisher it
    /// is lent and the part this capability holds; otherwise how the layer
    /// ended.
    fn with_held<R>(
        &self,
        op: impl FnOnce(&mut HeldSetOf<T, L>, &mut PublisherOf<T, L>, &StreamWriterCredential) -> R,
    ) -> Result<R, LayerEndedError<CloseCauseOf<T, L>>> {
        // invariant: the credential leaves the capability only when it is
        // dropped or turned into another
        let Some(pointer) = self.credential.as_ref() else {
            return Err(held_part_gone(None));
        };
        let held = pointer.credential();
        with_held_set::<T, L, Q, S, _, I>(&self.layer, |set, publish| op(set, publish, held))
    }

    /// Resets the stream as `request` asks, a request of the reset kind
    /// ([`StreamResets::ResetRequest`]), through the stream set
    /// ([`StreamSet::reset_with`]). A part that adds the request gives the
    /// writer its capability through this.
    ///
    /// # Errors
    ///
    /// As [`StreamSet::reset_with`], and how the layer ended.
    pub fn reset_with(
        &mut self,
        request: <StreamResetsOfParts<L> as StreamResets>::ResetRequest,
    ) -> Result<(), <StreamResetsOfParts<L> as StreamResets>::ResetRequestError<CloseCauseOf<T, L>>>
    {
        self.with_held(|set, publish, held| set.reset_with::<I, _>(publish, held, request))
            .unwrap_or_else(|ended| Err(ended.into()))
    }
}

/// What the operations of a receiving capability reach, as for a sending
/// one; each also keeps whether the stream had data in 0-RTT packets.
impl<T, L, S, C, Q, I, Ro> SharedStreamReceive<T, L, S, I, C, Ro>
where
    T: Choices,
    L: LogicalPathKeys
        + PartStarts<T, L>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions<Intent = I>
        + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: StreamAccess<T, L>,
    I: 'static,
    C: CredentialPointer<StreamReaderCredential>,
    SendTypes<T, L>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, L>: StreamSet<
            CloseCauseOf<T, L>,
            SendTypes<T, L>,
            StreamResetsOfParts<L>,
            SendParameters = SendParametersOf<T>,
        >,
    PublisherOf<T, L>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, I>,
{
    /// Whether the shared credential has already recorded 0-RTT data.
    fn cached_zero_rtt(&self) -> bool {
        self.credential
            .as_ref()
            .is_some_and(|pointer| pointer.credential().received_zero_rtt())
    }

    /// Lend the layer once to `op`, as [`SharedStreamSend::with_held`]
    /// does, after keeping whether the stream had data in 0-RTT packets on
    /// the shared credential.
    fn with_held<R>(
        &self,
        op: impl FnOnce(&mut HeldSetOf<T, L>, &mut PublisherOf<T, L>, &StreamReaderCredential) -> R,
    ) -> Result<R, LayerEndedError<CloseCauseOf<T, L>>> {
        // invariant: as for the sending capability
        let Some(pointer) = self.credential.as_ref() else {
            return Err(held_part_gone(None));
        };
        let held = pointer.credential();
        with_held_set::<T, L, Q, S, _, I>(&self.layer, |set, publish| {
            if set.received_zero_rtt(held) {
                held.note_zero_rtt();
            }
            op(set, publish, held)
        })
    }
}

/// A writer through the shared connection writes through the stream set,
/// whatever it is ([`StreamSet::poll_write`] and the others).
impl<T, L, S, C, Q, I> StreamWrite for SharedStreamSend<T, L, S, I, C>
where
    T: Choices,
    L: LogicalPathKeys
        + PartStarts<T, L>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions<Intent = I>
        + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: StreamAccess<T, L>,
    I: 'static,
    C: CredentialPointer<StreamWriterCredential>,
    SendTypes<T, L>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, L>: StreamSet<
            CloseCauseOf<T, L>,
            SendTypes<T, L>,
            StreamResetsOfParts<L>,
            SendParameters = SendParametersOf<T>,
        >,
    PublisherOf<T, L>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, I>,
{
    type Parameters = SendParametersOf<T>;
    type Destination = AnyActiveLinkPath;
    type CloseCause = CloseCauseOf<T, L>;
    type WriteLimitReason = <HeldSetOf<T, L> as StreamSet<
        CloseCauseOf<T, L>,
        SendTypes<T, L>,
        StreamResetsOfParts<L>,
    >>::WriteLimitReason;

    fn poll_write_with<B: Buf + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        input: &mut B,
        parameters: &SendParametersOf<T>,
        destination: &AnyActiveLinkPath,
    ) -> Poll<Result<WriteReport, WriteError<Self::WriteLimitReason, CloseCauseOf<T, L>>>> {
        self.with_held(|set, publish, held| {
            set.poll_write::<I, _, B>(publish, held, cx, input, parameters, destination)
        })
        .unwrap_or_else(|ended| Poll::Ready(Err(ended.into())))
    }

    fn close(&mut self) -> Result<(), CloseError<CloseCauseOf<T, L>>> {
        self.with_held(|set, publish, held| set.close::<I, _>(publish, held))
            .unwrap_or_else(|ended| Err(ended.into()))
    }

    fn reset(&mut self, code: ApplicationErrorCode) -> Result<(), ResetError<CloseCauseOf<T, L>>> {
        self.with_held(|set, publish, held| set.reset::<I, _>(publish, held, code))
            .unwrap_or_else(|ended| Err(ended.into()))
    }

    fn flush(&mut self) -> impl Future<Output = Result<(), FlushError<CloseCauseOf<T, L>>>> {
        poll_fn(|cx| {
            self.with_held(|set, _, held| set.poll_flushed(held, cx))
                .unwrap_or_else(|ended| Poll::Ready(Err(ended.into())))
        })
    }

    fn all_acknowledged(
        &mut self,
    ) -> impl Future<Output = Result<(), AllAcknowledgedError<CloseCauseOf<T, L>>>> {
        poll_fn(|cx| {
            self.with_held(|set, _, held| set.poll_all_acknowledged(held, cx))
                .unwrap_or_else(|ended| Poll::Ready(Err(ended.into())))
        })
    }
}

/// A reader through the shared connection stops through the stream set.
impl<T, L, S, C, Q, I, Ro> StreamRead for SharedStreamReceive<T, L, S, I, C, Ro>
where
    T: Choices,
    L: LogicalPathKeys
        + PartStarts<T, L>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions<Intent = I>
        + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: StreamAccess<T, L>,
    I: 'static,
    C: CredentialPointer<StreamReaderCredential>,
    SendTypes<T, L>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, L>: StreamSet<
            CloseCauseOf<T, L>,
            SendTypes<T, L>,
            StreamResetsOfParts<L>,
            SendParameters = SendParametersOf<T>,
        >,
    PublisherOf<T, L>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, I>,
{
    type CloseCause = CloseCauseOf<T, L>;

    fn stop(&mut self, code: ApplicationErrorCode) -> Result<(), StopError<CloseCauseOf<T, L>>> {
        self.with_held(|set, publish, held| set.stop::<I, _>(publish, held, code))
            .unwrap_or_else(|ended| Err(ended.into()))
    }
}

/// A reader through the shared connection reads through the stream set.
impl<T, L, S, C, Q, I, Ro> Read for StreamReader<SharedStreamReceive<T, L, S, I, C, Ro>>
where
    T: Choices,
    L: LogicalPathKeys
        + PartStarts<T, L>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions<Intent = I>
        + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: StreamAccess<T, L>,
    I: 'static,
    C: CredentialPointer<StreamReaderCredential>,
    SendTypes<T, L>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, L>: StreamSet<
            CloseCauseOf<T, L>,
            SendTypes<T, L>,
            StreamResetsOfParts<L>,
            SendParameters = SendParametersOf<T>,
        >,
    PublisherOf<T, L>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, I>,
{
    type Error = SharedReadErrorOf<T, L>;
    type Metadata = ();

    fn poll_read<'visit, Output: BufMut + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        destination: &mut Output,
    ) -> Poll<Result<Option<ReadSegment<()>>, Self::Error>>
    where
        Self: 'visit,
    {
        host.get_pin_mut()
            .get_mut()
            .share
            .with_held(|set, publish, held| {
                set.poll_read_into::<I, _, Output>(publish, held, cx, destination)
            })
            .unwrap_or_else(|ended| Poll::Ready(Err(ended.into())))
            .map_ok(|count| {
                NonZeroUsize::new(count).map(|count| ReadSegment {
                    count,
                    metadata: (),
                })
            })
    }
}

/// A reader through the shared connection reads blocks through the stream
/// set, cut at the maximum.
impl<T, L, S, C, Q, I, Ro> ReadChunk for StreamReader<SharedStreamReceive<T, L, S, I, C, Ro>>
where
    T: Choices,
    L: LogicalPathKeys
        + PartStarts<T, L>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions<Intent = I>
        + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: StreamAccess<T, L>,
    I: 'static,
    C: CredentialPointer<StreamReaderCredential>,
    SendTypes<T, L>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, L>: StreamSet<
            CloseCauseOf<T, L>,
            SendTypes<T, L>,
            StreamResetsOfParts<L>,
            SendParameters = SendParametersOf<T>,
        >,
    PublisherOf<T, L>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, I>,
{
    type Chunk = <HeldSetOf<T, L> as StreamSet<
        CloseCauseOf<T, L>,
        SendTypes<T, L>,
        StreamResetsOfParts<L>,
    >>::Chunk;

    fn poll_read_chunk<'visit>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<Result<Option<ChunkSegment<Self::Chunk, ()>>, Self::Error>>
    where
        Self: 'visit,
    {
        host.get_pin_mut()
            .get_mut()
            .share
            .with_held(|set, publish, held| set.poll_read_chunk::<I, _>(publish, held, cx, maximum))
            .unwrap_or_else(|ended| Poll::Ready(Err(ended.into())))
            .map_ok(|chunk| {
                chunk.map(|chunk| ChunkSegment {
                    chunk,
                    metadata: (),
                })
            })
    }
}

/// A server's reader through the shared connection tells whether the
/// stream had data in 0-RTT packets; a client's has no such method:
///
/// ```compile_fail,E0599
/// # use sakuya_connection::v1::application_handles::{
/// #     shared_stream::SharedStreamReceive, stream::StreamReader,
/// # };
/// # use kasen_handshake::role::Client;
/// fn ask<T, L, S, I, C>(reader: &StreamReader<SharedStreamReceive<T, L, S, I, C, Client>>) -> bool
/// where
///     C: sakuya_connection::v1::application_handles::credential::CredentialPointer<
///         sakuya_connection::v1::streams::StreamReaderCredential,
///     >,
/// {
///     reader.received_zero_rtt()
/// }
/// ```
impl<T, L, S, C, Q, I> StreamReader<SharedStreamReceive<T, L, S, I, C, role::Server>>
where
    T: Choices,
    L: LogicalPathKeys
        + PartStarts<T, L>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions<Intent = I>
        + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: StreamAccess<T, L>,
    I: 'static,
    C: CredentialPointer<StreamReaderCredential>,
    SendTypes<T, L>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, L>: StreamSet<
            CloseCauseOf<T, L>,
            SendTypes<T, L>,
            StreamResetsOfParts<L>,
            SendParameters = SendParametersOf<T>,
        >,
    PublisherOf<T, L>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, I>,
{
    /// Whether a STREAM frame of the stream arrived in a 0-RTT packet and
    /// was taken: data the client sent in 0-RTT, which an attacker may
    /// replay (RFC 9001 §9.2), as the stream set tells it
    /// ([`StreamSet::received_zero_rtt`]). Once the layer ended, as any
    /// shared reader holding this stream's credential last read it from the
    /// set; every read and stop reads it too.
    pub fn received_zero_rtt(&self) -> bool {
        self.share
            .with_held(|set, _, held| set.received_zero_rtt(held))
            .unwrap_or_else(|_| self.share.cached_zero_rtt())
    }
}
