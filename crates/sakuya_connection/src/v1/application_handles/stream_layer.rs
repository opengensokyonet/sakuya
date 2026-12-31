//! The streams of an established layer as its stream set gives them to the
//! application ([`ApplicationStreams`]), and the entry to the layer they are
//! reached through ([`StreamLayerLender`]); the handle of the layer opens and
//! accepts them with these.

use core::fmt;

use sakuya_stream_v1::connection::LayerEndedError;

use super::{
    established_layer::{
        AcceptStreams, EstablishedLayerHandle, OpenStreams, SharedEstablishedLayer,
        TryOpenStreamError,
    },
    layer_call::{LayerCall, LayerLender, LayerOperation},
    shared_stream::StreamAccess,
    stream::{StreamSendOptions, StreamWriter},
};
use crate::{
    connection_driver::ConnectionComposition,
    shared::{ConnectionState, SharedState},
    v1::CloseCauseOf,
};

type ChoicesOf<S> = <<S as ConnectionState>::Composition as ConnectionComposition>::Choices;
type ProtocolOf<S> = <<S as ConnectionState>::Composition as ConnectionComposition>::Protocol;

/// What a stream set gives the application of its streams
/// (`ApplicationStreams`): the operations that open and accept streams, each
/// run by a [`LayerCall`], and the handles they
/// give.
///
/// `A` is the entry to the layer the set is lent through, which a handle may
/// keep; `Ij` is where the stream intents are in the composition's sum of
/// intents ([`StreamAccess::Intent`]), and `Ro` this side's role
/// ([`StreamAccess::Role`]).
///
/// The set is lent only while its layer has not ended
/// ([`LayerLender::with`]), so no operation gives that end. A handle may
/// borrow the layer again as it is dropped: the set makes one as the last
/// step of an operation, and gives it out at once.
pub trait ApplicationStreams<A: LayerLender<Set = Self>, Ij, Ro>: Sized {
    /// The share of a stream's sending part, which its writer holds.
    type SendStream: StreamSendOptions
        + super::stream::LocalSend
        + super::stream::CloseStream<CloseCause = A::CloseCause>;
    /// The reader of a stream, which holds its receiving part.
    type ReceiveStream: super::stream::ReadProgress
        + super::stream::PeerReceive<CloseCause = A::CloseCause>;
    /// Opening a bidirectional stream.
    type OpenBi: LayerOperation<A, Output = (StreamWriter<Self::SendStream>, Self::ReceiveStream)>
        + 'static;
    /// Opening a unidirectional stream.
    type OpenUni: LayerOperation<A, Output = StreamWriter<Self::SendStream>> + 'static;
    /// Accepting the next bidirectional stream the peer opened.
    type AcceptBi: LayerOperation<A, Output = (StreamWriter<Self::SendStream>, Self::ReceiveStream)>
        + 'static;
    /// Accepting the next unidirectional stream the peer opened.
    type AcceptUni: LayerOperation<A, Output = Self::ReceiveStream> + 'static;

    /// Open a bidirectional stream, waiting while the peer's limit on this
    /// side's streams allows none.
    fn open_bi() -> Self::OpenBi;

    /// Open a unidirectional stream, waiting as [`open_bi`](Self::open_bi)
    /// does.
    fn open_uni() -> Self::OpenUni;

    /// Accept the next bidirectional stream the peer opened, in the order
    /// they opened.
    fn accept_bi() -> Self::AcceptBi;

    /// Accept the next unidirectional stream the peer opened, in the order
    /// they opened.
    fn accept_uni() -> Self::AcceptUni;

    /// Open a bidirectional stream at once. At the peer's limit the peer is
    /// told that this side is blocked (STREAMS_BLOCKED, RFC 9000 §4.6), as it
    /// is when [`open_bi`](Self::open_bi) waits.
    ///
    /// # Errors
    ///
    /// [`TryOpenStreamError::AtLimit`] at the limit.
    #[allow(clippy::type_complexity)] // a writer and a reader
    fn try_open_bi(
        set: &mut Self,
        publish: &mut A::Publisher,
        lender: &A,
    ) -> Result<
        (StreamWriter<Self::SendStream>, Self::ReceiveStream),
        TryOpenStreamError<A::CloseCause>,
    >;

    /// Open a unidirectional stream at once, as
    /// [`try_open_bi`](Self::try_open_bi) does.
    ///
    /// # Errors
    ///
    /// As [`try_open_bi`](Self::try_open_bi).
    fn try_open_uni(
        set: &mut Self,
        publish: &mut A::Publisher,
        lender: &A,
    ) -> Result<StreamWriter<Self::SendStream>, TryOpenStreamError<A::CloseCause>>;
}

/// The entry to an established layer that lends its stream set, with the send
/// strategy's publisher (`StreamLayerLender`), through the shared connection.
/// A clone is an entry to the same layer.
pub struct StreamLayerLender<S> {
    layer: SharedEstablishedLayer<S>,
}

impl<S> StreamLayerLender<S> {
    /// The entry to the streams of `layer`.
    pub fn new(layer: SharedEstablishedLayer<S>) -> Self {
        Self { layer }
    }
}

impl<S: Clone> Clone for StreamLayerLender<S> {
    fn clone(&self) -> Self {
        Self {
            layer: self.layer.clone(),
        }
    }
}

impl<S> fmt::Debug for StreamLayerLender<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamLayerLender")
            .field("layer", &self.layer)
            .finish()
    }
}

/// It lends as [`StreamAccess::lend_streams`] of the composition does.
impl<S: SharedState + Clone + ConnectionState<Composition: StreamAccess>> LayerLender
    for StreamLayerLender<S>
{
    type Set = SetOf<S>;
    type Publisher = <S::Composition as StreamAccess>::Publisher;
    type CloseCause = CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>;

    fn with<R>(
        &self,
        op: impl FnOnce(&mut Self::Set, &mut Self::Publisher) -> R,
    ) -> Result<R, LayerEndedError<Self::CloseCause>> {
        S::Composition::lend_streams(&self.layer, op)
    }
}

type SetOf<S> = <<S as ConnectionState>::Composition as StreamAccess>::Set;
/// Where the stream intents are in the composition's sum of intents.
type PlaceOf<S> = <<S as ConnectionState>::Composition as StreamAccess>::Intent;
/// This side's role.
type RoleOf<S> = <<S as ConnectionState>::Composition as StreamAccess>::Role;

impl<S: SharedState + Clone + ConnectionState> EstablishedLayerHandle<S> {
    /// The entry to the layer's streams.
    fn streams(&self) -> StreamLayerLender<S> {
        StreamLayerLender::new(self.reach().clone())
    }
}

/// The layer's stream set opens the streams, whatever the set.
impl<S> OpenStreams for EstablishedLayerHandle<S>
where
    S: SharedState + Clone + ConnectionState<Composition: StreamAccess> + 'static,
    SetOf<S>: ApplicationStreams<StreamLayerLender<S>, PlaceOf<S>, RoleOf<S>>,
{
    type SendStream =
        <SetOf<S> as ApplicationStreams<StreamLayerLender<S>, PlaceOf<S>, RoleOf<S>>>::SendStream;
    type ReceiveStream = <SetOf<S> as ApplicationStreams<
        StreamLayerLender<S>,
        PlaceOf<S>,
        RoleOf<S>,
    >>::ReceiveStream;
    type OpenBi = LayerCall<
        StreamLayerLender<S>,
        <SetOf<S> as ApplicationStreams<StreamLayerLender<S>, PlaceOf<S>, RoleOf<S>>>::OpenBi,
    >;
    type OpenUni = LayerCall<
        StreamLayerLender<S>,
        <SetOf<S> as ApplicationStreams<StreamLayerLender<S>, PlaceOf<S>, RoleOf<S>>>::OpenUni,
    >;

    fn open_bi(&self) -> Self::OpenBi {
        LayerCall::new(self.streams(), <SetOf<S>>::open_bi())
    }

    fn open_uni(&self) -> Self::OpenUni {
        LayerCall::new(self.streams(), <SetOf<S>>::open_uni())
    }

    fn try_open_bi(
        &self,
    ) -> Result<
        (StreamWriter<Self::SendStream>, Self::ReceiveStream),
        TryOpenStreamError<Self::CloseCause>,
    > {
        let lender = self.streams();
        lender.with(|set, publish| <SetOf<S>>::try_open_bi(set, publish, &lender))?
    }

    fn try_open_uni(
        &self,
    ) -> Result<StreamWriter<Self::SendStream>, TryOpenStreamError<Self::CloseCause>> {
        let lender = self.streams();
        lender.with(|set, publish| <SetOf<S>>::try_open_uni(set, publish, &lender))?
    }
}

/// The layer's stream set accepts the streams, whatever the set.
impl<S> AcceptStreams for EstablishedLayerHandle<S>
where
    S: SharedState + Clone + ConnectionState<Composition: StreamAccess> + 'static,
    SetOf<S>: ApplicationStreams<StreamLayerLender<S>, PlaceOf<S>, RoleOf<S>>,
{
    type SendStream =
        <SetOf<S> as ApplicationStreams<StreamLayerLender<S>, PlaceOf<S>, RoleOf<S>>>::SendStream;
    type ReceiveStream = <SetOf<S> as ApplicationStreams<
        StreamLayerLender<S>,
        PlaceOf<S>,
        RoleOf<S>,
    >>::ReceiveStream;
    type AcceptBi = LayerCall<
        StreamLayerLender<S>,
        <SetOf<S> as ApplicationStreams<StreamLayerLender<S>, PlaceOf<S>, RoleOf<S>>>::AcceptBi,
    >;
    type AcceptUni = LayerCall<
        StreamLayerLender<S>,
        <SetOf<S> as ApplicationStreams<StreamLayerLender<S>, PlaceOf<S>, RoleOf<S>>>::AcceptUni,
    >;

    fn accept_bi(&self) -> Self::AcceptBi {
        LayerCall::new(self.streams(), <SetOf<S>>::accept_bi())
    }

    fn accept_uni(&self) -> Self::AcceptUni {
        LayerCall::new(self.streams(), <SetOf<S>>::accept_uni())
    }
}

use crate::v1::streams::credit::{self, StreamLimits};
use sakuya_wire_v1::{stream_count::StreamCount, stream_id::Directionality};
impl<S> super::established_layer::StreamCredit for EstablishedLayerHandle<S>
where
    S: SharedState + Clone + ConnectionState<Composition: StreamAccess> + 'static,
    SetOf<S>: StreamLimits,
{
    type WaitForCredit =
        impl core::future::Future<Output = Result<(), LayerEndedError<Self::CloseCause>>> + 'static;
    fn can_open(
        &self,
        direction: Directionality,
    ) -> Result<bool, LayerEndedError<Self::CloseCause>> {
        self.streams().with(|set, _| set.can_open(direction))
    }
    fn wait_for_credit(&self, direction: Directionality) -> Self::WaitForCredit {
        credit::wait(self.streams(), direction)
    }
}
impl<S> super::established_layer::PeerStreamLimit for EstablishedLayerHandle<S>
where
    S: SharedState + Clone + ConnectionState<Composition: StreamAccess>,
    SetOf<S>: StreamLimits,
{
    fn peer_limit(
        &self,
        direction: Directionality,
    ) -> Result<StreamCount, LayerEndedError<Self::CloseCause>> {
        self.streams().with(|set, _| set.peer_limit(direction))
    }
}
