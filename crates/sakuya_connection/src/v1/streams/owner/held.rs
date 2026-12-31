//! Holding the stream halves of a selected set.

use core::{
    fmt,
    task::{Poll, Waker},
};
use sakuya_stream_v1::connection::{LayerEnd, LayerEndedError};
use sakuya_wire_v1::stream_id::{Directionality, StreamId};

use super::{
    NoticesOf, SelectedSetOf,
    borrowed::{SelectedReader, SelectedWriter},
    notices::Notice,
};
use crate::{
    error::ConnectionErrorsOf,
    protocol::StreamResetsOfParts,
    v1::{
        Choices, CloseCauseOf, SendParametersOf,
        application_handles::established_layer::TryOpenStreamError,
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, StrategyPublisherFor,
        },
        streams::{
            StreamSetFamily, StreamWaiter, StreamWaiterToken, held_ends::HeldEnds,
            native_set::StreamSetPositions, send::StreamIntent,
        },
    },
};

type Accepted<T, P> = Result<HeldStream<T, P>, LayerEndedError<CloseCauseOf<T, P>>>;

/// The halves held for an opened or accepted stream. Each half may be
/// handed to its own task. Dropping a half cancels its waits immediately.
/// Tasks are released outside any enclosing application or connection
/// loan. The driver processes the returned half in protocol order.
#[must_use = "dropping the stream returns its halves to the driver"]
pub enum HeldStream<T: Choices, P: ConnectionErrorsOf> {
    /// A bidirectional stream opened by either side.
    Bidirectional {
        /// This endpoint's sending half.
        writer: HeldWriter<T, P>,
        /// This endpoint's receiving half.
        reader: HeldReader<T, P>,
    },
    /// A unidirectional stream opened locally.
    Sending(HeldWriter<T, P>),
    /// A unidirectional stream opened by the peer.
    Receiving(HeldReader<T, P>),
}

impl<T: Choices, P: ConnectionErrorsOf> fmt::Debug for HeldStream<T, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bidirectional { writer, reader } => f
                .debug_struct("Bidirectional")
                .field("writer", writer)
                .field("reader", reader)
                .finish(),
            Self::Sending(writer) => f.debug_tuple("Sending").field(writer).finish(),
            Self::Receiving(reader) => f.debug_tuple("Receiving").field(reader).finish(),
        }
    }
}

macro_rules! held_half {
    ($name:ident, $tasks:ident, $notice:ident, $doc:literal) => {
        #[doc = $doc]
        #[must_use = "dropping a held half cancels its waits and returns it to the driver"]
        pub struct $name<T: Choices, P: ConnectionErrorsOf> {
            notices: NoticesOf<T, P>,
            tasks: super::tasks::$tasks,
            id: StreamId,
        }

        impl<T: Choices, P: ConnectionErrorsOf> $name<T, P> {
            fn new(notices: &NoticesOf<T, P>, id: StreamId) -> Self {
                Self {
                    notices: notices.share(),
                    tasks: Default::default(),
                    id,
                }
            }

            /// The stream identifier within the originating layer.
            pub fn stream_id(&self) -> StreamId {
                self.id
            }

            /// The original layer's end, including rejection of early data.
            /// The reason remains available after a new layer starts.
            pub fn end(&self) -> Option<LayerEnd<CloseCauseOf<T, P>>> {
                self.notices.end()
            }
        }

        impl<T: Choices, P: ConnectionErrorsOf> fmt::Debug for $name<T, P> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name))
                    .field("stream_id", &self.id)
                    .finish_non_exhaustive()
            }
        }

        impl<T: Choices, P: ConnectionErrorsOf> Drop for $name<T, P> {
            fn drop(&mut self) {
                let _hold = self.notices.wakes.hold();
                self.tasks.cancel();
                self.notices.reclaim(Notice::$notice(self.id));
            }
        }
    };
}

held_half!(
    HeldWriter,
    WriterTasks,
    ReclaimWriter,
    "A sending half, usable through the originating layer's stream access."
);
held_half!(
    HeldReader,
    ReaderTasks,
    ReclaimReader,
    "A receiving half, usable through the originating layer's stream access."
);

/// A short borrow of the active stream set and its publisher. Held halves
/// follow the layer through a representation change, but cannot be used
/// through a different connection or a replacement layer.
///
/// The set is one of this crate's, as
/// [`UseStreams`](crate::v1::continuation::UseStreams) says.
pub struct SelectedStreamAccess<'a, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
{
    pub(super) streams: &'a mut SelectedSetOf<T, P, F>,
    pub(super) publisher: &'a mut PublisherOf<T, P>,
    pub(super) notices: &'a NoticesOf<T, P>,
}

impl<T, P, F> SelectedStreamAccess<'_, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    pub(in crate::v1) fn with_set<O>(
        &mut self,
        op: impl FnOnce(&mut SelectedSetOf<T, P, F>, &mut PublisherOf<T, P>) -> O,
    ) -> O {
        op(self.streams, self.publisher)
    }

    fn bidirectional(&self, id: StreamId) -> HeldStream<T, P> {
        HeldStream::Bidirectional {
            writer: HeldWriter::new(self.notices, id),
            reader: HeldReader::new(self.notices, id),
        }
    }

    /// Open a local stream; at the peer's limit, `waiter` waits if one is
    /// given.
    ///
    /// # Errors
    ///
    /// Returns the set's limit or layer-end error unchanged.
    pub fn open_held(
        &mut self,
        directionality: Directionality,
        waiter: Option<StreamWaiter<'_>>,
    ) -> Result<HeldStream<T, P>, TryOpenStreamError<CloseCauseOf<T, P>>> {
        let id = self
            .streams
            .open_held::<P::Intent, _>(self.publisher, directionality, waiter)?;
        Ok(match directionality {
            Directionality::Bidirectional => self.bidirectional(id),
            Directionality::Unidirectional => {
                HeldStream::Sending(HeldWriter::new(self.notices, id))
            }
        })
    }

    /// Accept the peer's next stream, in the order they opened; `waiter`
    /// waits while there is none.
    ///
    /// # Errors
    ///
    /// Returns the originating layer's end if the set has stopped.
    pub fn poll_accept_held(
        &mut self,
        directionality: Directionality,
        waiter: StreamWaiter<'_>,
    ) -> Poll<Accepted<T, P>> {
        let id = core::task::ready!(self.streams.poll_accept_held(directionality, waiter))?;
        Poll::Ready(Ok(match directionality {
            Directionality::Bidirectional => self.bidirectional(id),
            Directionality::Unidirectional => {
                HeldStream::Receiving(HeldReader::new(self.notices, id))
            }
        }))
    }

    /// Give up a wait to open or to accept a stream, by its registration.
    /// The waker returned, if any, is of the task to be woken in its place,
    /// once this borrow ends.
    pub fn cancel_wait(&mut self, wait: StreamWaiterToken) -> Option<Waker> {
        self.streams.cancel_wait(wait)
    }
}

/// The halves are borrowed from their holders: once a holder gave its half
/// back, nothing writes or reads the stream through it any more.
///
/// ```compile_fail,E0505
/// # use sakuya_connection::{
/// #     error::ConnectionErrorsOf,
/// #     v1::{
/// #         Choices, SendParametersOf,
/// #         send::SendTypes,
/// #         send_planning::{ComponentPublishing, HostSendStrategyTypes},
/// #         streams::{
/// #             StreamSetFamily,
/// #             owner::{HeldWriter, SelectedStreamAccess},
/// #             send::StreamIntent,
/// #         },
/// #     },
/// # };
/// fn give_back_first<T, P, F>(
///     access: &mut SelectedStreamAccess<'_, T, P, F>,
///     held: HeldWriter<T, P>,
/// ) where
///     T: Choices,
///     P: ConnectionErrorsOf,
///     SendTypes<T, P>: HostSendStrategyTypes,
///     F: StreamSetFamily<SendParameters = SendParametersOf<T>>
///         + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
/// {
///     let writer = access.writer(&held);
///     drop(held);
///     drop(writer);
/// }
/// ```
///
/// ```compile_fail,E0505
/// # use sakuya_connection::{
/// #     error::ConnectionErrorsOf,
/// #     v1::{
/// #         Choices, SendParametersOf,
/// #         send::SendTypes,
/// #         send_planning::{ComponentPublishing, HostSendStrategyTypes},
/// #         streams::{
/// #             StreamSetFamily,
/// #             owner::{HeldReader, SelectedStreamAccess},
/// #             send::StreamIntent,
/// #         },
/// #     },
/// # };
/// fn give_back_first<T, P, F>(
///     access: &mut SelectedStreamAccess<'_, T, P, F>,
///     held: HeldReader<T, P>,
/// ) where
///     T: Choices,
///     P: ConnectionErrorsOf,
///     SendTypes<T, P>: HostSendStrategyTypes,
///     F: StreamSetFamily<SendParameters = SendParametersOf<T>>
///         + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
/// {
///     let reader = access.reader(&held);
///     drop(held);
///     drop(reader);
/// }
/// ```
impl<T, P, F> SelectedStreamAccess<'_, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
{
    /// Borrow a sending half, with its holder, for its operations. Returns
    /// `None` for a writer from another activation.
    pub fn writer<'a>(
        &'a mut self,
        writer: &'a HeldWriter<T, P>,
    ) -> Option<SelectedWriter<'a, T, P, F>> {
        self.notices.same_layer(&writer.notices).then(|| {
            SelectedWriter::new(
                self.streams,
                self.publisher,
                writer.id,
                &writer.tasks,
                &writer.notices.wakes,
            )
        })
    }

    /// Borrow a receiving half, with its holder, for its operations. Returns
    /// `None` for a reader from another activation.
    pub fn reader<'a>(
        &'a mut self,
        reader: &'a HeldReader<T, P>,
    ) -> Option<SelectedReader<'a, T, P, F>> {
        self.notices.same_layer(&reader.notices).then(|| {
            SelectedReader::new(
                self.streams,
                self.publisher,
                reader.id,
                &reader.tasks,
                &reader.notices.wakes,
            )
        })
    }
}
