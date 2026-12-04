//! The capability of the queues of an established layer through the shared
//! connection, written once for every queues: sending and receiving on the
//! handle of the layer ([`Datagrams`]), what a writer sends through
//! ([`SharedDatagramSend`]), and the ticket of a datagram sent
//! ([`SharedDatagramTicket`]).
//!
//! Such a capability holds the connection in its wrapper and the identity
//! of its layer; a ticket also holds the pointer to its credential
//! ([`CredentialPointer`]), which names its datagram's key
//! ([`DatagramTicketCredential`]). Each operation borrows the
//! connection once, is lent the established layer while it is the
//! capability's own, and has the layer's queues do it
//! ([`DatagramQueues::send_held`] and the others), lent the send
//! strategy's publisher; when it changed, the reactions to the changed
//! send intents run afterwards; a ticket names its datagram to the queues by lending them
//! its credential. The last holder of a
//! ticket's credential hands it back to the queues when it drops its
//! ticket, which withdraws the datagram, or when it releases it, which
//! does not.
//!
//! Once the layer ended, a capability reads what its queues left
//! ([`DatagramLayerRemains`]): in the connection node while the connection
//! runs, and once the connection's tree ended, in the part's slot outside
//! the tree ([`RetainedDatagramRemains`](super::RetainedDatagramRemains)),
//! which the connection's driver holds, in the same borrow of the
//! connection; a receive reads what was not read until nothing is left,
//! then reports the end. Who waits on the queues is woken by the queues as
//! their layer ends, also after a panic.
//!
//! The capabilities work with every composition `composition!` writes
//! with the extension ([`DatagramAccess`]); the trait parameter `I` of
//! [`Datagrams`] and the others is the place of the datagram intents in
//! the composition's sum of intents, which follows from where the part is
//! in the composition's parts.

use core::{
    fmt,
    future::{Future, poll_fn},
    marker::PhantomData,
    task::Poll,
};
use sakuya_connection::v1::common_choices::V1Choices;
use sakuya_connection::v1::confirmation::HandshakeConfirmation;

use bytes::Bytes;
use nitori_driver::{
    driver::Lend,
    need::{At, Fire, Mut, SequentialNeeds},
    nitori_hetero::{List, list_pat},
    structure::KeyAddress,
};
use sakuya_stream_v1::{
    connection::{LayerEnd, LayerEndedError},
    send_options::{NoSendOptions, destination::AnyActiveLinkPath, urgency::Urgency},
};
use sakuya_wire::parts::In;

use super::{
    DatagramChoices, DatagramLayerRemains, DatagramLayerRemainsOf, DatagramQueues,
    DatagramQueuesFamilyOf, DatagramQueuesOf, DatagramQueuesRemainsOf, DatagramSide, Part,
    RetainedDatagramRemainsOf,
    application::{
        DatagramFrameLimits, DatagramSend, DatagramWriter, Datagrams, DroppedDatagrams,
        SendDatagramError,
    },
    driver::DriverDatagramQueuesOf,
    send::{
        DatagramIntent, DatagramSettlement, DatagramState, DatagramTicketCredential,
        DatagramWithdrawCause, WithdrawReport,
    },
};
use sakuya_connection::{
    connection_driver::{ConnectionDriver, FindPartKept, part_kept},
    error::ConnectionErrorsOf,
    kind,
    part::PartPosition,
    share::LogicalPathKeys,
    shared::SharedConnection,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, SendParametersOf, StreamSetFamilyOf,
        application_handles::{
            credential::CredentialPointer,
            established_layer::{EstablishedLayerHandle, SharedEstablishedLayer},
            shared_stream::StreamAccess,
        },
        component_events::SendIntentsChanged,
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendStrategyPublisher,
            StrategyPublisherFor,
        },
        streams::{StreamsOf, native_set::StreamSetPositions, send::StreamIntent},
    },
};

/// What a datagram received is on the side of the choices `T`.
type ReceivedOf<T> = <<T as V1Choices>::Side as DatagramSide>::Received;

/// What the capabilities of the queues through the shared connection
/// borrow of the established layer: the queues and the send strategy's
/// publisher they are lent; and then, when the publisher changed, the
/// reactions to the changed send intents.
#[doc(hidden)]
pub type QueuesNeeds<T, L> = SequentialNeeds<
    List![
        List![
            Mut<DriverDatagramQueuesOf<T, L>>,
            Mut<SendStrategyPublisher<PublisherOf<T, L>>>,
        ],
        At<HandshakeConfirmation, Fire<SendIntentsChanged>>,
    ],
>;

/// What they borrow of the connection node once their layer is gone: what
/// it keeps of the queues of the layers that ended.
#[doc(hidden)]
pub type KeptQueuesNeeds<T> = List![Mut<DatagramQueuesRemainsOf<T>>];

/// A composition whose connections the DATAGRAM capabilities through the
/// shared connection work with (`DatagramAccess`): the streams through the
/// shared connection work with it ([`StreamAccess`]), its established
/// layer lends the queues with the send strategy's publisher and the
/// reactions to the changed send intents ([`QueuesNeeds`]), its connection
/// node lends what it keeps ([`KeptQueuesNeeds`]), and its connection's
/// driver holds the part's slot ([`retained_remains`](Self::retained_remains)).
/// Every composition `composition!` writes with the extension is one.
pub trait DatagramAccess<T, L>:
    StreamAccess<T, L>
    + Lend<kind::Established<T, L>, QueuesNeeds<T, L>>
    + Lend<kind::Connection<T, L>, KeptQueuesNeeds<T>>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    L: LogicalPathKeys + PartStarts<T, L> + ConnectionErrorsOf + StreamSetPositions + 'static,
    SendTypes<T, L>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, L>: 'static,
    PublisherOf<T, L>: 'static,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<T, L>: 'static,
{
    /// The DATAGRAM part's slot among what the parts keep outside the
    /// tree, which `driver` holds.
    #[doc(hidden)]
    fn retained_remains(driver: &ConnectionDriver<Self>) -> &RetainedDatagramRemainsOf<T>;
}

impl<Q, T, L> DatagramAccess<T, L> for Q
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    L: LogicalPathKeys + PartStarts<T, L> + ConnectionErrorsOf + StreamSetPositions + 'static,
    SendTypes<T, L>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, L>: 'static,
    PublisherOf<T, L>: 'static,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<T, L>: 'static,
    Q: StreamAccess<T, L>
        + Lend<kind::Established<T, L>, QueuesNeeds<T, L>>
        + Lend<kind::Connection<T, L>, KeptQueuesNeeds<T>>,
    L: FindPartKept<Part, T, L>,
    DatagramLayerRemainsOf<T>: 'static,
{
    fn retained_remains(driver: &ConnectionDriver<Q>) -> &RetainedDatagramRemainsOf<T> {
        part_kept::<Part, T, L>(driver.parts_kept())
    }
}

/// What an operation through the shared connection reaches of the queues
/// of a layer: the queues and the publisher they are lent, while the layer
/// is there; otherwise how it ended and what its queues left, which is
/// there unless the layer had no queues, or the tree is not yet dropped
/// after a panic.
enum QueuesReach<'a, T: Choices<Side: DatagramSide, Host: DatagramChoices>, L: ConnectionErrorsOf>
where
    SendTypes<T, L>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, DatagramIntent<Urgency>>,
{
    Queues(&'a mut DatagramQueuesOf<T, L>, &'a mut PublisherOf<T, L>),
    Gone(
        Option<&'a mut DatagramLayerRemainsOf<T>>,
        LayerEnd<CloseCauseOf<T, L>>,
    ),
}

/// Lend what `op` reaches of the queues of the layer `layer` once: see
/// [`QueuesReach`]. When the publisher changed there, the reactions to the
/// changed send intents run afterwards. Once the layer is gone, the
/// connection node is lent while the tree runs, and once the tree ended,
/// the part's slot the connection's driver holds is read, in the same
/// borrow of the connection.
fn reach_queues<T, L, Q, S, R>(
    layer: &SharedEstablishedLayer<S>,
    op: impl FnOnce(QueuesReach<'_, T, L>) -> R,
) -> R
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    L: LogicalPathKeys + PartStarts<T, L> + ConnectionErrorsOf + StreamSetPositions + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: DatagramAccess<T, L>,
    SendTypes<T, L>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, L>: 'static,
    PublisherOf<T, L>: 'static,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<T, L>: 'static,
{
    let id = layer.id();
    let mut op = Some(op);
    let reached = layer.lend_layer::<T, L, Q, QueuesNeeds<T, L>, _>(|needs| {
        // invariant: the loan runs at most once, and only then is `op` taken
        let op = op.take().expect("called once");
        let ((result, changed), notify) = needs.next(|list_pat![queues, publisher]| {
            let result = op(QueuesReach::Queues(
                &mut queues.0,
                publisher.publisher_mut(),
            ));
            (result, publisher.take_changed().is_some())
        });
        if changed {
            notify.next(|mut firing| firing.fire(()));
        }
        result
    });
    let end = match reached {
        Ok(done) => return done,
        Err(end) => end,
    };
    // invariant: `lend_layer` gives how the layer ended only when it did
    // not lend it
    let mut rest = Some((op.take().expect("not called"), end));
    let mut run = |remains: Option<&mut DatagramLayerRemainsOf<T>>| {
        // invariant: each path below runs `op` at most once
        let (op, end) = rest.take().expect("called once");
        op(QueuesReach::Gone(remains, end))
    };
    layer.connection().with(|driver| {
        let lent = driver
            .lend::<_, KeptQueuesNeeds<T>, _>(&KeyAddress::here(), |list_pat![kept]| {
                run(kept.layer_mut(id))
            });
        if let Ok(Some(done)) = lent {
            return done;
        }
        // The tree ended: what the connection node kept is in the part's
        // slot, unless the tree is not yet dropped after a panic.
        Q::retained_remains(driver)
            .read_layer(id, &mut run)
            .unwrap_or_else(|| run(None))
    })
}

/// Reading how many datagrams were dropped on the handle of the
/// established layer `T`, `L`, `S`, `A`, whatever its queues: `Q` is the
/// composition of the connection, and `I` as for [`Datagrams`]. Once the
/// connection's tree ended, it reads the part's slot.
impl<T, L, S, A, Q, Ix> DroppedDatagrams<(Ix, In<0>)> for EstablishedLayerHandle<T, L, S, A>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    L: LogicalPathKeys
        + PartStarts<T, L>
        + ConnectionErrorsOf
        + StreamSetPositions
        + PartPosition<Part, Index = Ix>
        + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: DatagramAccess<T, L>,
    Ix: 'static,
    SendTypes<T, L>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, L>: 'static,
    PublisherOf<T, L>: 'static,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<T, L>: DatagramQueues<CloseCauseOf<T, L>, SendTypes<T, L>> + 'static,
    DatagramLayerRemainsOf<T>: DatagramLayerRemains,
{
    fn dropped_datagrams(&self) -> u64 {
        reach_queues::<T, L, Q, S, _>(self.reach(), |reach| match reach {
            QueuesReach::Queues(queues, ..) => queues.dropped_datagrams(),
            QueuesReach::Gone(kept, _) => kept.map_or(0, |kept| kept.dropped()),
        })
    }
}

/// The capability of the queues through the shared connection, on the
/// handle of an established layer, whatever its queues: each call, and
/// each poll of a receive, lends the layer once. The writer holds the
/// connection and the layer's identity; a ticket also holds its datagram's
/// key and its credential. Once the layer ended, a receive reads what the
/// queues left until nothing is left, then reports the end; once the
/// connection's tree ended, it reads the part's slot.
/// `Q` is the composition of the connection, and `I`, the place of the
/// datagram intents in its sum of intents, is that of the part's first
/// intent.
impl<T, L, S, A, Q, Ix> Datagrams<(Ix, In<0>)> for EstablishedLayerHandle<T, L, S, A>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    L: LogicalPathKeys
        + PartStarts<T, L>
        + ConnectionErrorsOf
        + StreamSetPositions
        + PartPosition<Part, Index = Ix>
        + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: DatagramAccess<T, L>,
    Ix: 'static,
    SendTypes<T, L>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, L>: 'static,
    PublisherOf<T, L>: 'static,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<T, L>:
        DatagramQueues<CloseCauseOf<T, L>, SendTypes<T, L>, Received = ReceivedOf<T>> + 'static,
    DatagramLayerRemainsOf<T>: DatagramLayerRemains<Received = ReceivedOf<T>>,
    PublisherOf<T, L>: StrategyPublisherFor<DatagramIntent<Urgency>, (Ix, In<0>)>,
{
    type Received = ReceivedOf<T>;
    type SendCapability = SharedDatagramSend<T, L, S, (Ix, In<0>)>;
    type CloseCause = CloseCauseOf<T, L>;

    fn datagram_writer(&self) -> DatagramWriter<Self::SendCapability, NoSendOptions> {
        DatagramWriter::new(SharedDatagramSend {
            layer: self.reach().clone(),
            places: PhantomData,
        })
    }

    fn recv_datagram(
        &self,
    ) -> impl Future<Output = Result<ReceivedOf<T>, LayerEndedError<CloseCauseOf<T, L>>>> {
        poll_fn(move |cx| {
            reach_queues::<T, L, Q, S, _>(self.reach(), |reach| match reach {
                QueuesReach::Queues(queues, _) => queues.poll_receive(cx),
                QueuesReach::Gone(kept, end) => Poll::Ready(
                    kept.and_then(|kept| kept.pop_received())
                        .ok_or_else(|| LayerEndedError::new(end)),
                ),
            })
        })
    }
}

/// The capability of the send queue through the shared connection
/// (`SharedDatagramSend`), which a [`DatagramWriter`] holds: the connection
/// in its wrapper and the layer's identity. `I` is the place of the
/// datagram intents, as [`Datagrams`] names it. It holds no credential: dropping it means nothing to the
/// protocol. A clone sends to the same queue.
pub struct SharedDatagramSend<T, L, S, I> {
    layer: SharedEstablishedLayer<S>,
    #[allow(clippy::type_complexity)] // a marker of three type parameters
    places: PhantomData<fn() -> (T, L, I)>,
}

impl<T, L, S: Clone, I> Clone for SharedDatagramSend<T, L, S, I> {
    fn clone(&self) -> Self {
        Self {
            layer: self.layer.clone(),
            places: PhantomData,
        }
    }
}

impl<T, L, S, I> fmt::Debug for SharedDatagramSend<T, L, S, I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedDatagramSend").finish_non_exhaustive()
    }
}

/// Datagrams are sent with an urgency, to any active link path; each send
/// lends the layer once, and the queues keep the datagram for its ticket.
impl<T, L, S, Q, Ix> DatagramSend for SharedDatagramSend<T, L, S, (Ix, In<0>)>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    L: LogicalPathKeys
        + PartStarts<T, L>
        + ConnectionErrorsOf
        + StreamSetPositions
        + PartPosition<Part, Index = Ix>
        + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: DatagramAccess<T, L>,
    Ix: 'static,
    SendTypes<T, L>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, L>: 'static,
    PublisherOf<T, L>: 'static,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<T, L>: DatagramQueues<CloseCauseOf<T, L>, SendTypes<T, L>> + 'static,
    DatagramLayerRemainsOf<T>: DatagramLayerRemains,
    PublisherOf<T, L>: StrategyPublisherFor<DatagramIntent<Urgency>, (Ix, In<0>)>,
{
    type Parameters = Urgency;
    type Destination = AnyActiveLinkPath;
    type CloseCause = CloseCauseOf<T, L>;
    type Ticket = SharedDatagramTicket<T, L, S, (Ix, In<0>), DatagramTicketCredential>;

    fn send_with(
        &self,
        payload: Bytes,
        parameters: &Urgency,
        destination: &AnyActiveLinkPath,
    ) -> Result<Self::Ticket, SendDatagramError<CloseCauseOf<T, L>>> {
        let key = reach_queues::<T, L, Q, S, _>(&self.layer, |reach| match reach {
            QueuesReach::Queues(queues, publish) => {
                queues.send_held::<(Ix, In<0>), _>(publish, payload, parameters, destination)
            }
            QueuesReach::Gone(_, end) => Err(LayerEndedError::new(end).into()),
        })?;
        Ok(SharedDatagramTicket {
            layer: self.layer.clone(),
            credential: Some(DatagramTicketCredential::new(key)),
            give_back:
                SharedDatagramTicket::<T, L, S, (Ix, In<0>), DatagramTicketCredential>::give_back,
            places: PhantomData,
        })
    }

    /// Nothing fits once the layer ended.
    fn datagram_limits(&self) -> DatagramFrameLimits {
        reach_queues::<T, L, Q, S, _>(&self.layer, |reach| match reach {
            QueuesReach::Queues(queues, ..) => queues.limits(),
            QueuesReach::Gone(..) => DatagramFrameLimits {
                guaranteed: 0,
                peer: 0,
            },
        })
    }
}

/// What hands a ticket's credential back to the queues: the layer, with
/// its connection, and the credential, which names the datagram's key; the
/// datagram is withdrawn.
type GiveBack<S> = fn(&SharedEstablishedLayer<S>, DatagramTicketCredential);

/// The ticket of one datagram sent through the shared connection
/// (`SharedDatagramTicket`): the connection in its wrapper, the layer's
/// identity and the pointer `C` to the ticket's credential, which names
/// the datagram's key in the queues. It tells where the datagram stands and waits for
/// it to be settled, as a [`DatagramTicket`](super::send::DatagramTicket)
/// does; each call, and each poll of a wait, lends the layer once, and once
/// the layer ended reads what the queues left.
///
/// It can be cloned where `C` can: sent with the credential itself, it is
/// turned into one with a shared credential by
/// [`into_shared`](Self::into_shared). Once the last holder of the
/// credential drops its ticket, the datagram is withdrawn, if it was not
/// written into a packet yet; [`release`](Self::release) lets it go
/// without withdrawing it.
#[must_use = "dropping the ticket withdraws the datagram; `release` lets it go without that"]
pub struct SharedDatagramTicket<T, L, S, I, C: CredentialPointer<DatagramTicketCredential>> {
    layer: SharedEstablishedLayer<S>,
    /// `None` once it was handed back, by a release, a withdrawal or a
    /// move to a shared pointer.
    credential: Option<C>,
    give_back: GiveBack<S>,
    #[allow(clippy::type_complexity)] // a marker of three type parameters
    places: PhantomData<fn() -> (T, L, I)>,
}

impl<T, L, S: Clone, I, C: CredentialPointer<DatagramTicketCredential> + Clone> Clone
    for SharedDatagramTicket<T, L, S, I, C>
{
    fn clone(&self) -> Self {
        Self {
            layer: self.layer.clone(),
            credential: self.credential.clone(),
            give_back: self.give_back,
            places: PhantomData,
        }
    }
}

impl<T, L, S, I, C: CredentialPointer<DatagramTicketCredential>> fmt::Debug
    for SharedDatagramTicket<T, L, S, I, C>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedDatagramTicket")
            .field(
                "key",
                &self
                    .credential
                    .as_ref()
                    .map(|pointer| pointer.credential().key()),
            )
            .finish_non_exhaustive()
    }
}

/// The last holder of the credential hands it back when it drops its
/// ticket, and the datagram is withdrawn.
impl<T, L, S, I, C: CredentialPointer<DatagramTicketCredential>> Drop
    for SharedDatagramTicket<T, L, S, I, C>
{
    fn drop(&mut self) {
        if let Some(credential) = self.credential.take().and_then(C::into_credential) {
            (self.give_back)(&self.layer, credential);
        }
    }
}

impl<T, L, S: Clone, I> SharedDatagramTicket<T, L, S, I, DatagramTicketCredential> {
    /// The same ticket with the credential behind the shared pointer `Q`
    /// ([`Arc`](alloc::sync::Arc) or [`Rc`](alloc::rc::Rc)), so that it can
    /// be cloned.
    pub fn into_shared<Q>(mut self) -> SharedDatagramTicket<T, L, S, I, Q>
    where
        Q: CredentialPointer<DatagramTicketCredential> + From<DatagramTicketCredential>,
    {
        SharedDatagramTicket {
            layer: self.layer.clone(),
            credential: self.credential.take().map(Q::from),
            give_back: self.give_back,
            places: PhantomData,
        }
    }
}

/// What a ticket of a datagram the layer's queues left nothing of reads:
/// withdrawn as the layer ended.
const GONE: DatagramWithdrawCause = DatagramWithdrawCause::LayerEnded;

/// The ticket's operations, whatever the queues; `Q` and `I` are as for
/// [`Datagrams`]. Once the connection's tree ended, they read what the
/// queues left in the part's slot. `C` lends the credential it points to
/// ([`CredentialPointer::credential`]), as the credential itself,
/// [`Arc`](alloc::sync::Arc) and [`Rc`](alloc::rc::Rc) do.
impl<T, L, S, C, Q, Ix> SharedDatagramTicket<T, L, S, (Ix, In<0>), C>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    L: LogicalPathKeys
        + PartStarts<T, L>
        + ConnectionErrorsOf
        + StreamSetPositions
        + PartPosition<Part, Index = Ix>
        + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: DatagramAccess<T, L>,
    Ix: 'static,
    SendTypes<T, L>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, L>: 'static,
    PublisherOf<T, L>: 'static,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<T, L>: DatagramQueues<CloseCauseOf<T, L>, SendTypes<T, L>> + 'static,
    DatagramLayerRemainsOf<T>: DatagramLayerRemains,
    PublisherOf<T, L>: StrategyPublisherFor<DatagramIntent<Urgency>, (Ix, In<0>)>,
    C: CredentialPointer<DatagramTicketCredential>,
{
    /// Hand `credential` back: the queues forget the datagram it names for
    /// its holder and withdraw it, if it was not written into a packet yet;
    /// once the layer ended, what its queues left of it is forgotten.
    fn give_back(layer: &SharedEstablishedLayer<S>, credential: DatagramTicketCredential) {
        let _ = Self::withdraw_now(layer, &credential);
    }

    /// Withdraw the datagram `held` names for its holder, who hands it
    /// back.
    fn withdraw_now(
        layer: &SharedEstablishedLayer<S>,
        held: &DatagramTicketCredential,
    ) -> WithdrawReport {
        let key = held.key();
        reach_queues::<T, L, Q, S, _>(layer, |reach| match reach {
            QueuesReach::Queues(queues, publish) => {
                queues.withdraw_held::<(Ix, In<0>), _>(publish, held)
            }
            QueuesReach::Gone(Some(kept), _) => {
                kept.take_ticket(key).unwrap_or(WithdrawReport::Withdrawn)
            }
            QueuesReach::Gone(None, _) => WithdrawReport::Withdrawn,
        })
    }

    /// Let the datagram go without withdrawing it, if this holder is the
    /// last of its credential: it is still sent, and nothing hears whether
    /// it is acknowledged or lost. Otherwise only this holder lets go.
    pub fn release(mut self) {
        let Some(credential) = self.credential.take().and_then(C::into_credential) else {
            return;
        };
        let key = credential.key();
        let held = &credential;
        reach_queues::<T, L, Q, S, _>(&self.layer, |reach| match reach {
            QueuesReach::Queues(queues, ..) => queues.release_held(held),
            QueuesReach::Gone(Some(kept), _) => {
                let _ = kept.take_ticket(key);
            }
            QueuesReach::Gone(None, _) => {}
        });
    }
}

/// What the ticket reads and waits for borrows its credential.
impl<T, L, S, C, Q, Ix> SharedDatagramTicket<T, L, S, (Ix, In<0>), C>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    L: LogicalPathKeys
        + PartStarts<T, L>
        + ConnectionErrorsOf
        + StreamSetPositions
        + PartPosition<Part, Index = Ix>
        + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: DatagramAccess<T, L>,
    Ix: 'static,
    SendTypes<T, L>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, L>: 'static,
    PublisherOf<T, L>: 'static,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<T, L>: DatagramQueues<CloseCauseOf<T, L>, SendTypes<T, L>> + 'static,
    DatagramLayerRemainsOf<T>: DatagramLayerRemains,
    PublisherOf<T, L>: StrategyPublisherFor<DatagramIntent<Urgency>, (Ix, In<0>)>,
    C: CredentialPointer<DatagramTicketCredential>,
{
    /// The datagram as this holder names it to the queues.
    fn held(&self) -> Option<&DatagramTicketCredential> {
        // invariant: the credential leaves the ticket only when it is
        // dropped, released, withdrawn or turned into another
        Some(self.credential.as_ref()?.credential())
    }

    /// Where the datagram stands now: a datagram that waits may wait as too
    /// large for now ([`DatagramState::WaitingTooLarge`]); once the layer
    /// ended, as its queues left it, or withdrawn as the layer ended if they
    /// left nothing of it.
    pub fn state(&self) -> DatagramState {
        let Some(held) = self.held() else {
            return DatagramState::Withdrawn(GONE);
        };
        reach_queues::<T, L, Q, S, _>(&self.layer, |reach| match reach {
            QueuesReach::Queues(queues, publish) => queues.ticket_state::<_>(publish, held),
            QueuesReach::Gone(Some(kept), _) => kept
                .ticket_state(held.key())
                .unwrap_or(DatagramState::Withdrawn(GONE)),
            QueuesReach::Gone(None, _) => DatagramState::Withdrawn(GONE),
        })
    }

    /// Done once the datagram was acknowledged, declared lost, or withdrawn
    /// without its holder asking, as
    /// [`DatagramTicket::settled`](super::send::DatagramTicket::settled)
    /// is; a datagram that waits as too large for now goes on waiting. Once
    /// the layer ended, as its queues left it.
    pub fn settled(&mut self) -> impl Future<Output = DatagramSettlement> + '_ {
        poll_fn(move |cx| {
            let Some(held) = self.held() else {
                return Poll::Ready(DatagramSettlement::Withdrawn(GONE));
            };
            reach_queues::<T, L, Q, S, _>(&self.layer, |reach| match reach {
                QueuesReach::Queues(queues, _) => queues.poll_ticket_settled(held, cx),
                QueuesReach::Gone(Some(kept), _) => Poll::Ready(
                    kept.ticket_settlement(held.key())
                        .unwrap_or(DatagramSettlement::Withdrawn(GONE)),
                ),
                QueuesReach::Gone(None, _) => Poll::Ready(DatagramSettlement::Withdrawn(GONE)),
            })
        })
    }
}

impl<T, L, S, Q, Ix> SharedDatagramTicket<T, L, S, (Ix, In<0>), DatagramTicketCredential>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    L: LogicalPathKeys
        + PartStarts<T, L>
        + ConnectionErrorsOf
        + StreamSetPositions
        + PartPosition<Part, Index = Ix>
        + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: DatagramAccess<T, L>,
    Ix: 'static,
    SendTypes<T, L>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, L>: 'static,
    PublisherOf<T, L>: 'static,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<T, L>: DatagramQueues<CloseCauseOf<T, L>, SendTypes<T, L>> + 'static,
    DatagramLayerRemainsOf<T>: DatagramLayerRemains,
    PublisherOf<T, L>: StrategyPublisherFor<DatagramIntent<Urgency>, (Ix, In<0>)>,
{
    /// Withdraw the datagram, as
    /// [`DatagramTicket::withdraw`](super::send::DatagramTicket::withdraw)
    /// does, handing the credential back; once the layer ended, what
    /// withdrawing would have reported then. Only the one holder of the
    /// credential itself withdraws.
    pub fn withdraw(mut self) -> WithdrawReport {
        let Some(credential) = self.credential.take() else {
            // invariant: as for the reads
            return WithdrawReport::Withdrawn;
        };
        Self::withdraw_now(&self.layer, &credential)
    }
}
