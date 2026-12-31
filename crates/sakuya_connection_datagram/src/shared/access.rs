//! What the handles of the datagrams borrow of an established layer
//! ([`DatagramAccess`]), through the shared connection.

use nitori_driver::{
    driver::Lend,
    need::{Cap, Mut, SequentialNeeds},
    nitori_hetero::{List, list, list_pat},
};
use sakuya_connection::{
    connection_driver::{ConnectionComposition, FindPartRetained},
    error::ConnectionErrorsOf,
    kind,
    part::PartPosition,
    send_strategy::{KnownSendIntent, PublishOutcome, SendStrategyTypes},
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        application_handles::{
            atomic_caps::{
                NotifySendIntentsCap, ScopedSendIntentPublisher, SendIntentPublisherCap,
            },
            connection::ConnectionAccess,
            entry::{LayerEnded, LayerLoan},
        },
        send::SendTypes,
        send_planning::{
            self, ComponentPublishing, HostSendStrategyTypes, PublisherOf, StrategyPublisherFor,
            StrategyPublisherForTicket,
        },
    },
};
#[doc(hidden)]
pub use sakuya_connection::{
    shared::{ConnectionState, SharedState},
    v1::application_handles::established_layer::SharedEstablishedLayer,
};
use sakuya_stream_v1::{connection::LayerEnd, send_options::urgency::Urgency};
use sakuya_wire::parts::In;

use crate::{
    DATAGRAM_AUTH, DatagramChoices, DatagramLayerRemainsOf, DatagramQueues, DatagramQueuesFamily,
    DatagramQueuesFamilyOf, DatagramQueuesOf, DatagramQueuesRemainsOf, DatagramSide, Part,
    control::{Control, InTree, PlacementOf},
    driver::DriverDatagramQueuesOf,
    send::DatagramIntent,
};

/// What the capabilities of the queues through the shared connection
/// borrow of the established layer: the queues and the send strategy's
/// publisher capability they are lent; and then, when the publisher changed,
/// the reactions to the changed send intents.
#[doc(hidden)]
pub type QueuesNeeds<T, L> = SequentialNeeds<
    List![
        List![
            Mut<DriverDatagramQueuesOf<T, L>>,
            Cap<SendIntentPublisherCap<T, L>>,
        ],
        Cap<NotifySendIntentsCap>,
    ],
>;

/// A composition whose connections' datagrams the application reaches through
/// the shared connection (`DatagramAccess`): its established layer lends the
/// queues with the send strategy's publisher, and the layer's entry lends what
/// the queues of an ended layer left.
///
/// Every composition `composition!` writes with the extension is one, unless
/// its application holds the queues outside the connection. The extension
/// implements it with the driver part it adds to a composition: nothing else
/// checks that the associated types are those of the composition.
///
/// The handles of the datagrams name the shared connection, so each bound on
/// them asks for this trait. An implementation belongs to one composition. That
/// the layer of the whole composition lends the queues is proved there, once; a
/// bound proves only that the queues are in the layer.
#[diagnostic::on_unimplemented(
    message = "the datagrams of a connection of `{Self}` are not reached through the shared connection",
    note = "the composition needs `sakuya_connection_datagram::Part`, and queues kept in the connection"
)]
pub trait DatagramAccess: ConnectionAccess {
    /// The types the send strategy works with.
    type SendTypes: HostSendStrategyTypes;
    /// The queues of the layer.
    type Queues: 'static;
    /// What the queues leave once their layer ended.
    type Remains: 'static;
    /// Where the datagram intents are in the composition's sum of intents.
    type Place: 'static;
    /// Where a datagram is sent.
    type Destination;
    /// The ticket the publisher gives for a datagram's intent.
    type IntentTicket;
    /// The send strategy's publisher for the datagrams' intents alone, lent for
    /// `'p`.
    type Publisher<'p>: StrategyPublisherForTicket<
            DatagramIntent<Urgency>,
            Self::Place,
            Self::IntentTicket,
            Self::Destination,
        >;

    /// Lend `op` what it reaches of the queues of `layer`, once. The queues
    /// are made on first use. When the publisher changed, the reactions to the
    /// changed send intents run afterwards.
    #[allow(clippy::type_complexity)]
    fn reach_queues<S: SharedState + Clone + ConnectionState<Composition = Self>, R>(
        layer: &SharedEstablishedLayer<S>,
        op: impl for<'a, 'p> FnOnce(
            QueuesReach<
                'a,
                Self::Queues,
                Self::Publisher<'p>,
                Self::Remains,
                CloseCauseOf<Self::Choices, Self::Protocol>,
            >,
        ) -> R,
    ) -> R;

    /// How many datagrams `layer` received were dropped because the receive
    /// queue was full. This makes no queues. Once the layer ended, `left` reads
    /// the count from what its queues left.
    fn dropped_datagrams<S: SharedState + Clone + ConnectionState<Composition = Self>>(
        layer: &SharedEstablishedLayer<S>,
        left: impl FnOnce(&Self::Remains) -> u64,
    ) -> u64;
}

/// What an operation through the shared connection reaches of the queues `Q`
/// of a layer.
#[derive(Debug)]
pub enum QueuesReach<'a, Q, P, R, Lc> {
    /// The layer is there.
    Queues {
        /// The queues of the layer.
        queues: &'a mut Q,
        /// The send strategy's publisher, which an operation on the queues is
        /// lent.
        publisher: &'a mut P,
    },
    /// The layer ended.
    Gone {
        /// How it ended.
        end: LayerEnd<Lc>,
        /// What its queues left, unless it had none.
        left: Option<&'a mut R>,
    },
}

type ChoicesOf<C> = <C as ConnectionComposition>::Choices;
type ProtocolOf<C> = <C as ConnectionComposition>::Protocol;
type DriverQueuesOf<C> = DriverDatagramQueuesOf<ChoicesOf<C>, ProtocolOf<C>>;

#[doc(hidden)]
pub type SendTypesOf<C> = SendTypes<ChoicesOf<C>, ProtocolOf<C>>;
#[doc(hidden)]
pub type QueuesOf<C> = DatagramQueuesOf<ChoicesOf<C>, ProtocolOf<C>>;
#[doc(hidden)]
pub type RemainsOf<C> = DatagramLayerRemainsOf<ChoicesOf<C>>;
#[doc(hidden)]
pub type EndCauseOf<C> = CloseCauseOf<ChoicesOf<C>, ProtocolOf<C>>;
/// Where the datagram intents are in the composition's sum of intents: the
/// part's first.
#[doc(hidden)]
pub type PlaceOf<C> = (<ProtocolOf<C> as PartPosition<Part>>::Index, In<0>);
#[doc(hidden)]
pub type DestinationOf<C> = send_planning::SendDestinationOf<ChoicesOf<C>, ProtocolOf<C>>;
#[doc(hidden)]
pub type IntentTicketOf<C> = <PublisherOf<ChoicesOf<C>, ProtocolOf<C>> as PublishOutcome<
    DatagramIntent<Urgency>,
    DestinationOf<C>,
>>::Outcome;
#[doc(hidden)]
pub type ScopedPublisherOf<'p, C> = ScopedSendIntentPublisher<
    'p,
    PublisherOf<ChoicesOf<C>, ProtocolOf<C>>,
    DatagramIntent<Urgency>,
    DestinationOf<C>,
    PlaceOf<C>,
>;

/// Implement [`DatagramAccess`] for the composition `$c`. The extension writes
/// it with its driver part, so it is in every composition that has one.
#[doc(hidden)]
#[macro_export]
macro_rules! __datagram_access {
    (impl for $c:ty) => {
        impl $crate::shared::DatagramAccess for $c
        where
            for<'__a> $c: $crate::shared::access::QueuesInLayer<'__a>,
        {
            type SendTypes = $crate::shared::access::SendTypesOf<$c>;
            type Queues = $crate::shared::access::QueuesOf<$c>;
            type Remains = $crate::shared::access::RemainsOf<$c>;
            type Place = $crate::shared::access::PlaceOf<$c>;
            type Destination = $crate::shared::access::DestinationOf<$c>;
            type IntentTicket = $crate::shared::access::IntentTicketOf<$c>;
            type Publisher<'__p> = $crate::shared::access::ScopedPublisherOf<'__p, $c>;

            fn reach_queues<
                __S: $crate::shared::access::SharedState
                    + Clone
                    + $crate::shared::access::ConnectionState<Composition = Self>,
                __R,
            >(
                layer: &$crate::shared::access::SharedEstablishedLayer<__S>,
                op: impl for<'__a, '__p> ::core::ops::FnOnce(
                    $crate::shared::QueuesReach<
                        '__a,
                        Self::Queues,
                        Self::Publisher<'__p>,
                        Self::Remains,
                        $crate::shared::access::EndCauseOf<$c>,
                    >,
                ) -> __R,
            ) -> __R {
                $crate::shared::access::lend_queues::<$c, __S, __R>(layer, |reach| {
                    op(match reach {
                        $crate::shared::QueuesReach::Queues { queues, publisher } => {
                            $crate::shared::QueuesReach::Queues {
                                queues:
                                    <$c as $crate::shared::access::QueuesInLayer<'_>>::queues_mut(
                                        queues,
                                    ),
                                publisher,
                            }
                        }
                        $crate::shared::QueuesReach::Gone { end, left } => {
                            $crate::shared::QueuesReach::Gone { end, left }
                        }
                    })
                })
            }

            fn dropped_datagrams<
                __S: $crate::shared::access::SharedState
                    + Clone
                    + $crate::shared::access::ConnectionState<Composition = Self>,
            >(
                layer: &$crate::shared::access::SharedEstablishedLayer<__S>,
                left: impl ::core::ops::FnOnce(&Self::Remains) -> u64,
            ) -> u64 {
                $crate::shared::access::lend_queues::<$c, __S, u64>(layer, |reach| match reach {
                    $crate::shared::QueuesReach::Queues { queues, .. } => {
                        <$c as $crate::shared::access::QueuesInLayer<'_>>::dropped_datagrams(queues)
                    }
                    $crate::shared::QueuesReach::Gone { left: kept, .. } => {
                        kept.map_or(0, |kept| left(&*kept))
                    }
                })
            }
        }
    };
}

/// A composition whose layer keeps the datagram queues itself. The application
/// of a composition may hold them instead, and leave only their notices in the
/// layer.
///
/// A bound for every `'a` may fail for the composition it is written for, which
/// then has no [`DatagramAccess`]; without `'a` it would be an error there. The
/// trait has no supertrait for two reasons: one without `'a` would be such an
/// error again, and one on the composition would make the compiler forget which
/// choices and parts a generic composition has.
#[doc(hidden)]
pub trait QueuesInLayer<'a> {
    /// The queues the layer keeps, made on first use.
    fn queues_mut(layer: &mut DriverQueuesOf<Self>) -> &mut QueuesOf<Self>
    where
        Self: ConnectionComposition<
                Choices: Choices<Side: DatagramSide, Host: DatagramChoices>,
                Protocol: ConnectionErrorsOf,
            >,
        SendTypesOf<Self>: HostSendStrategyTypes,
        DatagramQueuesFamilyOf<ChoicesOf<Self>>:
            ComponentPublishing<SendTypesOf<Self>, DatagramIntent<Urgency>>,
        QueuesOf<Self>: Control<EndCauseOf<Self>, SendTypesOf<Self>, PlacementOf<ChoicesOf<Self>>>;

    /// How many datagrams received were dropped; it makes no queues.
    fn dropped_datagrams(layer: &DriverQueuesOf<Self>) -> u64
    where
        Self: ConnectionComposition<
                Choices: Choices<Side: DatagramSide, Host: DatagramChoices>,
                Protocol: ConnectionErrorsOf,
            >,
        SendTypesOf<Self>: HostSendStrategyTypes,
        DatagramQueuesFamilyOf<ChoicesOf<Self>>:
            ComponentPublishing<SendTypesOf<Self>, DatagramIntent<Urgency>>,
        QueuesOf<Self>: Control<EndCauseOf<Self>, SendTypesOf<Self>, PlacementOf<ChoicesOf<Self>>>;
}

impl<C> QueuesInLayer<'_> for C
where
    C: ConnectionComposition<
            Choices: Choices<Side: DatagramSide, Host: DatagramChoices>,
            Protocol: ConnectionErrorsOf,
        >,
    SendTypesOf<C>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<ChoicesOf<C>>: DatagramQueuesFamily<Placement = InTree>
        + ComponentPublishing<SendTypesOf<C>, DatagramIntent<Urgency>>,
    QueuesOf<C>: DatagramQueues<EndCauseOf<C>, SendTypesOf<C>>,
{
    fn queues_mut(layer: &mut DriverQueuesOf<Self>) -> &mut QueuesOf<Self> {
        layer.queues_mut()
    }

    fn dropped_datagrams(layer: &DriverQueuesOf<Self>) -> u64 {
        layer.dropped_datagrams::<EndCauseOf<C>, SendTypesOf<C>>()
    }
}

/// Lend `op` what it reaches of the queues of the layer `layer` once, through
/// the layer's entry. When the publisher changed there, the reactions to the
/// changed send intents run afterwards.
#[doc(hidden)]
#[allow(clippy::type_complexity)]
pub fn lend_queues<C, S, R>(
    layer: &SharedEstablishedLayer<S>,
    op: impl for<'a, 'p> FnOnce(
        QueuesReach<'a, DriverQueuesOf<C>, ScopedPublisherOf<'p, C>, RemainsOf<C>, EndCauseOf<C>>,
    ) -> R,
) -> R
where
    S: SharedState + Clone + ConnectionState<Composition = C>,
    C: ConnectionAccess<
            Choices: Choices<Side: DatagramSide, Host: DatagramChoices>,
            Protocol: LogicalPathKeys
                          + PartStarts<ChoicesOf<C>, ProtocolOf<C>>
                          + ConnectionErrorsOf
                          + PartPosition<Part>
                          + FindPartRetained<Part, ChoicesOf<C>, ProtocolOf<C>>
                          + 'static,
            Driver: Lend<
                kind::Established<ChoicesOf<C>, ProtocolOf<C>>,
                QueuesNeeds<ChoicesOf<C>, ProtocolOf<C>>,
            >,
        >,
    SendTypesOf<C>: HostSendStrategyTypes,
    <SendTypesOf<C> as SendStrategyTypes>::SendIntents:
        KnownSendIntent<DatagramIntent<Urgency>, PlaceOf<C>>,
    PublisherOf<ChoicesOf<C>, ProtocolOf<C>>:
        StrategyPublisherFor<DatagramIntent<Urgency>, PlaceOf<C>, DestinationOf<C>> + 'static,
    DatagramQueuesFamilyOf<ChoicesOf<C>>:
        ComponentPublishing<SendTypesOf<C>, DatagramIntent<Urgency>>,
    QueuesOf<C>: Control<EndCauseOf<C>, SendTypesOf<C>, PlacementOf<ChoicesOf<C>>> + 'static,
{
    // A handle in what `op` gives borrows the layer again as it is dropped,
    // and `op` is not the last to run while the connection is borrowed: catch
    // any unwind inside the host lock so a poison-rejecting host does not
    // double-panic when dropping `result`.
    let mut result = None;
    let lent = layer.try_lend_layer_with::<QueuesNeeds<ChoicesOf<C>, ProtocolOf<C>>, DatagramQueuesRemainsOf<ChoicesOf<C>>, _>(
        list![list![DATAGRAM_AUTH, ()], ()],
        DATAGRAM_AUTH,
        |loan| match loan {
            LayerLoan::Live(needs) => {
                let (changed, notify) = needs.next(|list_pat![queues, mut publisher]| {
                    let mut scoped = publisher.scoped::<DatagramIntent<Urgency>, PlaceOf<C>>(DATAGRAM_AUTH);
                    result = Some(op(QueuesReach::Queues {
                        queues,
                        publisher: &mut scoped,
                    }));
                    scoped.take_changed()
                });
                if let Some(changed) = changed {
                    notify.next(|mut firing| firing.notify(changed));
                }
            }
            LayerLoan::Ended(LayerEnded { end, left }) => {
                result = Some(op(QueuesReach::Gone { end, left }));
            }
        },
    );
    if let Err(panic) = lent {
        // Drop any returned handle before resuming the panic, with nothing borrowed.
        drop(result);
        std::panic::resume_unwind(panic);
    }
    result.expect("the layer was lent, or has its end")
}
