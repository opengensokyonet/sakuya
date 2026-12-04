//! The DATAGRAM extension's shares in the connection's driver.

use core::marker::PhantomData;

use nitori_driver::nitori_hetero::{List, list_pat};
use nitori_driver::{
    call::{Composition, PartsOf},
    capability::Contribution,
    component::{ArgsOf, Component, EndCause, PartList},
    driver::{Driver, Lend},
    id::Numbered,
    need::{Mut, Pos, View},
    structure::KeyAddress,
};
use sakuya_connection::{
    connection_driver::{PartKeeps, RetainPart},
    dispatch::FrameReceivers,
    feedback::FrameFeedback,
    frame_source::driver::FrameWriters,
    kind,
    part::{DriverComposition, PartPosition},
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStart, PartStarts},
    v1::{
        Choices,
        component_events::PeerTransportParametersKnown,
        driver_declarations::EndedIntentFeedback,
        parameters::{
            LocalParameterResumers, LocalParameterWriters, LocalTransportParameters,
            LocalTransportParametersArgs, PartResumedParametersPolicy, PartSlots,
            RememberedParameterLimits, ResumePartParameters, WritePartParameters,
        },
    },
};

impl<T, P> PartStart<T, P> for Part {}

/// The extension keeps what the queues of the layers that ended left
/// outside the connection's tree, so that the capabilities through the
/// shared connection read it once the tree ended.
impl<T, P> PartKeeps<T, P> for Part
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    DatagramLayerRemainsOf<T>: 'static,
{
    type Kept = RetainedDatagramRemainsOf<T>;
}

/// The slot is taken from what the connection node keeps, which fills it
/// as the tree ends, or as it is dropped after a panic.
impl<T, P, Q> RetainPart<T, P, Q> for Part
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    Q: Composition<Root = kind::Connection<T, P>>
        + Lend<kind::Connection<T, P>, KeptQueuesNeeds<T>>,
    DatagramLayerRemainsOf<T>: 'static,
{
    fn retain(driver: &mut Driver<Q>) -> RetainedDatagramRemainsOf<T> {
        let lent = driver
            .lend::<_, KeptQueuesNeeds<T>, _>(&KeyAddress::here(), |list_pat![kept]| {
                kept.retain_after_end()
            });
        match lent {
            Ok(Some(slot)) => slot,
            // invariant: the connection's driver takes the slots as it is
            // made, and a fresh driver has its root
            Ok(None) | Err(_) => unreachable!("a fresh connection driver has its root"),
        }
    }
}

impl<C, R: Clone + 'static> LocalTransportParametersArgs<Part> for DatagramConnectionArgs<C, R> {
    type ResumedParametersPolicy = R;

    fn configured(&self) -> PartSlots<Part> {
        self.transport_parameters
    }

    fn resumed_parameters_policy(&self) -> R {
        self.resumed_parameters_policy.clone()
    }
}

use super::{
    DatagramChoices, DatagramConnectionArgs, DatagramLayerRemainsOf, DatagramQueuesConfig,
    DatagramQueuesConfigOf, DatagramQueuesRemains, DatagramQueuesRemainsOf,
    DatagramResumedParametersPolicyOf, DatagramSide, Part, RetainedDatagramRemainsOf,
    driver::{BuildDatagramQueues, DatagramQueueBinding, DatagramQueueContribution},
    shared::KeptQueuesNeeds,
};

impl RememberedParameterLimits for Part {
    fn limits_kept(remembered: &PartSlots<Self>, configured: &PartSlots<Self>) -> bool {
        super::datagram_limit_kept(remembered, configured)
    }
}

mod number {
    use super::Numbered;

    #[derive(Numbered)]
    pub struct DatagramQueuesConfig;
    #[derive(Numbered)]
    pub struct DatagramQueuesRemains;
}

impl<C> Numbered for DatagramQueuesConfig<C> {
    type Number = <number::DatagramQueuesConfig as Numbered>::Number;
}

impl<X> Numbered for DatagramQueuesRemains<X> {
    type Number = <number::DatagramQueuesRemains as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Owner> nitori_driver::component::Build<Owner, L, kind::Connection<T, P>>
    for DatagramQueuesConfig<DatagramQueuesConfigOf<T>>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    Owner: nitori_driver::component::Part<
            L,
            Args = DatagramConnectionArgs<
                DatagramQueuesConfigOf<T>,
                DatagramResumedParametersPolicyOf<T>,
            >,
        >,
    L: PartList<L>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        own: &DatagramConnectionArgs<
            DatagramQueuesConfigOf<T>,
            DatagramResumedParametersPolicyOf<T>,
        >,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self(own.queues.clone())
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Owner> Component<Owner, L, kind::Connection<T, P>>
    for DatagramQueuesConfig<DatagramQueuesConfigOf<T>>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    Owner: nitori_driver::component::Part<
            L,
            Args = DatagramConnectionArgs<
                DatagramQueuesConfigOf<T>,
                DatagramResumedParametersPolicyOf<T>,
            >,
        >,
    L: PartList<L>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Owner> nitori_driver::component::Build<Owner, L, kind::Connection<T, P>>
    for DatagramQueuesRemainsOf<T>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    Owner: nitori_driver::component::Part<
            L,
            Args = DatagramConnectionArgs<
                DatagramQueuesConfigOf<T>,
                DatagramResumedParametersPolicyOf<T>,
            >,
        >,
    L: PartList<L>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        _: &DatagramConnectionArgs<DatagramQueuesConfigOf<T>, DatagramResumedParametersPolicyOf<T>>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self::default()
    }
}

/// As the tree ends, what the queues of the layers that ended left goes
/// into the part's slot, which the connection's driver holds
/// (`DatagramQueuesRemains::tree_ended`); the layers end before it.
#[nitori_driver::export_needs(export)]
impl<T, P, L, Owner> Component<Owner, L, kind::Connection<T, P>> for DatagramQueuesRemainsOf<T>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    Owner: nitori_driver::component::Part<
            L,
            Args = DatagramConnectionArgs<
                DatagramQueuesConfigOf<T>,
                DatagramResumedParametersPolicyOf<T>,
            >,
        >,
    L: PartList<L>,
{
    type Needs = List![Mut<DatagramQueuesRemainsOf<T>>];

    fn end<I: Pos>(list_pat![remains]: View<'_, Self::Needs, I>, _: EndCause<'_, ()>) {
        remains.tree_ended();
    }
}

/// The DATAGRAM part in a native driver composition.
///
/// `Binding` comes from [`infer_queue_binding`](crate::driver::infer_queue_binding)
/// so the connection's event sink can choose its own DATAGRAM slot independently
/// of the protocol part order.
#[allow(
    clippy::type_complexity,
    reason = "the owner carries the composition and queue binding types"
)]
pub struct DatagramDriverPart<T, P, Q, Binding>(PhantomData<fn() -> (T, P, Q, Binding)>);
impl<T, P, Q, Binding> Numbered for DatagramDriverPart<T, P, Q, Binding> {
    type Number = <Part as Numbered>::Number;
}

nitori_driver::part! {
    pub impl<T, P, Q, Binding: 'static, L> nitori_driver::component::Part<L>
        for DatagramDriverPart<T, P, Q, Binding>
    where
        T: Choices<Side: DatagramSide, Host: DatagramChoices>,
        P: LogicalPathKeys + PartPosition<sakuya_connection_datagram::Part, Index: 'static> + 'static,
        Q: Composition,
        PartsOf<Q>: DriverComposition,
    {
        type Args =
            DatagramConnectionArgs<DatagramQueuesConfigOf<T>, DatagramResumedParametersPolicyOf<T>>;
        type Contributions = List![
            Contribution<DatagramQueueBinding, DatagramQueueContribution<Binding>>,
            Contribution<
                FrameReceivers,
                sakuya_connection_datagram::driver::ReceiveDatagram<
                    T, P, <P as PartPosition<sakuya_connection_datagram::Part>>::Index,
                >,
            >,
            // This part has one intent and one feedback summary, each in its first slot.
            Contribution<
                FrameWriters,
                sakuya_connection_datagram::driver::WriteDatagram<
                    T,
                    P,
                    (
                        <P as PartPosition<sakuya_connection_datagram::Part>>::Index,
                        ::sakuya_wire::parts::In<0>,
                    ),
                    (
                        <P as PartPosition<sakuya_connection_datagram::Part>>::Index,
                        ::sakuya_wire::parts::In<0>,
                    ),
                >,
            >,
            Contribution<FrameFeedback, sakuya_connection_datagram::driver::DatagramFrameFeedback<T, P>>,
            Contribution<EndedIntentFeedback, sakuya_connection_datagram::driver::ReturnDatagramEndedIntent<T, P>>,
            Contribution<
                LocalParameterWriters, WritePartParameters<sakuya_connection_datagram::Part>
            >,
            Contribution<
                LocalParameterResumers,
                ResumePartParameters<
                    sakuya_connection_datagram::Part, DatagramResumedParametersPolicyOf<T>
                >,
            >,
        ];
        constructors [
            kind::Connection<T, P>: [
                One<LocalTransportParameters<sakuya_connection_datagram::Part>>,
                One<PartResumedParametersPolicy<
                    sakuya_connection_datagram::Part, DatagramResumedParametersPolicyOf<T>
                >>,
                One<DatagramQueuesConfig<DatagramQueuesConfigOf<T>>>,
                One<DatagramQueuesRemainsOf<T>>,
            ],
            kind::Established<T, P>: [
                Group<BuildDatagramQueues<T, P>> => [DriverDatagramQueuesOf<T, P>],
            ],
        ];
        reactions [
            kind::Connection<T, P>: [
                PeerTransportParametersKnown =>
                    sakuya_connection_datagram::driver::UpdateDatagramPeer<
                        T, P, nitori_driver::call::PartsOf<Q>
                    >
            ],
        ];
    }
}

/// What `sakuya_connection::composition!` writes for the DATAGRAM
/// extension: the queue binding it infers, its driver part, how it writes
/// its frames into the established layer's queues, and the summaries it
/// keeps of sent packets. The hidden macro of [`Part`].
#[doc(hidden)]
#[macro_export]
#[allow_internal_unstable(type_alias_impl_trait)]
macro_rules! __datagram_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! { $($state)* [ext {
            use $crate::{
                DatagramQueuesConfig, DatagramQueuesConfigOf, DatagramQueuesOf,
                DatagramQueuesRemainsOf, DatagramResumedParametersPolicyOf,
                driver::{
                    BoundDatagramQueues, BuildDatagramQueues, DatagramRetainedFeedback,
                    DriverDatagramQueuesOf, infer_queue_binding,
                },
                driver_declarations::*,
            };

            /// The binding of the DATAGRAM queues, inferred.
            pub type QueueBinding = impl BoundDatagramQueues<Choices, Protocol>;

            #[define_opaque(QueueBinding)]
            const _: QueueBinding = infer_queue_binding::<Choices, Protocol, _, _, _>();
        } [DatagramDriverPart<Choices, Protocol, Q, QueueBinding>]
          [write DriverDatagramQueuesOf<Choices, Protocol>]
          [[DatagramRetainedFeedback<Choices, Protocol>]]] }
    };
}
