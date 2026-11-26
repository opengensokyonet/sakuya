//! The DATAGRAM extension's shares in the connection's driver.

use frunk_core::{HList, hlist::HNil};
use nitori_driver::{
    capability::Contribution,
    component::{ArgsOf, Component, Constructors, Group, PartList},
    id::Numbered,
    need::{Pos, View},
    react::ReactsTo,
    structure::Share,
};
use sakuya_connection::{
    feedback::FrameFeedback,
    kind,
    part::{ConnectionPart, DriverPart},
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStart, PartStarts},
    v1::{
        Choices,
        component_events::PeerTransportParametersKnown,
        parameters::{
            LocalParameterResumers, LocalParameterWriters, LocalTransportParameters,
            LocalTransportParametersArgs, PartResumedParametersPolicy, PartSlots,
            RememberedParameterLimits, ResumePartParameters, WritePartParameters,
        },
    },
};

impl<T, P> PartStart<T, P> for Part {}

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
    DatagramChoices, DatagramConnectionArgs, DatagramQueuesConfig, DatagramQueuesConfigOf,
    DatagramQueuesRemains, DatagramQueuesRemainsOf, DatagramResumedParametersPolicyOf,
    DatagramSide, Part,
    driver::{BuildDatagramQueues, DatagramFrameFeedback, UpdateDatagramPeer},
};

impl<T, P, L> ConnectionPart<T, P, L> for Part
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: LogicalPathKeys + 'static,
{
    type Args =
        DatagramConnectionArgs<DatagramQueuesConfigOf<T>, DatagramResumedParametersPolicyOf<T>>;
    type Contributions = HList![
        Contribution<FrameFeedback, DatagramFrameFeedback<T, P>>,
        Contribution<LocalParameterWriters, WritePartParameters<Part>>,
        Contribution<LocalParameterResumers, ResumePartParameters<Part, DatagramResumedParametersPolicyOf<T>>>,
    ];
    type Shares = HList![
        Share<
            kind::Connection<T, P>,
            HList![
                LocalTransportParameters<Part>,
                PartResumedParametersPolicy<Part, DatagramResumedParametersPolicyOf<T>>,
                DatagramQueuesConfig<DatagramQueuesConfigOf<T>>,
                DatagramQueuesRemainsOf<T>,
            ],
            HNil,
            HList![ReactsTo<PeerTransportParametersKnown, UpdateDatagramPeer<T, P, L>>],
        >,
        Share<kind::Established<T, P>, Constructors<HList![Group<BuildDatagramQueues<T, P>>]>>
    ];
}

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

impl<T, P, L> nitori_driver::component::Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for DatagramQueuesConfig<DatagramQueuesConfigOf<T>>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        own: &<Part as ConnectionPart<T, P, L>>::Args,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self(own.queues.clone())
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for DatagramQueuesConfig<DatagramQueuesConfigOf<T>>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
{
}

impl<T, P, L> nitori_driver::component::Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for DatagramQueuesRemainsOf<T>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        _: &<Part as ConnectionPart<T, P, L>>::Args,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self::default()
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for DatagramQueuesRemainsOf<T>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
{
}
