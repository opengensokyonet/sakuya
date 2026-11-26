//! Construct each part's local transport parameters and resumption policy.

use nitori_driver::{
    component::{ArgsOf, Component, PartList},
    id::Numbered,
    need::{Pos, View},
};
use sakuya_wire_v1::{parameters::ParametersPart, transport_parameters::TransportParameterSpace};

use crate::{
    clock::ConnectionChoices,
    kind,
    part::{ConnectionPart, DriverPart},
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
};

use super::{LocalTransportParameters, PartResumedParametersPolicy, PartSlots};

/// The settings a part's construction arguments give its parameter components.
pub trait LocalTransportParametersArgs<O: ParametersPart<TransportParameterSpace>> {
    /// What settles this part's transport parameters when a server resumes.
    type ResumedParametersPolicy: 'static;

    /// The slots of this side's transport parameters as configured.
    fn configured(&self) -> PartSlots<O>;

    /// The policy the part's component holds when the connection is made.
    fn resumed_parameters_policy(&self) -> Self::ResumedParametersPolicy;
}

mod number {
    use core::marker::PhantomData;
    use nitori_driver::id::Numbered;

    #[derive(Numbered)]
    pub struct PartResumedParametersPolicy<P>(PhantomData<fn() -> P>);
}

impl<P, Pol> Numbered for PartResumedParametersPolicy<P, Pol>
where
    number::PartResumedParametersPolicy<P>: Numbered,
{
    // The part distinguishes this component; its policy follows the choices.
    type Number = <number::PartResumedParametersPolicy<P> as Numbered>::Number;
}

impl<O, T, P, L> nitori_driver::component::Build<DriverPart<O, T, P>, L, kind::Connection<T, P>>
    for LocalTransportParameters<O>
where
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    O: ConnectionPart<T, P, L> + ParametersPart<TransportParameterSpace> + 'static,
    O::Args: LocalTransportParametersArgs<O>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        own: &O::Args,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self::Configured(own.configured())
    }
}

impl<O, T, P, L> Component<DriverPart<O, T, P>, L, kind::Connection<T, P>>
    for LocalTransportParameters<O>
where
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    O: ConnectionPart<T, P, L> + ParametersPart<TransportParameterSpace> + 'static,
    O::Args: LocalTransportParametersArgs<O>,
{
}

impl<O, T, P, L> nitori_driver::component::Build<DriverPart<O, T, P>, L, kind::Connection<T, P>>
    for PartResumedParametersPolicy<
        O,
        <O::Args as LocalTransportParametersArgs<O>>::ResumedParametersPolicy,
    >
where
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    O: ConnectionPart<T, P, L> + ParametersPart<TransportParameterSpace> + 'static,
    O::Args: LocalTransportParametersArgs<O>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        own: &O::Args,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self::new(own.resumed_parameters_policy())
    }
}

impl<O, T, P, L> Component<DriverPart<O, T, P>, L, kind::Connection<T, P>>
    for PartResumedParametersPolicy<
        O,
        <O::Args as LocalTransportParametersArgs<O>>::ResumedParametersPolicy,
    >
where
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    O: ConnectionPart<T, P, L> + ParametersPart<TransportParameterSpace> + 'static,
    O::Args: LocalTransportParametersArgs<O>,
{
}
