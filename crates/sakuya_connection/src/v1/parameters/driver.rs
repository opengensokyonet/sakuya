//! Construct each part's local transport parameters and resumption policy.

use nitori_driver::{
    component::{ArgsOf, Component, PartList},
    id::Numbered,
    need::{Pos, View},
    react::ReactionPoint,
};
use nitori_hetero::list::List0;
use sakuya_wire_v1::{
    parameters::{ParametersOf, ParametersPart},
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};

use crate::{
    clock::ConnectionChoices,
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, DriverConnectionArgs, Part,
        component_events::{LocalTransportParametersSent, PeerTransportParametersKnown},
    },
};

use super::{
    LocalTransportParameters, PartResumedParametersPolicy, PartSlots, PeerTransportParameters,
};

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
    pub struct PeerTransportParameters;

    #[derive(Numbered)]
    pub struct PeerTransportParametersKnown;

    #[derive(Numbered)]
    pub struct LocalTransportParametersSent;

    #[derive(Numbered)]
    pub struct PartResumedParametersPolicy<P>(PhantomData<fn() -> P>);
}

impl Numbered for PeerTransportParametersKnown {
    type Number = <number::PeerTransportParametersKnown as Numbered>::Number;
}

impl ReactionPoint for PeerTransportParametersKnown {
    type Payload<'a> = ();
}

impl Numbered for LocalTransportParametersSent {
    type Number = <number::LocalTransportParametersSent as Numbered>::Number;
}

impl ReactionPoint for LocalTransportParametersSent {
    type Payload<'a> = ();
}

impl<P, Pol> Numbered for PartResumedParametersPolicy<P, Pol>
where
    number::PartResumedParametersPolicy<P>: Numbered,
{
    // The part distinguishes this component; its policy follows the choices.
    type Number = <number::PartResumedParametersPolicy<P> as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<O, T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<O, T, P, Layout>, L, kind::Connection<T, P>>
    for LocalTransportParameters<O>
where
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    O: ParametersPart<TransportParameterSpace> + 'static,
    DriverPart<O, T, P, Layout>:
        nitori_driver::component::Part<L, Args: LocalTransportParametersArgs<O>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        own: &<DriverPart<O, T, P, Layout> as nitori_driver::component::Part<L>>::Args,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self::Configured(own.configured())
    }
}

#[nitori_driver::export_needs(export)]
impl<O, T, P, L, Layout> Component<DriverPart<O, T, P, Layout>, L, kind::Connection<T, P>>
    for LocalTransportParameters<O>
where
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    O: ParametersPart<TransportParameterSpace> + 'static,
    DriverPart<O, T, P, Layout>:
        nitori_driver::component::Part<L, Args: LocalTransportParametersArgs<O>>,
{
}

#[nitori_driver::export_needs(export)]
impl<O, T, P, L, Layout> nitori_driver::component::Build<DriverPart<O, T, P, Layout>, L, kind::Connection<T, P>>
    for PartResumedParametersPolicy<
        O,
        <<DriverPart<O, T, P, Layout> as nitori_driver::component::Part<L>>::Args as LocalTransportParametersArgs<O>>::ResumedParametersPolicy,
    >
where
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    O: ParametersPart<TransportParameterSpace> + 'static,
    DriverPart<O, T, P, Layout>: nitori_driver::component::Part<L, Args: LocalTransportParametersArgs<O>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        own: &<DriverPart<O, T, P, Layout> as nitori_driver::component::Part<L>>::Args,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self::new(own.resumed_parameters_policy())
    }
}

#[nitori_driver::export_needs(export)]
impl<O, T, P, L, Layout> Component<DriverPart<O, T, P, Layout>, L, kind::Connection<T, P>>
    for PartResumedParametersPolicy<
        O,
        <<DriverPart<O, T, P, Layout> as nitori_driver::component::Part<L>>::Args as LocalTransportParametersArgs<O>>::ResumedParametersPolicy,
    >
where
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    O: ParametersPart<TransportParameterSpace> + 'static,
    DriverPart<O, T, P, Layout>: nitori_driver::component::Part<L, Args: LocalTransportParametersArgs<O>>,
{
}

impl<S> Numbered for PeerTransportParameters<S> {
    type Number = <number::PeerTransportParameters as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for PeerTransportParameters<TransportParameterSlots<P>>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ParametersOf<TransportParameterSpace> + 'static,
    TransportParameterSlots<P>: 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self::NotYet
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for PeerTransportParameters<TransportParameterSlots<P>>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ParametersOf<TransportParameterSpace> + 'static,
    TransportParameterSlots<P>: 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
