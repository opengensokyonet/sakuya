//! Construct each part's local transport parameters and resumption policy.

use nitori_driver::{
    component::{ArgsOf, Component, PartList},
    id::Numbered,
    need::{Pos, View},
};

use crate::{
    clock::ConnectionChoices,
    kind, layer,
    part::{ConnectionPart, DriverPart},
    share::{LayerShare, LogicalPathKeys},
};

use super::{
    ConfigureLocalTransportParametersPart, LocalTransportParameters, PartResumedParametersPolicy,
};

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

impl<O, T, P, L> Component<DriverPart<O, T, P>, L, kind::Connection<T, P>>
    for LocalTransportParameters<O>
where
    T: ConnectionChoices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    O: ConfigureLocalTransportParametersPart<T, P>
        + 'static
        + ConnectionPart<T, P, L, Args = <O as LayerShare<T, P, layer::Connection>>::Args>,
{
    fn build<I: Pos>(
        _: &mut (),
        own: &<O as LayerShare<T, P, layer::Connection>>::Args,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self::Configured(O::configured(own))
    }
}

impl<O, T, P, L> Component<DriverPart<O, T, P>, L, kind::Connection<T, P>>
    for PartResumedParametersPolicy<O, O::ResumedParametersPolicy>
where
    T: ConnectionChoices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    O: ConfigureLocalTransportParametersPart<T, P, ResumedParametersPolicy: 'static>
        + 'static
        + ConnectionPart<T, P, L, Args = <O as LayerShare<T, P, layer::Connection>>::Args>,
{
    fn build<I: Pos>(
        _: &mut (),
        own: &<O as LayerShare<T, P, layer::Connection>>::Args,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self::new(O::resumed_parameters_policy(own))
    }
}
