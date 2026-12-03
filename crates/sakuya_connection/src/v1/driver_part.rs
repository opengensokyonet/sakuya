//! Version 1's shares in the connection's driver.

use nitori_driver::{
    component::{ArgsOf, Component, PartList},
    need::{Pos, View},
};

use crate::{
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
};

use super::{
    Choices, DriverConnectionArgs, Part,
    amplification::AntiAmplificationFactor,
    common_choices::ResumedParametersPolicyOf,
    parameters::{LocalTransportParametersArgs, PartSlots},
    sending::LinkPathSendingLimits,
};

mod calls;
#[doc(hidden)]
mod component_declarations;
#[doc(hidden)]
pub mod declarations;
pub(super) mod view;

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for AntiAmplificationFactor
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        own: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        own.common.anti_amplification
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for AntiAmplificationFactor
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for LinkPathSendingLimits
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        own: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self {
            max_datagrams_per_send: own.max_datagrams_per_send,
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for LinkPathSendingLimits
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

impl<T: Choices, P: LogicalPathKeys> LocalTransportParametersArgs<Part>
    for DriverConnectionArgs<T, P>
{
    type ResumedParametersPolicy = ResumedParametersPolicyOf<T>;

    fn configured(&self) -> PartSlots<Part> {
        self.common.transport_parameters
    }

    fn resumed_parameters_policy(&self) -> Self::ResumedParametersPolicy {
        self.common.resumed_parameters_policy.clone()
    }
}
