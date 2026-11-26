//! Version 1's shares in the connection's driver.

use frunk_core::{HList, hlist::HNil};
use nitori_driver::{
    component::{ArgsOf, Component, PartList},
    need::{Pos, View},
    react::{NodeEnding, ReactsTo},
    structure::Share,
};

use crate::{
    clock::InstantOf,
    kind,
    part::{ConnectionPart, DriverPart},
    role::LinkPathRole,
    share::LogicalPathKeys,
};

use super::{
    Choices, ConnectionArgs, Part,
    amplification::AntiAmplificationFactor,
    common_choices::ResumedParametersPolicyOf,
    confirmation::HandshakeConfirmation,
    ecn::LinkPathEcnState,
    parameters::{LocalTransportParameters, PartResumedParametersPolicy},
    recovery::LinkPathCongestionState,
};

impl<T: Choices, P: LogicalPathKeys + 'static, L> ConnectionPart<T, P, L> for Part {
    type Args = ConnectionArgs<T, P>;
    type Shares = HList![
        Share<
            kind::Connection<T, P>,
            HList![
                HandshakeConfirmation,
                AntiAmplificationFactor,
                LocalTransportParameters<Part>,
                PartResumedParametersPolicy<Part, ResumedParametersPolicyOf<T>>,
            ],
            HNil,
            HList![ReactsTo<NodeEnding<kind::LinkPath<T, P>>, kind::ReleaseLinkEntry<T, P>>],
        >,
        Share<kind::LinkPath<T, P>, HList![LinkPathRole<InstantOf<T>>]>,
        Share<
            kind::Recovery<T, P>,
            HList![
                LinkPathCongestionState<InstantOf<T>>,
                LinkPathEcnState<InstantOf<T>>
            ],
        >,
    ];
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for AntiAmplificationFactor
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
{
    fn build<I: Pos>(
        _: &mut (),
        own: &ConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        own.common.anti_amplification
    }
}
