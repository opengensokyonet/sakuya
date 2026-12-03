//! Let each protocol part settle the parameters a server resumes with.

use core::marker::PhantomData;

use bytes::Bytes;
use kasen_handshake::extension::alpn::ProtocolName;
use nitori_driver::{
    capability::{Contribute, EachRun},
    export_needs,
    need::{Mut, Pos, View},
};
use nitori_hetero::list::list_pat;
use sakuya_wire::parts::List;
use sakuya_wire_v1::{
    parameters::{ParametersOf, ParametersPart},
    transport_parameters::TransportParameterSpace,
};

use super::{
    LocalTransportParameters, OverlaySlots, PartResumedParametersPolicy, PartSlots,
    ResumedParametersPolicy, resumed_configuration,
};

/// The driver contributions that settle local parameters on resumption.
#[derive(nitori_driver::id::Numbered)]
pub struct LocalParameterResumers;

/// A part's constraints on sending its configured values while accepting
/// early data, when its resumption policy chooses those values.
pub trait RememberedParameterLimits: ParametersPart<TransportParameterSpace> {
    /// Whether the configured values still satisfy the remembered limits.
    fn limits_kept(remembered: &PartSlots<Self>, configured: &PartSlots<Self>) -> bool;
}

impl RememberedParameterLimits for crate::v1::Part {
    fn limits_kept(remembered: &PartSlots<Self>, configured: &PartSlots<Self>) -> bool {
        super::v1_limits_kept(remembered, configured)
    }
}

/// The contribution of a part owning its configuration and resumption policy.
pub struct ResumePartParameters<O, Policy>(PhantomData<fn() -> (O, Policy)>);

/// The remembered parameters and protocol used by every part's policy.
pub struct ResumingParameters<'a> {
    remembered: &'a Bytes,
    application_protocol: Option<&'a ProtocolName<Bytes>>,
    accepted: bool,
}

impl<'a> ResumingParameters<'a> {
    /// Begin settling a server's parameters for the resumed connection.
    pub fn new(
        remembered: &'a Bytes,
        application_protocol: Option<&'a ProtocolName<Bytes>>,
    ) -> Self {
        Self {
            remembered,
            application_protocol,
            accepted: true,
        }
    }

    /// Whether every part accepted early data.
    pub fn accepted(&self) -> bool {
        self.accepted
    }
}

#[export_needs(export)]
impl<O, Policy> Contribute<LocalParameterResumers> for ResumePartParameters<O, Policy>
where
    O: ParametersPart<TransportParameterSpace> + 'static,
    PartSlots<O>: 'static,
    Policy: 'static,
{
    type Needs = List![
        Mut<LocalTransportParameters<O>>,
        Mut<PartResumedParametersPolicy<O, Policy>>
    ];
}

impl<O, Policy> EachRun<LocalParameterResumers, ResumingParameters<'_>>
    for ResumePartParameters<O, Policy>
where
    O: RememberedParameterLimits + 'static,
    List![O]: ParametersOf<TransportParameterSpace, Parameters = O::Parameters>,
    PartSlots<O>: Clone + OverlaySlots + 'static,
    Policy: ResumedParametersPolicy<PartSlots<O>> + 'static,
{
    fn each_run<I: Pos>(
        list_pat![local, policy]: View<'_, Self::Needs, I>,
        resuming: &mut ResumingParameters<'_>,
    ) {
        let Some(configured) = local.configured() else {
            resuming.accepted = false;
            return;
        };
        let (settled, accepted) = resumed_configuration::<O, Policy>(
            configured,
            &mut policy.policy,
            resuming.remembered,
            resuming.application_protocol,
            O::limits_kept,
        );
        local.settle_configured(|_| settled);
        resuming.accepted &= accepted;
    }
}
