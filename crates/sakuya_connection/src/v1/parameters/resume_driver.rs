//! Let each protocol part settle the parameters a server resumes with.

use core::marker::PhantomData;

use bytes::Bytes;
use frunk_core::{HList, hlist::HCons, hlist::HNil, hlist_pat};
use kasen_handshake::extension::alpn::ProtocolName;
use nitori_driver::{
    capability::{Contribute, EachRun},
    need::{Mut, Pos, View},
};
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

/// The configuration and policy lent to one part's resumption contribution.
pub struct PartParameterResumer<'t, O: ParametersPart<TransportParameterSpace>, Policy> {
    local: &'t mut LocalTransportParameters<O>,
    policy: &'t mut PartResumedParametersPolicy<O, Policy>,
}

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

impl<O, Policy> Contribute<LocalParameterResumers> for ResumePartParameters<O, Policy>
where
    O: ParametersPart<TransportParameterSpace> + 'static,
    PartSlots<O>: 'static,
    Policy: 'static,
{
    type Needs = HList![
        Mut<LocalTransportParameters<O>>,
        Mut<PartResumedParametersPolicy<O, Policy>>
    ];
    type Piece<'t> = PartParameterResumer<'t, O, Policy>;

    fn assemble<'t, I: Pos>(
        hlist_pat![local, policy]: View<'t, Self::Needs, I>,
    ) -> Self::Piece<'t> {
        PartParameterResumer { local, policy }
    }
}

impl<O, Policy> EachRun<LocalParameterResumers, ResumingParameters<'_>>
    for PartParameterResumer<'_, O, Policy>
where
    O: RememberedParameterLimits,
    HCons<O, HNil>: ParametersOf<TransportParameterSpace, Parameters = O::Parameters>,
    PartSlots<O>: Clone + OverlaySlots,
    Policy: ResumedParametersPolicy<PartSlots<O>>,
{
    fn each_run(&mut self, resuming: &mut ResumingParameters<'_>) {
        let Some(configured) = self.local.configured() else {
            resuming.accepted = false;
            return;
        };
        let (settled, accepted) = resumed_configuration::<O, Policy>(
            configured,
            &mut self.policy.policy,
            resuming.remembered,
            resuming.application_protocol,
            O::limits_kept,
        );
        self.local.settle_configured(|_| settled);
        resuming.accepted &= accepted;
    }
}
