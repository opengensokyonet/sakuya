//! Let each protocol part settle the parameters a server resumes with.

use core::marker::PhantomData;

use bytes::Bytes;
use kasen_handshake::extension::alpn::ProtocolName;
use nitori_driver::{
    capability::{
        CompositionContributions, Contribute, ContributionsOf, DispatchBranch, EachByPart, EachRun,
    },
    driver::ShortContribution,
    export_needs,
    need::{Mut, Pos, View},
};
use nitori_hetero::list::{list, list_pat};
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

/// The fields a part lends to its parameter resumption policy.
#[doc(hidden)]
pub struct ParameterResumptionLoan<'a, O: ParametersPart<TransportParameterSpace>, Policy> {
    /// The parameters this part may settle before sending.
    pub local: &'a mut LocalTransportParameters<O>,
    /// The policy that decides what to send on resumption.
    pub policy: &'a mut PartResumedParametersPolicy<O, Policy>,
}

/// A server loan that can shorten its borrow to one part's resumption fields.
#[doc(hidden)]
pub trait ResumptionParametersFor<O: ParametersPart<TransportParameterSpace>, Policy> {
    /// Borrow the parameters and policy until this part has resumed.
    fn resumption_parameters(&mut self) -> ParameterResumptionLoan<'_, O, Policy>;
}

impl<O, Policy> ResumptionParametersFor<O, Policy> for ParameterResumptionLoan<'_, O, Policy>
where
    O: ParametersPart<TransportParameterSpace>,
{
    fn resumption_parameters(&mut self) -> ParameterResumptionLoan<'_, O, Policy> {
        ParameterResumptionLoan {
            local: self.local,
            policy: self.policy,
        }
    }
}

impl<Loan, O, Policy> DispatchBranch<Loan, (), &mut ResumingParameters<'_>, ()>
    for ResumePartParameters<O, Policy>
where
    O: RememberedParameterLimits + 'static,
    List![O]: ParametersOf<TransportParameterSpace, Parameters = O::Parameters>,
    PartSlots<O>: Clone + OverlaySlots + 'static,
    Policy: ResumedParametersPolicy<PartSlots<O>> + 'static,
    Loan: ResumptionParametersFor<O, Policy>,
{
    fn run(loan: &mut Loan, (): (), resuming: &mut ResumingParameters<'_>) {
        let ParameterResumptionLoan { local, policy } = loan.resumption_parameters();
        ShortContribution::<LocalParameterResumers, Self>::HANDLE
            .each(list![local, policy], resuming);
    }
}

/// Runs every declared resumption policy in composition part order.
#[doc(hidden)]
pub fn resume_declared_parameters<Q, Loan>(mut loan: Loan, resuming: &mut ResumingParameters<'_>)
where
    Q: CompositionContributions<LocalParameterResumers>,
    ContributionsOf<Q, LocalParameterResumers>: for<'s> EachByPart<Loan, ResumingParameters<'s>>,
{
    ContributionsOf::<Q, LocalParameterResumers>::each(&mut loan, resuming);
}

/// The concrete parameter resumption loan selected by a server composition.
pub trait ResumeLocalParameters<P>: 'static {
    /// The named parameters and policies lent to the resumption phase.
    type Loan<'a>;

    /// Let all of the composition's parts settle their local parameters.
    fn resume_parameters(resumers: Self::Loan<'_>, resuming: &mut ResumingParameters<'_>);
}

/// Binds one short branch for every declared parameter resumption policy.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_parameter_resumers {
    ($composition:ty, $parts:ty, $choices:ty) => {
        $crate::__v1_parameter_resumers!($composition, $parts, $choices;
            [$crate::v1::Part, $crate::v1::common_choices::ResumedParametersPolicyOf<$choices>]
                local_transport_parameters, resumed_parameters_policy;
        );
    };
    ($composition:ty, $parts:ty, $choices:ty; $([$part:ty, $policy:ty] $local:ident, $field:ident;)+) => {
        $crate::__v1_bind_parameter_contributions! {
            HandshakeParameterResumers, ParameterResumerLoan,
            $composition, $parts, $choices, LocalParameterResumers;
            [$(
                [$part] => [ResumePartParameters<$part, $policy>] {
                    $local: [LocalTransportParameters<$part>],
                    $field: [PartResumedParametersPolicy<$part, $policy>]
                }
            ),+];
            impl $crate::v1::parameters::ResumeLocalParameters<$parts> for $composition {
                type Loan<'a> = ParameterResumerLoan<'a>;

                fn resume_parameters(
                    resumers: Self::Loan<'_>,
                    resuming: &mut $crate::v1::parameters::ResumingParameters<'_>,
                ) {
                    use ::nitori_driver::{capability::ContributionOf, driver::ShortContribution};

                    let remaining = resumers;
                    $(
                        let ((), remaining) = remaining.next(|fields| {
                            type Owner = DriverPart<$part, ParameterChoices, ParameterProtocol>;
                            type Resumer = ContributionOf<Owner, LocalParameterResumers, ParameterComposition>;
                            ShortContribution::<LocalParameterResumers, Resumer>::HANDLE.each(fields, resuming);
                        });
                    )+
                    let _ = remaining;
                }
            }
        }
    };
}
