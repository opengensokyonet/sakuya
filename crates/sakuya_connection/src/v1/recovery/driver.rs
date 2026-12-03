//! Construct the connection's recovery factory and the parts it makes.

use core::marker::PhantomData;

use nitori_hetero::{List, list, list_pat};

use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{AtTarget, ExactlyOne, Mut, Pos, View},
};
use sakuya_recovery_v1::factory::RecoveryFactory;

use crate::{
    clock::InstantOf,
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{Choices, DriverConnectionArgs, Part},
};

use super::{CongestionPartOf, PmtuOf, RecoveryFactoryOf, RttOf, pmtu_driver::RecoveryPmtu};

/// The connection's factory for creating a link's RTT, congestion, and PMTU state.
pub struct ConnectionRecoveryFactory<F>(pub(super) F);
/// The RTT estimator belonging to one recovery layer.
pub struct RecoveryRtt<R>(pub(in crate::v1) R);
/// The congestion state held by one recovery layer and lent through the recovery factory.
pub struct RecoveryCongestion<C>(pub(super) C);

mod number {
    use super::Numbered;

    #[derive(Numbered)]
    pub struct ConnectionRecoveryFactory;
    #[derive(Numbered)]
    pub struct RecoveryRtt;
    #[derive(Numbered)]
    pub struct RecoveryCongestion;
}

impl<F> Numbered for ConnectionRecoveryFactory<F> {
    type Number = <number::ConnectionRecoveryFactory as Numbered>::Number;
}
impl<R> Numbered for RecoveryRtt<R> {
    type Number = <number::RecoveryRtt as Numbered>::Number;
}
impl<C> Numbered for RecoveryCongestion<C> {
    type Number = <number::RecoveryCongestion as Numbered>::Number;
}

impl<R> AtTarget for RecoveryRtt<R> {
    type Count = ExactlyOne;
}

impl<C> AtTarget for RecoveryCongestion<C> {
    type Count = ExactlyOne;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>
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
        Self(RecoveryFactoryOf::<T, P>::new(&own.state.recovery))
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

/// Constructs the RTT, congestion and MTU components for the matching link.
pub struct BuildRecovery<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Recovery<T, P>>
    for BuildRecovery<T, P>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
    RttOf<T, P>: 'static,
    CongestionPartOf<T, P>: 'static,
    PmtuOf<T, P>: 'static,
{
    type BuildNeeds = List![Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>>,];
    type Output = List![
        RecoveryRtt<RttOf<T, P>>,
        RecoveryCongestion<CongestionPartOf<T, P>>,
        RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>,
    ];

    fn build<I: Pos>(
        start: &mut kind::RecoveryBuildStart<T::Link>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        list_pat![factory]: View<'_, Self::BuildNeeds, I>,
    ) -> Self::Output {
        let (rtt, congestion, pmtu) = factory.0.create(start.link(), start.initial_rtt);
        list![
            RecoveryRtt(rtt),
            RecoveryCongestion(congestion),
            RecoveryPmtu::new(pmtu)
        ]
    }
}

#[nitori_driver::export_needs(export)]
impl<T: Choices, P: LogicalPathKeys + 'static, L: PartList<L>, R: 'static, Layout>
    Component<DriverPart<Part, T, P, Layout>, L, kind::Recovery<T, P>> for RecoveryRtt<R>
where
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
#[nitori_driver::export_needs(export)]
impl<T: Choices, P: LogicalPathKeys + 'static, L: PartList<L>, C: 'static, Layout>
    Component<DriverPart<Part, T, P, Layout>, L, kind::Recovery<T, P>> for RecoveryCongestion<C>
where
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
