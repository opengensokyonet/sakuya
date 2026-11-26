//! Construct the connection's recovery factory and the parts it makes.

use core::marker::PhantomData;

use frunk_core::{HList, hlist, hlist_pat};
use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{At, AtTarget, ExactlyOne, Members, Mut, OwnKey, Pos, Ref, Under, View},
};
use sakuya_recovery_v1::factory::RecoveryFactory;

use crate::{
    clock::{InstantOf, LinkIdOf},
    kind,
    part::DriverPart,
    role::LinkPathRole,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{Choices, DriverConnectionArgs, Part, confirmation::HandshakeConfirmation},
};

use super::{
    CongestionPartOf, LinkClone, PmtuOf, RecoveryFactoryOf, RttOf, pmtu_driver::RecoveryPmtu,
};

pub struct ConnectionRecoveryFactory<F>(pub(super) F);
pub struct RecoveryRtt<R>(pub(in crate::v1) R);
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

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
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

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

pub struct BuildRecovery<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::Recovery<T, P>> for BuildRecovery<T, P>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
    RttOf<T, P>: 'static,
    CongestionPartOf<T, P>: 'static,
    PmtuOf<T, P>: 'static,
{
    type BuildNeeds = HList![
        Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>>,
        At<LinkPathRole<InstantOf<T>>, HList![OwnKey<LinkIdOf<T>>]>,
        At<
            HandshakeConfirmation,
            HList![Under<HandshakeConfirmation, HList![OwnKey<LinkIdOf<T>>, Ref<LinkClone<T::Link>>]>],
        >,
    ];
    type Output = HList![
        RecoveryRtt<RttOf<T, P>>,
        RecoveryCongestion<CongestionPartOf<T, P>>,
        RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>,
    ];

    fn build<I: Pos>(
        start: &mut kind::RecoveryStart,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        hlist_pat![factory, hlist_pat![wanted], hlist_pat![entries]]: View<'_, Self::BuildNeeds, I>,
    ) -> Self::Output {
        let (_, hlist_pat![_, link]) = entries
            .iter()
            .find(|(_, hlist_pat![key, _])| key == &wanted)
            .expect("the parent link path has a link entry");
        let (rtt, congestion, pmtu) = factory.0.create(&link.0, start.initial_rtt);
        hlist![
            RecoveryRtt(rtt),
            RecoveryCongestion(congestion),
            RecoveryPmtu::new(pmtu)
        ]
    }
}

impl<T: Choices, P: LogicalPathKeys + 'static, L: PartList<L>, R: 'static>
    Component<DriverPart<Part, T, P>, L, kind::Recovery<T, P>> for RecoveryRtt<R>
where
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
impl<T: Choices, P: LogicalPathKeys + 'static, L: PartList<L>, C: 'static>
    Component<DriverPart<Part, T, P>, L, kind::Recovery<T, P>> for RecoveryCongestion<C>
where
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
