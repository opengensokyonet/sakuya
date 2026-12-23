//! An access that a host writes itself, with the public parts.

use nitori_call::{
    AccessPlan, AtHand, Direct, DirectAccess, Lent, ProvideAccess, ViewLoan, ViewProjection,
    project_access,
};
use sakuya_connection::v1::handshake::HandshakeConnection;
use std::marker::PhantomData;

use super::super::{ConnectionFamily, HandshakeView};

/// What has a handshake and reaches its connection for a visit.
pub(crate) trait LendHandshake: 'static {
    type Composition: HandshakeConnection;

    fn lend(&mut self) -> HandshakeView<'_, Self::Composition>;
}

/// The access of an `L`, which a handshake function takes by value.
pub(crate) struct HostAccess<L> {
    anchor: DirectAccess<()>,
    lender: L,
}

impl<L: LendHandshake> HostAccess<L> {
    pub(crate) fn new(lender: L) -> Self {
        Self {
            anchor: DirectAccess(()),
            lender,
        }
    }
}

struct Project<L>(PhantomData<fn() -> L>);

impl<L: LendHandshake> ViewProjection<Lent<Direct<()>>> for Project<L> {
    type State = L;
    type Family = ConnectionFamily<L::Composition>;

    fn project<'v>(
        _: ViewLoan<'v, Direct<()>>,
        lender: &'v mut L,
    ) -> HandshakeView<'v, L::Composition>
    where
        Lent<Direct<()>>: 'v,
        ConnectionFamily<L::Composition>: 'v,
    {
        lender.lend()
    }
}

impl<L: LendHandshake> ProvideAccess for HostAccess<L> {
    type AccessFamily = ConnectionFamily<L::Composition>;
    type Lentness = AtHand;

    fn access_plan<'a>(
        &'a mut self,
    ) -> impl AccessPlan<'a, Family = Self::AccessFamily, Lentness = AtHand> {
        project_access::<_, Project<L>>(&mut self.anchor, &mut self.lender)
    }
}
