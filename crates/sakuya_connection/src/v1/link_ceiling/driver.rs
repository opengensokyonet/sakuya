//! The driver call that follows a logical link's datagram ceiling.

use frunk_core::{HList, hlist_pat};
use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, LoanNeeds},
    id::Numbered,
    need::{Cap, Ref},
    react::ReactionPoint,
    structure::NodeKind,
};
use sakuya_link::Link;

use super::{LinkCeilingChanged, LinkClone};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct LinkCeilingChanged;
}

impl Numbered for LinkCeilingChanged {
    type Number = <number::LinkCeilingChanged as Numbered>::Number;
}

impl ReactionPoint for LinkCeilingChanged {
    type Payload<'a> = ();
}

impl<Q: Composition, K: NodeKind, Lk: Link + 'static> CallKind<Q, K> for WatchLinkCeiling<Lk> {
    type Needs = HList![Ref<LinkClone<Lk>>, Cap<LinkCeilingChanged>];
    type Op = Self;

    fn start(_: &mut K::Start) -> Self {
        Self::new()
    }
}

#[call]
pub async fn watch_link_ceiling<Lk, W>(host: &mut impl LentAccess<Family = W>)
where
    Lk: Link + 'static,
    W: CallFamily<C = WatchLinkCeiling<Lk>>,
{
    loop {
        let changed = host.with(|mut view| {
            let hlist_pat![link, changed] = view.needs();
            let watch = link.0.max_datagram_size_changed();
            changed.fire(());
            watch
        });
        changed.await;
    }
}
