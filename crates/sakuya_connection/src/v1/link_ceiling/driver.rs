//! The driver call that follows a logical link's datagram ceiling.

use core::marker::PhantomData;

use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, Declared, LoanNeeds},
    id::Numbered,
    need::{Fire, Ref, SequentialNeeds},
    react::ReactionPoint,
    structure::NodeKind,
};
use nitori_hetero::List;
use sakuya_link::Link;

use super::LinkCeilingChanged;
use crate::v1::link::LinkClone;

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

/// Observe a logical link's ceiling through its declared reactions.
#[doc(hidden)]
pub struct WatchLinkCeilingWithNeeds<Lk>(PhantomData<fn() -> Lk>);

#[nitori_driver::export_needs(export)]
impl<Q, K, Lk> CallKind<Q, K> for WatchLinkCeilingWithNeeds<Lk>
where
    Q: Composition,
    K: NodeKind,
    Lk: Link + 'static,
{
    type Needs = SequentialNeeds<List![Ref<LinkClone<Lk>>, Fire<LinkCeilingChanged>]>;
    type Plan = Declared<Self>;
    type Op = FollowLinkCeiling<Lk>;

    fn start(_: &mut K::Start) -> Self::Op {
        FollowLinkCeiling::new()
    }
}

/// Wait for changes to the link's datagram ceiling.
#[doc(hidden)]
#[call]
pub async fn follow_link_ceiling<Lk, W>(host: &mut impl LentAccess<Family = W>)
where
    Lk: Link + 'static,
    W: CallFamily<C = WatchLinkCeilingWithNeeds<Lk>>,
{
    loop {
        let changed = host.with(|mut view| {
            let (changed, next) = view
                .needs()
                .reborrow()
                .next(|link| link.0.max_datagram_size_changed());
            next.next(|mut notify| notify.fire(()));
            changed
        });
        changed.await;
    }
}
