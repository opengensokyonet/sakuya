//! Borrow a recovery's congestion state alongside the other recoveries.

use core::marker::PhantomData;
use nitori_driver::need::{Need, Pos};
use sakuya_recovery_v1::{
    factory::LendCongestion,
    rtt::{RttEstimate, RttEstimator},
};

use crate::{
    clock::{InstantOf, LinkIdOf},
    layer::NodeKey,
    share::{LogicalPathKeys, PathKey},
    v1::Choices,
};

use super::{
    CongestionPartOf, EachCongestionPart, EachPart, OtherCongestionParts, OthersOf,
    RecoveryFactoryOf, RttOf,
    driver::{ConnectionRecoveryFactory, RecoveryCongestion, RecoveryRtt},
};

type Factory<T, P> = ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>;
type Congestion<T, P> = RecoveryCongestion<CongestionPartOf<T, P>>;
type Rtt<T, P> = RecoveryRtt<RttOf<T, P>>;
/// The current recovery and all live congestion parts, in tree order.
pub struct CongestionNeeds<T, P>(PhantomData<fn() -> (T, P)>);

impl<T: Choices, P: LogicalPathKeys + 'static> Need for CongestionNeeds<T, P> {
    type View<'a, I: Pos> = nitori_hetero::List![
        &'a mut Factory<T, P>,
        PathKey<P>,
        LinkIdOf<T>,
        Vec<RecoveryMember<'a, T, P>>
    ];
}

struct Peer<'a, K, Id, C> {
    key: NodeKey<K, Id>,
    part: &'a C,
    rtt: RttEstimate,
}

struct CongestionPeers<'a, K, Id, C>(Vec<Peer<'a, K, Id, C>>);

impl<K, Id, C> EachCongestionPart<K, Id, C> for CongestionPeers<'_, K, Id, C> {
    fn each(&self, each: &mut EachPart<'_, K, Id, C>) {
        for peer in &self.0 {
            each(&peer.key, peer.part, peer.rtt);
        }
    }
}

/// A recovery's logical path and link keys, congestion state, and RTT estimator.
pub type RecoveryMember<'a, T, P> = ::nitori_driver::nitori_hetero::List![
    PathKey<P>,
    LinkIdOf<T>,
    &'a mut Congestion<T, P>,
    &'a Rtt<T, P>
];

/// Lend the named link path's access, with all other recovery layers read only.
pub(in crate::v1) fn lend_congestion<'v, T, P, R>(
    factory: &mut Factory<T, P>,
    path: &PathKey<P>,
    link: &LinkIdOf<T>,
    members: &mut [RecoveryMember<'v, T, P>],
    use_access: impl for<'a> FnOnce(
        <RecoveryFactoryOf<T, P> as LendCongestion<InstantOf<T>, OthersOf<'a, T, P>>>::Access<'a>,
    ) -> R,
) -> R
where
    T: Choices,
    P: LogicalPathKeys,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
{
    let mut peers = Vec::with_capacity(members.len().saturating_sub(1));
    let mut this = None;
    for ::nitori_driver::nitori_hetero::list_pat![key, over, part, rtt] in members {
        if key == path && over == link {
            this = Some(&mut part.0);
        } else {
            peers.push(Peer {
                key: NodeKey::Recovery(key.clone(), over.clone()),
                part: &part.0,
                rtt: rtt.0.estimate(),
            });
        }
    }
    let this = this.expect("the lending's recovery belongs to the root's recoveries");
    let peers = CongestionPeers(peers);
    let others = OtherCongestionParts { each: &peers };
    use_access(factory.0.lend(this, &others))
}
