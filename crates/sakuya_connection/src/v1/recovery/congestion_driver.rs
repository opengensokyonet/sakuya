//! Borrow a recovery's congestion state alongside the other recoveries.

use frunk_core::{HList, hlist_pat};
use nitori_driver::need::{At, Members, Mut, OwnKey, Ref, Under};
use sakuya_recovery_v1::{
    factory::LendCongestion,
    rtt::{RttEstimate, RttEstimator},
};

use crate::{
    clock::{InstantOf, LinkIdOf},
    layer::NodeKey,
    role::LinkPathRole,
    share::{LogicalPathKeys, PathKey},
    v1::{Choices, confirmation::HandshakeConfirmation, spaces::driver::PacketNumbers},
};

use super::{
    CongestionPartOf, EachCongestionPart, EachPart, OtherCongestionParts, OthersOf,
    RecoveryFactoryOf, RttOf,
    driver::{ConnectionRecoveryFactory, RecoveryCongestion, RecoveryRtt},
};

type Factory<T, P> = ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>;
type Congestion<T, P> = RecoveryCongestion<CongestionPartOf<T, P>>;
type Rtt<T, P> = RecoveryRtt<RttOf<T, P>>;
type LogicalKey<P> = At<PacketNumbers, OwnKey<PathKey<P>>>;
type LinkKey<T> = At<LinkPathRole<InstantOf<T>>, OwnKey<LinkIdOf<T>>>;

pub(in crate::v1) type CongestionNeeds<T, P> = HList![
    Mut<Factory<T, P>>,
    LogicalKey<P>,
    LinkKey<T>,
    Under<HandshakeConfirmation, At<Congestion<T, P>, HList![
        LogicalKey<P>,
        LinkKey<T>,
        Mut<Congestion<T, P>>,
        Ref<Rtt<T, P>>
    ]>>,
];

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

type RecoveryMember<'a, T, P> = HList![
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
    members: &mut impl Members<RecoveryMember<'v, T, P>>,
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
    for (_, hlist_pat![key, over, part, rtt]) in members.iter_mut() {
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
