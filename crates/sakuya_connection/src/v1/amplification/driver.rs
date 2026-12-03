//! Update a logical link's credit and the recovery timers that depend on it.

use core::marker::PhantomData;

use crate::{
    clock::{InstantOf, LinkIdOf},
    role::LinkPathRole,
    share::LogicalPathKeys,
    v1::{
        Choices,
        component_events::AmplificationCreditChanged,
        confirmation::HandshakeConfirmation,
        pto::driver::ProbeTimeoutInputsChanged,
        recovery::{RttOf, driver::RecoveryRtt, timeout_driver::RecoveryPeerLimits},
        spaces::driver::PacketNumbers,
    },
};
use nitori_driver::{
    id::Numbered,
    need::{EachChild, Fire, Need, OwnKey, Pos, Ref, SequentialNeeds, View},
    nitori_hetero::{List, list_pat},
    react::{Reaction, ReactionPoint},
};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct AmplificationCreditChanged;
}

impl Numbered for AmplificationCreditChanged {
    type Number = <number::AmplificationCreditChanged as Numbered>::Number;
}

impl ReactionPoint for AmplificationCreditChanged {
    type Payload<'a> = ();
}

/// The composition's ordered recoveries whose parent link matches this entry.
#[doc(hidden)]
pub trait CreditPtoPlans<T: Choices, P: LogicalPathKeys> {
    type Needs: Need;
    fn peer_limits<I: Pos>(loan: &mut View<'_, Self::Needs, I>) -> RecoveryPeerLimits;
    /// Fire ProbeTimeoutInputsChanged on each matching recovery in tree order.
    fn refresh_matching<I: Pos>(loan: &mut View<'_, Self::Needs, I>, peer: RecoveryPeerLimits);
}

type CreditPtoComposition<T, P, Q> = fn() -> (T, P, Q);

/// Refresh every recovery whose link's credit changed.
pub struct RefreshCreditPto<T, P, Q>(PhantomData<CreditPtoComposition<T, P, Q>>);

impl<T, P, Q> Reaction<AmplificationCreditChanged> for RefreshCreditPto<T, P, Q>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    Q: CreditPtoPlans<T, P> + 'static,
{
    type Needs = Q::Needs;

    fn run<I: Pos>(mut loan: View<'_, Self::Needs, I>, _: ()) {
        let peer = Q::peer_limits::<I>(&mut loan);
        Q::refresh_matching::<I>(&mut loan, peer);
    }
}

/// Refresh the probe timeout of each live recovery using this link.
#[doc(hidden)]
pub struct RefreshCreditPtoWithNeeds<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<AmplificationCreditChanged> for RefreshCreditPtoWithNeeds<T, P>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
{
    type Needs = SequentialNeeds<
        List![
            List![OwnKey<LinkIdOf<T>>, Ref<RecoveryPeerLimits>],
            EachChild<HandshakeConfirmation, PacketNumbers, EachChild<
                PacketNumbers, LinkPathRole<InstantOf<T>>, SequentialNeeds<List![
                    OwnKey<LinkIdOf<T>>,
                    EachChild<LinkPathRole<InstantOf<T>>, RecoveryRtt<RttOf<T, P>>, Fire<ProbeTimeoutInputsChanged>>,
                ]>,
            >>,
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
        let ((key, peer), paths) = steps.next(|list_pat![key, peer]| (key, *peer));
        paths.next(|mut paths| {
            paths.for_each_mut(|_, mut links| {
                links.for_each_mut(|_, steps| {
                    let (matching, recovery) = steps.next(|link| link == key);
                    if matching {
                        recovery.next(|mut recovery| {
                            recovery.for_each_mut(|_, mut firing| firing.fire(peer));
                        });
                    }
                });
            });
        });
    }
}
