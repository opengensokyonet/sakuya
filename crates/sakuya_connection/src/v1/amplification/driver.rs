//! Update a logical link's credit and the recovery timers that depend on it.

use core::marker::PhantomData;

use crate::{
    share::LogicalPathKeys,
    v1::{
        Choices, component_events::AmplificationCreditChanged,
        recovery::timeout_driver::RecoveryPeerLimits,
    },
};
use nitori_driver::{
    id::Numbered,
    need::{Need, Pos, View},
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
