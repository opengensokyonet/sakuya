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

/// Fire the declared PTO runner at every recovery reached through the changed logical link.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_refresh_credit_recoveries {
    ($q:ty, $choices:ty, $parts:ty, $runner:ty, $root:expr, $context:expr, $link:expr, $peer:expr) => {{
        use ::nitori_driver::{
            driver::{ScopedOperation, child_storage_ref},
            structure::KeyAddress,
        };
        type Root = $crate::kind::Connection<$choices, $parts>;
        type Path = $crate::kind::LogicalPath<$choices, $parts>;
        type LinkPath = $crate::kind::LinkPath<$choices, $parts>;
        type Recovery = $crate::kind::Recovery<$choices, $parts>;
        let mut root = ($root).reborrow();
        let context = &mut *$context;
        let changed = $link;
        let peer = $peer;
        let recoveries: Vec<_> = child_storage_ref::<Root, Path, _, _>(&root)
            .iter()
            .filter_map(|(key, path)| {
                let links = child_storage_ref::<Path, LinkPath, _, _>(path);
                let link = links.get(links.find(changed)?)?;
                child_storage_ref::<LinkPath, Recovery, _, _>(link).as_ref()?;
                Some(KeyAddress::<Root, Root>::below::<Path, _, _>(
                    key.clone(),
                    KeyAddress::<Path, Path>::below::<LinkPath, _, _>(
                        changed.clone(),
                        KeyAddress::<LinkPath, LinkPath>::child::<Recovery, _>(()),
                    ),
                ))
            })
            .collect();
        recoveries.iter().try_for_each(|at| {
            <$runner as ScopedOperation<$q, Recovery>>::lend(
                root.reborrow(),
                at,
                context,
                |mut firing| firing.fire(peer),
            )
            .flatten()
        })
    }};
}
