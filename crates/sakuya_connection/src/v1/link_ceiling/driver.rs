//! The driver call that follows a logical link's datagram ceiling.

use core::marker::PhantomData;

use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, Declared, LoanNeeds},
    driver::{ScopedNeed, ScopedOperation},
    id::Numbered,
    need::{Fire, Need, Pos, Ref, SequentialNeeds, View},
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

/// The plan chosen by a composition for following a link's ceiling.
#[doc(hidden)]
pub trait CeilingPlans<Lk: Link + 'static> {
    type Mode: CeilingMode<Lk>;
}

/// The inputs lent while the link's ceiling is checked.
#[doc(hidden)]
pub trait CeilingMode<Lk: Link + 'static>: 'static {
    type Needs: Need;
    type Plan: 'static;

    fn observe<Posn: Pos>(view: &mut View<'_, Self::Needs, Posn>) -> Lk::MaxDatagramSizeChanged;
}

/// The bare parts can project their layout before a composition binds the call.
#[doc(hidden)]
pub struct UnboundCeiling;

impl Need for UnboundCeiling {
    type View<'a, Posn: Pos> = !;
}

impl<Lk: Link + 'static> CeilingPlans<Lk> for () {
    type Mode = UnboundCeiling;
}

impl<Lk: Link + 'static> CeilingMode<Lk> for UnboundCeiling {
    type Needs = UnboundCeiling;
    type Plan = Declared<UnboundCeiling>;

    fn observe<Posn: Pos>(view: &mut View<'_, Self::Needs, Posn>) -> Lk::MaxDatagramSizeChanged {
        *view
    }
}

/// The named view of a ceiling observation.
#[doc(hidden)]
pub trait CeilingInputs<Lk: Link + 'static> {
    fn observe(&mut self) -> Lk::MaxDatagramSizeChanged;
}

type CeilingPlan<Q, K, Plan> = fn() -> (Q, K, Plan);

/// Takes the loan directly from declared storage.
#[doc(hidden)]
pub struct DeclaredCeiling<Q, K, Plan>(PhantomData<CeilingPlan<Q, K, Plan>>);

impl<Lk, Q, K, Plan> CeilingMode<Lk> for DeclaredCeiling<Q, K, Plan>
where
    Lk: Link + 'static,
    Q: Composition,
    K: NodeKind,
    Plan: ScopedOperation<Q, K> + 'static,
    for<'a> Plan::View<'a>: CeilingInputs<Lk>,
{
    type Needs = ScopedNeed<Q, K, Plan>;
    type Plan = Declared<Plan>;

    fn observe<Posn: Pos>(view: &mut View<'_, Self::Needs, Posn>) -> Lk::MaxDatagramSizeChanged {
        view.observe()
    }
}

impl<Q, K, Lk, Mode> CallKind<Q, K> for WatchLinkCeiling<Lk, Mode>
where
    Q: Composition,
    K: NodeKind,
    Lk: Link + 'static,
    Mode: CeilingMode<Lk>,
{
    type Needs = Mode::Needs;
    type Plan = Mode::Plan;
    type Op = Self;

    fn start(_: &mut K::Start) -> Self {
        Self::new()
    }
}

#[call]
pub async fn watch_link_ceiling<Lk, Mode, W>(host: &mut impl LentAccess<Family = W>)
where
    Lk: Link + 'static,
    Mode: CeilingMode<Lk>,
    W: CallFamily<C = WatchLinkCeiling<Lk, Mode>>,
{
    loop {
        let changed = host.with(|mut view| Mode::observe::<<W as CallFamily>::KP>(view.needs()));
        changed.await;
    }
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

/// Bind link ceiling observation to the shared link and its same-key planners.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_link_ceiling {
    ($q:ty, $choices:ty, $parts:ty, $plan:ident, $loan:ident) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            CeilingFields on Entry: [List![
                Ref<LinkClone<Transport>>, OwnKey<LinkIdOf<Choices>>,
                Under<HandshakeConfirmation, List![
                    OwnKey<LinkIdOf<Choices>>, Mut<DriverLinkPathPlannerOf<Choices, Protocol>>,
                ]>,
            ]];
        }
        /// The call's link and the planners that observe its ceiling.
        #[doc(hidden)]
        pub struct $plan;

        #[doc(hidden)]
        pub struct $loan<'a> {
            fields: <CeilingFields as ::nitori_driver::driver::ScopedOperation<
                $q, $crate::kind::LinkEntry<$choices, $parts>,
            >>::View<'a>,
        }

        impl $crate::v1::operations::CeilingInputs<<$choices as $crate::clock::ConnectionChoices>::Link> for $loan<'_> {
            fn observe(&mut self) -> <
                <$choices as $crate::clock::ConnectionChoices>::Link as ::sakuya_link::Link
            >::MaxDatagramSizeChanged {
                use ::nitori_driver::nitori_hetero::list_pat;
                use $crate::v1::operations::CeilingInputs;
                let list_pat![local, key, planners] = &mut self.fields;
                let peers = planners.iter_mut().filter_map(|(_, list_pat![over, planner])|
                    (over == key).then_some(&mut **planner)
                ).collect();
                ::nitori_driver::driver::MatchedPeers { local: *local, peers }.observe()
            }
        }

        impl ::nitori_driver::driver::ScopedOperation<$q, $crate::kind::LinkEntry<$choices, $parts>>
            for $plan
        {
            type View<'a> = $loan<'a>;

            fn lend<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    $crate::kind::Connection<$choices, $parts>, $crate::kind::LinkEntry<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(Self::View<'a>) -> R,
            ) -> Option<R> {
                use ::nitori_driver::{
                    driver::{ScopedOperation, check_reactions}, nitori_hetero::List,
                };
                type Entry = $crate::kind::LinkEntry<$choices, $parts>;
                check_reactions::<$q, Entry, $crate::v1::component_events::LinkCeilingChanged,
                    List![$crate::v1::operations::WakeLinkEntryPlanners<$choices, $parts>]>();
                <CeilingFields as ScopedOperation<$q, Entry>>::lend(
                    root, at, context, |fields| f($loan { fields }),
                )
            }
        }
    };
}
