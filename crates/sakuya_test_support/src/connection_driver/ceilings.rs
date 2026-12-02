use nitori_driver::{
    call::{BindComponent, BindLoan, ContextOf, PartsOf, RootMut},
    component::{ArgsOf, Build, Component, ComponentView, Part, PartList},
    driver::{MatchedPeers, ScopedOperation, check_reactions},
    id::Numbered,
    need::{EmptyPos, Mut, OwnKey, Pos, Ref, Under, View},
    nitori_hetero::{List, list::List0, list_pat},
    react::Reaction,
    structure::KeyAddress,
};
use sakuya_connection::{
    clock::LinkIdOf,
    kind::LinkEntry,
    v1::{
        component_events::LinkCeilingChanged,
        confirmation::HandshakeConfirmation,
        link::LinkClone,
        operations::{CeilingInputs, WakeLinkEntryPlanners},
        send_planning::DriverLinkPathPlannerOf,
    },
};
use sakuya_link::Link;

use super::{
    Parts, ServerChoices, ServerDriver, ServerLinkEntry, ServerRoot, server::SeenCeilingsState,
};
use crate::common::TestLink;

type Entry = LinkEntry<ServerChoices, Parts>;

/// Records notifications on the link entry when enabled in the driver arguments.
#[derive(Numbered)]
pub struct ObserveCeilings;

/// The ceilings seen on this link entry with observation enabled.
#[derive(Numbered)]
pub struct SeenCeilings(Option<Vec<usize>>);

impl SeenCeilings {
    /// The notifications recorded on this link, if observation is enabled.
    pub fn recorded(&self) -> Option<&[usize]> {
        self.0.as_deref()
    }

    fn record(&mut self, link: &TestLink) {
        if let Some(ceilings) = &mut self.0 {
            ceilings.push(link.max_datagram_size().unwrap());
        }
    }
}

nitori_driver::part! {
    impl<L> Part<L> for ObserveCeilings {
        type Args = bool;
        components [ServerLinkEntry: [SeenCeilings]];
        reactions [ServerLinkEntry: [LinkCeilingChanged => ObserveCeilings]];
    }
}

macro_rules! observe_ceilings_share {
    ([$($callback:tt)+] ($($state:tt)*) (link_entry)) => {
        $($callback)+! { $($state)* => [seen_ceilings: $crate::connection_driver::ceilings::SeenCeilings] }
    };
    ([$($callback:tt)+] ($($state:tt)*) (empty)) => {
        $($callback)+! { $($state)* => [] }
    };
}
pub(super) use observe_ceilings_share;

#[nitori_driver::export_needs]
impl<L: PartList<L>> Build<ObserveCeilings, L, Entry> for SeenCeilings {
    fn build<I: Pos>(
        _: &mut Option<TestLink>,
        enabled: &bool,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self(enabled.then(Vec::new))
    }
}

#[nitori_driver::export_needs]
impl<L: PartList<L>> Component<ObserveCeilings, L, Entry> for SeenCeilings {}

/// Lends the passive ceiling observer when the link entry ends.
#[doc(hidden)]
pub struct SeenCeilingsOperation;

impl BindComponent<ServerDriver, Entry, ObserveCeilings, SeenCeilings> for SeenCeilingsOperation {
    fn bind<R>(
        root: RootMut<'_, ServerDriver>,
        at: &KeyAddress<ServerRoot, Entry>,
        context: &mut ContextOf<ServerDriver>,
        run: impl for<'a> FnOnce(ComponentView<'a, SeenCeilings, List0, EmptyPos>) -> R,
    ) -> Option<R> {
        <SeenCeilingsState as BindLoan<ServerDriver, Entry, Mut<SeenCeilings>>>::bind(
            root,
            at,
            context,
            |state| {
                run(ComponentView {
                    state,
                    needs: List0,
                })
            },
        )
    }
}

pub(super) fn build_seen_ceilings(
    start: &mut Option<TestLink>,
    args: &ArgsOf<PartsOf<ServerDriver>>,
) -> SeenCeilings {
    <SeenCeilings as Build<ObserveCeilings, PartsOf<ServerDriver>, Entry>>::build::<EmptyPos>(
        start,
        nitori_driver::component::part_args::<ObserveCeilings, PartsOf<ServerDriver>>(args)
            .expect("the server declares ceiling observation"),
        args,
        List0,
    )
}

#[nitori_driver::export_needs]
impl Reaction<LinkCeilingChanged> for ObserveCeilings {
    type Needs = List![Ref<LinkClone<TestLink>>, Mut<SeenCeilings>];

    fn run<I: Pos>(list_pat![link, seen]: View<'_, Self::Needs, I>, _: ()) {
        seen.record(&link.0);
    }
}

/// Borrows the link and ceilings observer, along with the send planners it may wake.
#[doc(hidden)]
pub struct ServerWatchCeiling;

const _: fn() = check_reactions::<
    ServerDriver,
    Entry,
    LinkCeilingChanged,
    List![WakeLinkEntryPlanners<ServerChoices, Parts>, ObserveCeilings],
>;

macro_rules! bind_server_watch_ceiling {
    () => {
        $crate::connection_driver::ceilings::bind_server_watch_ceiling!(@needs bind);
    };
    (@needs $use_needs:ident) => {
        $crate::connection_driver::ceilings::bind_server_watch_ceiling!(@$use_needs [
            List![
                Ref<LinkClone<TestLink>>,
                Mut<SeenCeilings>,
                OwnKey<LinkIdOf<ServerChoices>>,
                Under<HandshakeConfirmation, List![
                    OwnKey<LinkIdOf<ServerChoices>>,
                    Mut<DriverLinkPathPlannerOf<ServerChoices, Parts>>,
                ]>,
            ]
        ]);
    };
    (@alias [$($needs:tt)+]) => {
        type CeilingNeeds = $($needs)+;
    };
    (@bind [$($needs:tt)+]) => {
        const _: () = {
            use ::nitori_driver::{
                need::{Mut, OwnKey, Ref, Under},
                nitori_hetero::List,
            };
            use ::sakuya_connection::{
                clock::LinkIdOf,
                v1::{
                    confirmation::HandshakeConfirmation, link::LinkClone,
                    send_planning::DriverLinkPathPlannerOf,
                },
            };
            use $crate::{
                common::TestLink,
                connection_driver::{
                    Parts, ServerChoices, ServerDriver, ServerLinkEntry, ServerLinkPath,
                    ServerLogicalPath, ServerRoot, ceilings::{SeenCeilings, ServerWatchCeiling},
                },
            };

            ::nitori_driver::__migration_lend! {
                tree {
                    [ServerWatchCeiling] on [ServerLinkEntry] needs [$($needs)+];
                    layout {
                        impl for ServerDriver: ServerRoot, $crate::common::TestClock, ::sakuya_connection::kind::ConnectionPriority;
                        parts [
                            ::sakuya_connection::part::DriverPart<::sakuya_connection::v1::Part, ServerChoices, Parts>,
                            $crate::connection_driver::ceilings::ObserveCeilings,
                        ];
                        views {
                            RootView for ServerRoot;
                            EntryView for ServerLinkEntry under ServerRoot key LinkIdOf<ServerChoices>;
                            PathView for ServerLogicalPath under ServerRoot key ::sakuya_connection::share::PathKey<Parts>;
                            LinkView for ServerLinkPath under ServerLogicalPath key LinkIdOf<ServerChoices>;
                        }
                    }
                    fields [
                        ::sakuya_connection::part::DriverPart<::sakuya_connection::v1::Part, ServerChoices, Parts>: [
                            ServerRoot: [handshake_confirmation: HandshakeConfirmation],
                            ServerLinkEntry: [link_clone: LinkClone<TestLink>],
                            ServerLinkPath: [planner: DriverLinkPathPlannerOf<ServerChoices, Parts>],
                        ],
                        $crate::connection_driver::ceilings::ObserveCeilings: [
                            ServerLinkEntry: [seen_ceilings: SeenCeilings],
                        ],
                    ];
                }
            }
        };
    };
}
pub(super) use bind_server_watch_ceiling;

bind_server_watch_ceiling!(@needs alias);
type CeilingPosition =
    <ServerWatchCeiling as BindLoan<ServerDriver, Entry, CeilingNeeds>>::Position;

impl ScopedOperation<ServerDriver, Entry> for ServerWatchCeiling {
    type View<'a> = CeilingLoan<'a>;

    fn lend<R>(
        root: RootMut<'_, ServerDriver>,
        at: &KeyAddress<ServerRoot, Entry>,
        context: &mut ContextOf<ServerDriver>,
        f: impl for<'a> FnOnce(Self::View<'a>) -> R,
    ) -> Option<R> {
        <Self as BindLoan<ServerDriver, Entry, CeilingNeeds>>::bind(root, at, context, |view| {
            f(CeilingLoan(view))
        })
    }
}

/// The shared link and the fields used to handle its ceiling changes.
#[doc(hidden)]
pub struct CeilingLoan<'a>(View<'a, CeilingNeeds, CeilingPosition>);

impl CeilingInputs<TestLink> for CeilingLoan<'_> {
    fn observe(&mut self) -> <TestLink as Link>::MaxDatagramSizeChanged {
        let list_pat![local, seen, key, planners] = &mut self.0;
        let peers = planners
            .iter_mut()
            .filter_map(|(_, list_pat![peer_key, planner])| {
                (peer_key == key).then_some(&mut **planner)
            })
            .collect();
        let changed = MatchedPeers {
            local: *local,
            peers,
        }
        .observe();
        seen.record(&local.0);
        changed
    }
}
