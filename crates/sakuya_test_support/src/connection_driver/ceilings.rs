use nitori_driver::{
    call::PartsOf,
    component::{ArgsOf, Build, Component, Part, PartList},
    driver::MatchedPeers,
    id::Numbered,
    need::{EmptyPos, Mut, Pos, Ref, View},
    nitori_hetero::{List, list_pat},
    react::{Reaction, ReactsTo},
    structure::Share,
};
use sakuya_connection::{
    kind::LinkEntry,
    v1::{
        component_events::LinkCeilingChanged, link::LinkClone, operations::CeilingInputs,
        send_planning::DriverLinkPathPlannerOf,
    },
};
use sakuya_link::Link;

use super::{Parts, ServerChoices, ServerDriver};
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

impl<L> Part<L> for ObserveCeilings {
    type Args = bool;
    type Shares = List![Share<Entry, List![SeenCeilings], List![], List![ReactsTo<LinkCeilingChanged, Self>]>];
}

macro_rules! observe_ceilings_share {
    (operations [$($callback:tt)+] ($($state:tt)*) ($view:ty)) => {
        $($callback)+! {
            $($state)* => [
                component [SeenCeilingsOperation] [SeenCeilingsLoan]
                    owner [$crate::connection_driver::ceilings::ObserveCeilings]
                    state [$crate::connection_driver::ceilings::SeenCeilings]
                    on [$crate::connection_driver::ServerLinkEntry] from [$view] {
                        lend SeenCeilingsFields { mut seen_ceilings: $crate::connection_driver::ceilings::SeenCeilings }
                    }
                scoped [ServerWatchCeiling] [$crate::connection_driver::ceilings::CeilingLoan<'a>]
                    on [$crate::connection_driver::ServerLinkEntry] {
                        |root, at, _context| {
                            let root = root.into_parts();
                            use ::nitori_driver::{
                                driver::{MatchedPeers, check_reactions, child_address, child_storage},
                                structure::resolve_node,
                            };
                            use $crate::connection_driver::{
                                ServerChoices, ServerDriver, ServerLinkEntry, ServerLinkPath, ServerLogicalPath,
                                ServerRoot, Parts, ceilings::{CeilingLoan, ObserveCeilings},
                            };
                            use ::sakuya_connection::v1::{
                                component_events::LinkCeilingChanged, operations::WakeLinkEntryPlanners,
                            };

                            check_reactions::<
                                ServerDriver, ServerLinkEntry, LinkCeilingChanged,
                                ::sakuya_wire::parts::List![WakeLinkEntryPlanners<ServerChoices, Parts>, ObserveCeilings],
                            >();
                            let address = resolve_node(&root, at.route())?;
                            let (handle, below) = child_address::<ServerRoot, ServerLinkEntry, _>(&address)?;
                            if below.below_here().is_some() {
                                return None;
                            }

                            let ::nitori_driver::nitori_hetero::list_pat![_, entries, paths] = root.children.into_mut();
                            let key = entries.key(handle)?.clone();
                            let entry = entries.get_mut(handle)?;
                            let local = &entry.data.link_clone;
                            let seen = &mut entry.data.seen_ceilings;
                            let mut peers = Vec::new();
                            for (_, path) in paths.iter_mut() {
                                let links = child_storage::<ServerLogicalPath, ServerLinkPath, _, _>(path);
                                if let Some(link) = links.find(&key).and_then(|handle| links.get_mut(handle)) {
                                    peers.push(&mut link.data.planner);
                                }
                            }
                            Some(CeilingLoan { peers: MatchedPeers { local, peers }, seen })
                        }
                    }
            ]
        }
    };
    ([$($callback:tt)+] ($($state:tt)*) (link_entry)) => {
        $($callback)+! { $($state)* => [seen_ceilings: $crate::connection_driver::ceilings::SeenCeilings] }
    };
    ([$($callback:tt)+] ($($state:tt)*) (empty)) => {
        $($callback)+! { $($state)* => [] }
    };
}
pub(super) use observe_ceilings_share;

impl<L: PartList<L>> Build<ObserveCeilings, L, Entry> for SeenCeilings {
    fn build<I: Pos>(
        _: &mut Option<TestLink>,
        enabled: &bool,
        _: &ArgsOf<L>,
        _: View<'_, ::sakuya_wire::parts::List0, I>,
    ) -> Self {
        Self(enabled.then(Vec::new))
    }
}

impl<L: PartList<L>> Component<ObserveCeilings, L, Entry> for SeenCeilings {}

pub(super) fn build_seen_ceilings(
    start: &mut Option<TestLink>,
    args: &ArgsOf<PartsOf<ServerDriver>>,
) -> SeenCeilings {
    <SeenCeilings as Build<ObserveCeilings, PartsOf<ServerDriver>, Entry>>::build::<EmptyPos>(
        start,
        nitori_driver::component::part_args::<ObserveCeilings, PartsOf<ServerDriver>>(args)
            .expect("the server declares ceiling observation"),
        args,
        ::sakuya_wire::parts::List0,
    )
}

impl Reaction<LinkCeilingChanged> for ObserveCeilings {
    type Needs = List![Ref<LinkClone<TestLink>>, Mut<SeenCeilings>];

    fn run<I: Pos>(list_pat![link, seen]: View<'_, Self::Needs, I>, _: ()) {
        seen.record(&link.0);
    }
}

/// The shared link, its send planners, and the test observer at the link entry.
#[doc(hidden)]
pub struct CeilingLoan<'a> {
    pub(super) peers:
        MatchedPeers<'a, LinkClone<TestLink>, DriverLinkPathPlannerOf<ServerChoices, Parts>>,
    pub(super) seen: &'a mut SeenCeilings,
}

impl CeilingInputs<TestLink> for CeilingLoan<'_> {
    fn observe(&mut self) -> <TestLink as Link>::MaxDatagramSizeChanged {
        let changed = self.peers.observe();
        self.seen.record(&self.peers.local.0);
        changed
    }
}
