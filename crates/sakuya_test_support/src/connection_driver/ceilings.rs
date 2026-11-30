use frunk_core::hlist_pat;
use nitori_driver::{
    component::{ArgsOf, Build, Component, Part, PartList},
    id::Numbered,
    need::{Mut, Pos, Ref, View},
    react::{Reaction, ReactsTo},
    structure::Share,
};
use sakuya_connection::{
    kind::LinkEntry,
    v1::{component_events::LinkCeilingChanged, link::LinkClone},
};
use sakuya_link::Link;
use sakuya_wire::parts::{HList, HNil};

use super::{Parts, ServerChoices};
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
}

impl<L> Part<L> for ObserveCeilings {
    type Args = bool;
    type Shares = HList![Share<Entry, HList![SeenCeilings], HNil, HList![ReactsTo<LinkCeilingChanged, Self>]>];
}

impl<L: PartList<L>> Build<ObserveCeilings, L, Entry> for SeenCeilings {
    fn build<I: Pos>(
        _: &mut Option<TestLink>,
        enabled: &bool,
        _: &ArgsOf<L>,
        _: View<'_, HNil, I>,
    ) -> Self {
        Self(enabled.then(Vec::new))
    }
}

impl<L: PartList<L>> Component<ObserveCeilings, L, Entry> for SeenCeilings {}

impl Reaction<LinkCeilingChanged> for ObserveCeilings {
    type Needs = HList![Ref<LinkClone<TestLink>>, Mut<SeenCeilings>];

    fn run<I: Pos>(hlist_pat![link, seen]: View<'_, Self::Needs, I>, _: ()) {
        if let Some(ceilings) = &mut seen.0 {
            ceilings.push(link.0.max_datagram_size().unwrap());
        }
    }
}
