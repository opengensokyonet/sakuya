use nitori_driver::{
    component::{ArgsOf, Build, Component, Part, PartList},
    id::Numbered,
    need::{Mut, Pos, Ref, View},
    nitori_hetero::{List, list::List0, list_pat},
    react::Reaction,
};
use sakuya_connection::{
    kind,
    v1::{component_events::LinkCeilingChanged, link::LinkClone},
};
use sakuya_link::Link;

use crate::common::TestLink;

type Choices = super::ServerChoices;
type Protocol = super::Parts;
type Entry = kind::LinkEntry<Choices, Protocol>;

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
    pub impl<L> Part<L> for ObserveCeilings {
        type Args = bool;
        components [kind::LinkEntry<Choices, Protocol>: [SeenCeilings]];
        reactions [kind::LinkEntry<Choices, Protocol>: [LinkCeilingChanged => ObserveCeilings]];
    }
}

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

#[nitori_driver::export_needs]
impl Reaction<LinkCeilingChanged> for ObserveCeilings {
    type Needs = List![Ref<LinkClone<TestLink>>, Mut<SeenCeilings>];

    fn run<I: Pos>(list_pat![link, seen]: View<'_, Self::Needs, I>, _: ()) {
        seen.record(&link.0);
    }
}
