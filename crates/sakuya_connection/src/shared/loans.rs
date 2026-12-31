//! The root and its outer lender share these typed queues.
use crate::{
    clock::LinkIdOf,
    kind,
    protocol::{QuicBitLink, Releases},
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    start::{ConnectionStartOf, PartStarts},
    v1::{Choices, SharedEventsOf, streams::delivery},
};
use nitori_driver::{
    component::{ArgsOf, Build, Component, Part, PartList},
    id::Numbered,
    need::{Pos, View},
};
use nitori_hetero::list::List0;

/// The queues of one connection, also used by extensions that retain paths.
#[doc(hidden)]
pub struct LoanQueues<T: Choices, P: LogicalPathKeys> {
    links: Releases<T::Link>,
    /// Logical paths retired by extension components.
    pub paths: Releases<PathKey<P>>,
    /// Link identities retired by extension components.
    pub ids: Releases<LinkIdOf<T>>,
    /// Combined path identities retired by extension components.
    pub identifiers: Releases<LinkPathIdentifierOf<T, P>>,
    pub(crate) events: delivery::Queue<SharedEventsOf<T, P>>,
}
impl<T: Choices, P: LogicalPathKeys> Clone for LoanQueues<T, P> {
    fn clone(&self) -> Self {
        Self {
            links: self.links.clone(),
            paths: self.paths.clone(),
            ids: self.ids.clone(),
            identifiers: self.identifiers.clone(),
            events: self.events.clone(),
        }
    }
}

impl<T: Choices, P: LogicalPathKeys> LoanQueues<T, P> {
    /// Take ownership before sampling the transport, including on unwind.
    pub fn admit(&self, link: T::Link) -> QuicBitLink<T::Link> {
        QuicBitLink::protected(link, self.links.clone())
    }

    pub(crate) fn protect(&self, link: &mut QuicBitLink<T::Link>) {
        link.prepare(self.links.clone());
    }

    pub(crate) fn hold(&self) -> delivery::Scope {
        let links = (
            self.links.hold(),
            self.paths.hold(),
            self.ids.hold(),
            self.identifiers.hold(),
        );
        let events = self.events.scope();
        delivery::Scope::new(move |required| {
            let _links = links;
            if let Some(scope) = events {
                scope.finish(required);
            }
        })
    }
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct LoanQueues;
}
impl<T: Choices, P: LogicalPathKeys> Numbered for LoanQueues<T, P> {
    type Number = <number::LoanQueues as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Build<O, L, kind::Connection<T, P>> for LoanQueues<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    O: Part<L>,
    L: PartList<L>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        _: &O::Args,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self {
            links: Default::default(),
            paths: Default::default(),
            ids: Default::default(),
            identifiers: Default::default(),
            events: delivery::Queue::new(),
        }
    }
}
#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Component<O, L, kind::Connection<T, P>> for LoanQueues<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    O: Part<L>,
    L: PartList<L>,
{
}
