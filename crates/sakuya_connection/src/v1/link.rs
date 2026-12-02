//! What the connection keeps about each logical link it uses, besides the
//! anti-amplification limit.

use nitori_driver::{
    component::{ArgsOf, Component, Part, PartList},
    id::Numbered,
    need::{AtTarget, ExactlyOne, Pos, View},
};

use crate::{clock::ConnectionChoices, kind, share::LogicalPathKeys};

use super::amplification::AddressValidation;

/// The connection's one clone of a logical link, in the entry of that
/// logical link: every link path over it sends through this clone.
#[derive(Debug)]
pub struct LinkClone<Lk>(pub Lk);

mod number {
    use super::Numbered;

    #[derive(Numbered)]
    pub struct LinkClone;
}

impl<Lk> Numbered for LinkClone<Lk> {
    type Number = <number::LinkClone as Numbered>::Number;
}

impl<Lk> AtTarget for LinkClone<Lk> {
    type Count = ExactlyOne;
}

#[nitori_driver::export_needs(export)]
impl<O, L, T, P> nitori_driver::component::Build<O, L, kind::LinkEntry<T, P>> for LinkClone<T::Link>
where
    O: Part<L>,
    L: PartList<L>,
    T: ConnectionChoices,
    P: LogicalPathKeys + 'static,
{
    fn build<I: Pos>(
        link: &mut Option<T::Link>,
        _: &O::Args,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self(link.take().expect("the entry takes its link clone once"))
    }
}

#[nitori_driver::export_needs(export)]
impl<O, L, T, P> Component<O, L, kind::LinkEntry<T, P>> for LinkClone<T::Link>
where
    O: Part<L>,
    L: PartList<L>,
    T: ConnectionChoices,
    P: LogicalPathKeys + 'static,
{
}

/// What the connection knows about a logical link.
///
/// It belongs to the connection, not to the link: whether an address is
/// validated depends on what this connection has seen, such as a token
/// that the endpoint checked before making it (RFC 9000 §8.1.2, §8.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, nitori_driver::id::Numbered)]
pub struct LinkFacts {
    /// Whether the address of the logical link is validated.
    pub validation: AddressValidation,
}

/// What the connection was made with for its first logical link, kept in
/// the connection node until the entry of that link is built, which takes
/// the facts.
#[derive(Debug, nitori_driver::id::Numbered)]
pub struct FirstLinkStart {
    facts: Option<LinkFacts>,
}

impl FirstLinkStart {
    /// The connection is made with `facts` about its first logical link.
    pub fn new(facts: LinkFacts) -> Self {
        Self { facts: Some(facts) }
    }

    /// The facts about the first logical link, the first time they are
    /// asked for; `None` afterwards.
    pub fn take_facts(&mut self) -> Option<LinkFacts> {
        self.facts.take()
    }
}
