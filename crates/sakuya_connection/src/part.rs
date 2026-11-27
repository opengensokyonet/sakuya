//! How a composition turns its protocol parts into driver parts.

use core::marker::PhantomData;

use frunk_core::hlist::{HCons, HNil};
use nitori_driver::{component::Part, id::Numbered};

pub(crate) mod position;

/// The driver shares and construction arguments of a protocol part for
/// the connection choices `T`, protocol parts `P`, and driver parts `L`.
pub trait ConnectionPart<T, P, L> {
    /// The arguments used to construct this part's components.
    type Args;
    /// The shares at the kinds of node this part extends, as an HList
    /// of [`Share`](nitori_driver::structure::Share).
    type Shares = HNil;
    /// The part's [contributions](nitori_driver::capability::Contribution)
    /// to families of capabilities, as an HList.
    type Contributions = HNil;
}

/// The driver part for protocol part `O`, choices `T`, and protocol parts `P`.
///
/// Its number is that of `O`. A driver composition uses one set of choices
/// and one protocol list, and contains each protocol part at most once.
#[allow(clippy::type_complexity)]
pub struct DriverPart<O, T, P>(PhantomData<fn() -> (O, T, P)>);

impl<O: Numbered, T, P> Numbered for DriverPart<O, T, P> {
    type Number = O::Number;
}

impl<O: ConnectionPart<T, P, L>, T, P, L> Part<L> for DriverPart<O, T, P> {
    type Args = O::Args;
    type Shares = O::Shares;
    type Contributions = O::Contributions;
}

/// The driver parts for the choices `T` and protocol parts `P`,
/// in protocol order, followed by the timer part for composition `Q`.
pub type DriverPartsOf<T, P, Q> = <P as ToDriverParts<T, P, Q>>::Parts;

/// Converts a protocol list, keeping the complete list `P` in each part.
#[doc(hidden)]
pub trait ToDriverParts<T, P, Q> {
    type Parts;
}

impl<T, P, Q> ToDriverParts<T, P, Q> for HNil {
    type Parts = HCons<nitori_driver_timer::Part<Q>, HNil>;
}

impl<O, Ps: ToDriverParts<T, P, Q>, T, P, Q> ToDriverParts<T, P, Q> for HCons<O, Ps> {
    type Parts = HCons<DriverPart<O, T, P>, Ps::Parts>;
}

/// Recover the composition of the driver parts from their timer part.
///
/// A constructor knows the driver parts `L`. This gives its needs the
/// composition to use when borrowing [contributions](nitori_driver::capability::Contributed).
pub trait DriverComposition {
    /// The composition of these driver parts.
    type Composition;
}

impl<Q> DriverComposition for HCons<nitori_driver_timer::Part<Q>, HNil> {
    type Composition = Q;
}

impl<H, T, Tail> DriverComposition for HCons<H, HCons<T, Tail>>
where
    HCons<T, Tail>: DriverComposition,
{
    type Composition = <HCons<T, Tail> as DriverComposition>::Composition;
}

/// Keep the contributions of the protocol parts in their original order.
///
/// Driver parts end in a timer part, which contributes `()` to families
/// defined by the protocol. When the wire set supplies one branch per
/// protocol part, remove that one additional piece. A protocol part that
/// contributes `()` keeps its position.
pub trait ProtocolContributions<P>: Sized {
    /// The pieces at the positions of the protocol parts.
    type Protocol;

    /// Take the protocol's pieces from the driver contribution list.
    fn into_protocol(self) -> Self::Protocol;
}

impl ProtocolContributions<HNil> for HCons<(), HNil> {
    type Protocol = HNil;

    fn into_protocol(self) -> Self::Protocol {
        HNil
    }
}

impl<O, Ps, H, Tail: ProtocolContributions<Ps>> ProtocolContributions<HCons<O, Ps>>
    for HCons<H, Tail>
{
    type Protocol = HCons<H, Tail::Protocol>;

    fn into_protocol(self) -> Self::Protocol {
        HCons {
            head: self.head,
            tail: self.tail.into_protocol(),
        }
    }
}
