//! How a composition turns its protocol parts into driver parts.

use core::marker::PhantomData;

use nitori_driver::{component::Part, id::Numbered};
use nitori_hetero::list::{FullList, List, List0, List1, List7, NonEmpty, for_list_shapes};

pub(crate) mod position;

pub use position::{FirstParameterPosition, PartPosition};

/// The driver shares and construction arguments of a protocol part for
/// the connection choices `T`, protocol parts `P`, and driver parts `L`.
pub trait ConnectionPart<T, P, L> {
    /// The arguments used to construct this part's components.
    type Args;
    /// The shares at the kinds of node this part extends, in declaration order, as [`Share`](nitori_driver::structure::Share).
    type Shares = List0;
    /// The part's [contributions](nitori_driver::capability::Contribution)
    /// to families of capabilities, as a canonical list.
    type Contributions = List0;
}

/// The layout supplied by a protocol part's associated shares.
#[doc(hidden)]
pub struct LegacyLayout;

/// The driver part for protocol part `O`, choices `T`, and protocol parts `P`.
///
/// Its number is that of `O`. A driver composition uses one set of choices
/// and one protocol list, and contains each protocol part at most once.
#[allow(clippy::type_complexity)]
pub struct DriverPart<O, T, P, R = LegacyLayout>(PhantomData<fn() -> (O, T, P, R)>);

impl<O: Numbered, T, P, R> Numbered for DriverPart<O, T, P, R> {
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
    type Parts: List;
}

impl<T, P, Q> ToDriverParts<T, P, Q> for List0 {
    type Parts = List1<nitori_driver_timer::Part<Q>>;
}

macro_rules! driver_parts {
    (empty $empty:path) => {};
    (segment $root:ident::list::$shape:ident; $rest:ident $tail:ident; $(($part:ident $slot:ident))+) => {
        impl<T, P, Q, $($part,)+ $rest: FullList> ToDriverParts<T, P, Q>
            for $root::list::$shape<$($part,)+ $rest>
        where
            Self: NonEmpty<Tail: ToDriverParts<T, P, Q>>,
        {
            type Parts = <<<Self as NonEmpty>::Tail as ToDriverParts<T, P, Q>>::Parts as List>::Prepended<
                DriverPart<<Self as NonEmpty>::Head, T, P>,
            >;
        }
    };
}
for_list_shapes!(driver_parts);

/// Recover the composition of the driver parts from their timer part.
///
/// A constructor knows the driver parts `L`. This gives its needs the
/// composition that declares its protocol contributions.
pub trait DriverComposition {
    /// The composition of these driver parts.
    type Composition;
    /// The declared plans attached to the component layout.
    #[doc(hidden)]
    type Plans;
}

impl<Parts: DriverComposition, Rows> DriverComposition
    for nitori_driver::structure::PartsWithRows<Parts, Rows>
{
    type Composition = Parts::Composition;
    type Plans = Rows;
}

impl<Q> DriverComposition for List1<nitori_driver_timer::Part<Q>> {
    type Composition = Q;
    type Plans = ();
}

impl<First, A, B, C, D, E, F, G, Rest: FullList> DriverComposition
    for List1<First, List7<A, B, C, D, E, F, G, Rest>>
where
    List7<A, B, C, D, E, F, G, Rest>: DriverComposition,
{
    type Composition = <List7<A, B, C, D, E, F, G, Rest> as DriverComposition>::Composition;
    type Plans = <List7<A, B, C, D, E, F, G, Rest> as DriverComposition>::Plans;
}

macro_rules! driver_composition {
    (empty $empty:path) => {};
    (segment $root:ident::list::$shape:ident; $rest:ident $tail:ident; ($part:ident $slot:ident)) => {};
    (segment $root:ident::list::$shape:ident; $rest:ident $tail:ident; $(($part:ident $slot:ident))+) => {
        impl<$($part,)+ $rest: FullList> DriverComposition
            for $root::list::$shape<$($part,)+ $rest>
        where
            Self: NonEmpty<Tail: DriverComposition>,
        {
            type Composition = <<Self as NonEmpty>::Tail as DriverComposition>::Composition;
            type Plans = <<Self as NonEmpty>::Tail as DriverComposition>::Plans;
        }
    };
}
for_list_shapes!(driver_composition);
