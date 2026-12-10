//! How a composition turns its protocol parts into driver parts.

use core::marker::PhantomData;

use nitori_driver::id::Numbered;
use nitori_hetero::list::{FullList, List1, List7, NonEmpty, for_list_shapes};

pub(crate) mod position;

pub use position::{FirstParameterPosition, PartPosition, TransportParameterPosition};

/// The driver part for protocol part `O`, choices `T`, and protocol parts `P`.
///
/// `R` is the layout that selects the part's calls, contributions and feedback
/// for the composition. The driver part's number is that of `O`. A driver composition uses one set of choices
/// and one protocol list, and contains each protocol part at most once.
#[allow(clippy::type_complexity)]
pub struct DriverPart<O, T, P, R>(PhantomData<fn() -> (O, T, P, R)>);

impl<O: Numbered, T, P, R> Numbered for DriverPart<O, T, P, R> {
    type Number = O::Number;
}

/// Recover the composition of the driver parts from their timer part.
///
/// A constructor knows the driver parts `L`. This gives its needs the
/// composition that declares its protocol contributions.
pub trait DriverComposition {
    /// The composition of these driver parts.
    type Composition;
}

impl<Parts: DriverComposition, Rows> DriverComposition
    for nitori_driver::structure::PartsWithRows<Parts, Rows>
{
    type Composition = Parts::Composition;
}

impl<Q> DriverComposition for List1<nitori_driver_timer::Part<Q>> {
    type Composition = Q;
}

impl<First, A, B, C, D, E, F, G, Rest: FullList> DriverComposition
    for List1<First, List7<A, B, C, D, E, F, G, Rest>>
where
    List7<A, B, C, D, E, F, G, Rest>: DriverComposition,
{
    type Composition = <List7<A, B, C, D, E, F, G, Rest> as DriverComposition>::Composition;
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
        }
    };
}
for_list_shapes!(driver_composition);
