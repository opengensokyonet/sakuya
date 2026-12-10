//! The values each protocol part takes when a connection is built.

use nitori_hetero::list::{At, FullList, HeadTail, List, List0, NonEmpty, for_list_shapes};

use crate::part::PartPosition;

/// Splits a protocol part's connection input into its root one-time start
/// value and its driver part's construction arguments.
pub trait IntoDriverInputs<Start, DriverArgs> {
    /// Splits `self` into `(start, driver_args)`.
    fn into_driver_inputs(self) -> (Start, DriverArgs);
}

impl<A> IntoDriverInputs<(), A> for A {
    fn into_driver_inputs(self) -> ((), A) {
        ((), self)
    }
}

/// What a protocol part takes when a connection is constructed and how it
/// splits between the root's one-time start and the driver part's arguments.
pub trait PartStart<T, P> {
    /// What the host gives this part when constructing a connection, or
    /// `()` when it takes none.
    type Input = ();
    /// The part's one-time start value moved into root components and calls,
    /// or `()` when it needs none.
    type Start: 'static = ();
    /// What the part's driver part receives at construction; by default
    /// [`Self::Input`].
    type DriverArgs = Self::Input;
}

/// The root's start for connection choices `T` and protocol parts `P`,
/// one value per protocol part in order.
pub type ConnectionStartOf<T, P> = <P as PartStarts<T, P>>::Starts;

/// What the connection node is built from: the inputs the parts declare
/// for choices `T` and protocol parts `P`, one value per protocol part in
/// protocol order.
pub type ConnectionArgsOf<T, P> = <P as PartStarts<T, P>>::Inputs;

/// The driver construction arguments of the parts `P` for connection
/// choices `T`, one value per protocol part in protocol order.
pub type ConnectionDriverArgsOf<T, P> = <P as PartStarts<T, P>>::DriverArgs;

/// The starts and construction inputs of the parts `Self` in the full
/// protocol list `P`.
pub trait PartStarts<T, P> {
    /// The connection inputs in protocol order.
    type Inputs: List;
    /// The starts in protocol order.
    type Starts: List + 'static;
    /// The driver arguments in protocol order.
    type DriverArgs: List;

    /// Splits `inputs` into `(starts, driver_args)` in protocol order.
    fn split_inputs(inputs: Self::Inputs) -> (Self::Starts, Self::DriverArgs);
}

impl<T, P> PartStarts<T, P> for List0 {
    type Inputs = List0;
    type Starts = List0;
    type DriverArgs = List0;

    fn split_inputs(_: List0) -> (List0, List0) {
        (List0, List0)
    }
}

type First<L> = <L as NonEmpty>::Head;
type Rest<L> = <L as NonEmpty>::Tail;
type PartInputValue<T, P, O> = <O as PartStart<T, P>>::Input;
type PartStartValue<T, P, O> = <O as PartStart<T, P>>::Start;
type PartDriverArgsValue<T, P, O> = <O as PartStart<T, P>>::DriverArgs;
type Inputs<T, P, L> = <L as PartStarts<T, P>>::Inputs;
type Starts<T, P, L> = <L as PartStarts<T, P>>::Starts;
type DriverArgs<T, P, L> = <L as PartStarts<T, P>>::DriverArgs;
type WithFirstInput<T, P, L> =
    <Inputs<T, P, Rest<L>> as List>::Prepended<PartInputValue<T, P, First<L>>>;
type WithFirstStart<T, P, L> =
    <Starts<T, P, Rest<L>> as List>::Prepended<PartStartValue<T, P, First<L>>>;
type WithFirstDriverArgs<T, P, L> =
    <DriverArgs<T, P, Rest<L>> as List>::Prepended<PartDriverArgsValue<T, P, First<L>>>;

macro_rules! part_starts {
    (empty $empty:path) => {};
    (segment $krate:ident::list::$shape:ident; $rest:ident $tail:ident; $(($part:ident $value:ident))+) => {
        impl<T, P, $($part,)+ $rest: FullList> PartStarts<T, P> for $krate::list::$shape<$($part,)+ $rest>
        where
            Self: NonEmpty<Head: PartStart<T, P>, Tail: PartStarts<T, P>>,
            PartInputValue<T, P, First<Self>>: IntoDriverInputs<
                PartStartValue<T, P, First<Self>>,
                PartDriverArgsValue<T, P, First<Self>>,
            >,
            WithFirstInput<T, P, Self>: List
                + NonEmpty<
                    Head = PartInputValue<T, P, First<Self>>,
                    Tail = Inputs<T, P, Rest<Self>>,
                >,
            WithFirstStart<T, P, Self>: 'static,
        {
            type Inputs = WithFirstInput<T, P, Self>;
            type Starts = WithFirstStart<T, P, Self>;
            type DriverArgs = WithFirstDriverArgs<T, P, Self>;

            fn split_inputs(inputs: Self::Inputs) -> (Self::Starts, Self::DriverArgs) {
                let HeadTail { head, tail } = inputs.pop_head();
                let (start, driver_args) = head.into_driver_inputs();
                let (starts, rest_driver_args) =
                    <Rest<Self> as PartStarts<T, P>>::split_inputs(tail);
                (starts.prepend(start), rest_driver_args.prepend(driver_args))
            }
        }
    };
}

for_list_shapes!(part_starts);

/// The start of part `O` in the root's start, found by the part's number.
/// The part must be in the protocol list.
pub fn part_start<O, T, P>(start: &mut ConnectionStartOf<T, P>) -> &mut O::Start
where
    O: PartStart<T, P>,
    P: FindPartStart<O, T, P>,
{
    P::find(start)
}

/// A list of parts that contains `O` and can lend its start.
pub trait FindPartStart<O: PartStart<T, P>, T, P>: PartStarts<T, P> {
    /// Borrow the start of `O` among these parts' starts.
    fn find(starts: &mut Self::Starts) -> &mut O::Start;
}

impl<O, T, P, L> FindPartStart<O, T, P> for L
where
    O: PartStart<T, P>,
    L: PartStarts<T, P> + PartPosition<O>,
    L::Starts: At<L::Index, Item = O::Start>,
{
    fn find(starts: &mut Self::Starts) -> &mut O::Start {
        starts.at_mut()
    }
}
