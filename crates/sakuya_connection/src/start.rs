//! The values each protocol part takes when a connection is built.

#[cfg(test)]
mod tests;

use nitori_hetero::list::{At, FullList, HeadTail, List, List0, NonEmpty, for_list_shapes};

use crate::part::PartPosition;

/// Splits a protocol part's connection input into its one-time start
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

/// One-time starts grouped by the node that consumes them.
pub struct NodeStarts<Root, Open, InitialPath, InitialSendSide = (), InitialLink = ()> {
    /// The connection root's start.
    pub root: Root,
    /// The open node's start.
    pub open: Open,
    /// The initial logical path's start.
    pub initial_path: InitialPath,
    /// The initial send side's start.
    pub initial_send_side: InitialSendSide,
    /// The initial link entry's start.
    pub initial_link: InitialLink,
}

impl<R> From<R> for NodeStarts<R, (), ()> {
    fn from(root: R) -> Self {
        Self {
            root,
            open: (),
            initial_path: (),
            initial_send_side: (),
            initial_link: (),
        }
    }
}

/// What a protocol part takes when a connection is constructed and how it
/// splits between the part's one-time start and the driver part's arguments.
pub trait PartStart<T, P> {
    /// Whether the configured part needs a transport accepting both QUIC Bit values.
    fn requires_clear_quic_bit_reception(_: &Self::Input) -> bool {
        false
    }

    /// The receive promise made by this part's root start.
    fn accepts_clear_quic_bit(_: &Self::RootStart) -> bool {
        false
    }

    /// Where this part's application state is selected. A protocol part
    /// without such a choice needs no external participation.
    type ApplicationPlacement: crate::v1::packet_service::Placement =
        crate::v1::streams::control::InTree;
    /// What the host gives this part when constructing a connection, or
    /// `()` when it takes none.
    type Input = ();
    /// The part's one-time value. Parts that supply more than the root
    /// implement conversion into [`NodeStarts`] for this value.
    type Start: 'static = ();
    /// What the connection root consumes, by default the entire start.
    type RootStart: 'static = Self::Start;
    /// What the open node consumes.
    type OpenStart: 'static = ();
    /// What the initial logical path consumes.
    type InitialPathStart: 'static = ();
    /// What the send side of the initial logical path consumes.
    type InitialSendSideStart: 'static = ();
    /// What the initial link entry consumes.
    type InitialLinkStart: 'static = ();
    /// What the part's driver part receives at construction; by default
    /// [`Self::Input`].
    type DriverArgs = Self::Input;
}

/// The open node's one-time inputs, in protocol order.
pub type OpenStartOf<T, P> = <P as PartStarts<T, P>>::OpenStarts;

/// Construction inputs used by the connection root.
pub type ConnectionStartOf<T, P> = <P as PartStarts<T, P>>::RootStarts;

/// One-time inputs for the initial logical path, absent for subsequent paths.
pub type InitialPathStartOf<T, P> = Option<<P as PartStarts<T, P>>::InitialPathStarts>;

/// One-time inputs for the initial send side, absent for subsequent send sides.
pub type InitialSendSideStartOf<T, P> = Option<<P as PartStarts<T, P>>::InitialSendSideStarts>;

/// What the host supplies to build the connection: the inputs declared
/// for choices `T` and protocol parts `P`, one value per protocol part in
/// protocol order.
pub type ConnectionArgsOf<T, P> = <P as PartStarts<T, P>>::Inputs;

/// The driver construction arguments of the parts `P` for connection
/// choices `T`, one value per protocol part in protocol order.
pub type ConnectionDriverArgsOf<T, P> = <P as PartStarts<T, P>>::DriverArgs;

/// The starts and construction inputs of the parts `Self` in the full
/// protocol list `P`.
pub trait PartStarts<T, P> {
    /// Whether any extension needs the owner to select application state.
    type ApplicationPlacement: crate::v1::packet_service::Placement =
        crate::v1::streams::control::InTree;
    /// The connection inputs in protocol order.
    type Inputs: List;
    /// The starts in protocol order.
    type Starts: List + 'static;
    /// The connection root's starts in protocol order.
    type RootStarts: List + 'static;
    /// The open node's starts in protocol order.
    type OpenStarts: List + 'static;
    /// The initial logical path's starts in protocol order.
    type InitialPathStarts: List + 'static;
    /// The initial send side's starts in protocol order.
    type InitialSendSideStarts: List + 'static;
    /// The initial link entry's starts in protocol order.
    type InitialLinkStarts: List + 'static;
    /// The driver arguments in protocol order.
    type DriverArgs: List;

    /// Check the first link against the parts' unsplit inputs.
    /// # Errors
    /// A part needs clear QUIC Bits on a link that cannot carry them.
    fn check_initial_link(
        inputs: Self::Inputs,
        _link: &impl sakuya_link::Link,
    ) -> Result<Self::Inputs, crate::protocol::IncompatibleQuicBitError> {
        Ok(inputs)
    }
    /// Splits `inputs` into `(starts, driver_args)` in protocol order.
    fn split_inputs(inputs: Self::Inputs) -> (Self::Starts, Self::DriverArgs);

    /// Distributes starts before building the root. Each list retains
    /// every part's position, including parts that contribute `()`.
    fn split_starts(starts: Self::Starts) -> StartsByNode<T, P, Self>;

    /// Collect the receive promise while distributing the root inputs.
    fn split_with_reception(
        starts: Self::Starts,
        _accepts_clear: &mut bool,
    ) -> StartsByNode<T, P, Self> {
        Self::split_starts(starts)
    }
}

impl<T, P> PartStarts<T, P> for List0 {
    type Inputs = List0;
    type Starts = List0;
    type RootStarts = List0;
    type OpenStarts = List0;
    type InitialPathStarts = List0;
    type InitialSendSideStarts = List0;
    type InitialLinkStarts = List0;
    type DriverArgs = List0;

    fn check_initial_link(
        inputs: List0,
        _: &impl sakuya_link::Link,
    ) -> Result<List0, crate::protocol::IncompatibleQuicBitError> {
        Ok(inputs)
    }

    fn split_inputs(_: List0) -> (List0, List0) {
        (List0, List0)
    }

    fn split_starts(_: List0) -> StartsByNode<T, P, Self> {
        NodeStarts {
            root: List0,
            open: List0,
            initial_path: List0,
            initial_send_side: List0,
            initial_link: List0,
        }
    }
}

type First<L> = <L as NonEmpty>::Head;
type Rest<L> = <L as NonEmpty>::Tail;
type PartInputValue<T, P, O> = <O as PartStart<T, P>>::Input;
type PartStartValue<T, P, O> = <O as PartStart<T, P>>::Start;
type PartNodeStarts<T, P, O> = NodeStarts<
    <O as PartStart<T, P>>::RootStart,
    <O as PartStart<T, P>>::OpenStart,
    <O as PartStart<T, P>>::InitialPathStart,
    <O as PartStart<T, P>>::InitialSendSideStart,
    <O as PartStart<T, P>>::InitialLinkStart,
>;
type PartDriverArgsValue<T, P, O> = <O as PartStart<T, P>>::DriverArgs;
type Inputs<T, P, L> = <L as PartStarts<T, P>>::Inputs;
type Starts<T, P, L> = <L as PartStarts<T, P>>::Starts;
type StartsByNode<T, P, L> = NodeStarts<
    <L as PartStarts<T, P>>::RootStarts,
    <L as PartStarts<T, P>>::OpenStarts,
    <L as PartStarts<T, P>>::InitialPathStarts,
    <L as PartStarts<T, P>>::InitialSendSideStarts,
    <L as PartStarts<T, P>>::InitialLinkStarts,
>;
type DriverArgs<T, P, L> = <L as PartStarts<T, P>>::DriverArgs;
type WithFirstInput<T, P, L> =
    <Inputs<T, P, Rest<L>> as List>::Prepended<PartInputValue<T, P, First<L>>>;
type WithFirstStart<T, P, L> =
    <Starts<T, P, Rest<L>> as List>::Prepended<PartStartValue<T, P, First<L>>>;
type WithFirstRootStart<T, P, L> = <<Rest<L> as PartStarts<T, P>>::RootStarts as List>::Prepended<
    <First<L> as PartStart<T, P>>::RootStart,
>;
type WithFirstOpenStart<T, P, L> = <<Rest<L> as PartStarts<T, P>>::OpenStarts as List>::Prepended<
    <First<L> as PartStart<T, P>>::OpenStart,
>;
type WithFirstInitialPathStart<T, P, L> =
    <<Rest<L> as PartStarts<T, P>>::InitialPathStarts as List>::Prepended<
        <First<L> as PartStart<T, P>>::InitialPathStart,
    >;
type WithFirstInitialSendSideStart<T, P, L> =
    <<Rest<L> as PartStarts<T, P>>::InitialSendSideStarts as List>::Prepended<
        <First<L> as PartStart<T, P>>::InitialSendSideStart,
    >;
type WithFirstInitialLinkStart<T, P, L> =
    <<Rest<L> as PartStarts<T, P>>::InitialLinkStarts as List>::Prepended<
        <First<L> as PartStart<T, P>>::InitialLinkStart,
    >;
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
            PartStartValue<T, P, First<Self>>: Into<PartNodeStarts<T, P, First<Self>>>,
            WithFirstStart<T, P, Self>: 'static + NonEmpty<
                Head = PartStartValue<T, P, First<Self>>,
                Tail = Starts<T, P, Rest<Self>>,
            >,
            WithFirstRootStart<T, P, Self>: 'static,
            WithFirstOpenStart<T, P, Self>: 'static,
            WithFirstInitialPathStart<T, P, Self>: 'static,
            WithFirstInitialSendSideStart<T, P, Self>: 'static,
            WithFirstInitialLinkStart<T, P, Self>: 'static,
        {
            type ApplicationPlacement = <<First<Self> as PartStart<T,P>>::ApplicationPlacement
                as crate::v1::packet_service::Placement>::Combine<
                    <Rest<Self> as PartStarts<T,P>>::ApplicationPlacement>;
            type Inputs = WithFirstInput<T, P, Self>;
            type Starts = WithFirstStart<T, P, Self>;
            type RootStarts = WithFirstRootStart<T, P, Self>;
            type OpenStarts = WithFirstOpenStart<T, P, Self>;
            type InitialPathStarts = WithFirstInitialPathStart<T, P, Self>;
            type InitialSendSideStarts = WithFirstInitialSendSideStart<T, P, Self>;
            type InitialLinkStarts = WithFirstInitialLinkStart<T, P, Self>;
            type DriverArgs = WithFirstDriverArgs<T, P, Self>;

            fn check_initial_link(inputs: Self::Inputs, link: &impl sakuya_link::Link)
                -> Result<Self::Inputs, crate::protocol::IncompatibleQuicBitError> {
                let HeadTail { head, tail } = inputs.pop_head();
                if <First<Self> as PartStart<T, P>>::requires_clear_quic_bit_reception(&head)
                    && !link.allows_any_first_byte() {
                    return Err(crate::protocol::IncompatibleQuicBitError);
                }
                Ok(NonEmpty::join_head(head, <Rest<Self> as PartStarts<T,P>>::check_initial_link(tail,link)?))
            }

            fn split_inputs(inputs: Self::Inputs) -> (Self::Starts, Self::DriverArgs) {
                let HeadTail { head, tail } = inputs.pop_head();
                let (start, driver_args) = head.into_driver_inputs();
                let (starts, rest_driver_args) =
                    <Rest<Self> as PartStarts<T, P>>::split_inputs(tail);
                (starts.prepend(start), rest_driver_args.prepend(driver_args))
            }

            fn split_starts(starts: Self::Starts) -> StartsByNode<T, P, Self> {
                <Self as PartStarts<T, P>>::split_with_reception(starts, &mut false)
            }

            fn split_with_reception(starts: Self::Starts, accepts_clear: &mut bool) -> StartsByNode<T, P, Self> {
                let HeadTail { head, tail } = starts.pop_head();
                let first: PartNodeStarts<T, P, First<Self>> = head.into();
                *accepts_clear |= <First<Self> as PartStart<T, P>>::accepts_clear_quic_bit(&first.root);
                let rest = <Rest<Self> as PartStarts<T, P>>::split_with_reception(tail, accepts_clear);
                NodeStarts {
                    root: rest.root.prepend(first.root),
                    open: rest.open.prepend(first.open),
                    initial_path: rest.initial_path.prepend(first.initial_path),
                    initial_send_side: rest.initial_send_side.prepend(first.initial_send_side),
                    initial_link: rest.initial_link.prepend(first.initial_link),
                }
            }
        }
    };
}

for_list_shapes!(part_starts);

/// The start of part `O` among the connection starts, found by the part's number.
/// The part must be in the protocol list.
pub fn part_start<O, T, P>(start: &mut P::Starts) -> &mut O::Start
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

    /// Borrow the connection root's start for this part.
    fn root_start(starts: &mut Self::RootStarts) -> &mut O::RootStart;

    /// Borrow the open node's start for this part.
    fn open_start(starts: &mut Self::OpenStarts) -> &mut O::OpenStart;

    /// Borrow the initial logical path's start for this part.
    fn initial_path_start(starts: &mut Self::InitialPathStarts) -> &mut O::InitialPathStart;

    /// Borrow the initial send side's start for this part.
    fn initial_send_side_start(
        starts: &mut Self::InitialSendSideStarts,
    ) -> &mut O::InitialSendSideStart;

    /// Borrow the initial link entry's start for this part.
    fn initial_link_start(starts: &mut Self::InitialLinkStarts) -> &mut O::InitialLinkStart;
}

impl<O, T, P, L> FindPartStart<O, T, P> for L
where
    O: PartStart<T, P>,
    L: PartStarts<T, P> + PartPosition<O>,
    L::Starts: At<L::Index, Item = O::Start>,
    L::RootStarts: At<L::Index, Item = O::RootStart>,
    L::OpenStarts: At<L::Index, Item = O::OpenStart>,
    L::InitialPathStarts: At<L::Index, Item = O::InitialPathStart>,
    L::InitialSendSideStarts: At<L::Index, Item = O::InitialSendSideStart>,
    L::InitialLinkStarts: At<L::Index, Item = O::InitialLinkStart>,
{
    fn find(starts: &mut Self::Starts) -> &mut O::Start {
        starts.at_mut()
    }

    fn root_start(starts: &mut Self::RootStarts) -> &mut O::RootStart {
        starts.at_mut()
    }

    fn open_start(starts: &mut Self::OpenStarts) -> &mut O::OpenStart {
        starts.at_mut()
    }

    fn initial_path_start(starts: &mut Self::InitialPathStarts) -> &mut O::InitialPathStart {
        starts.at_mut()
    }

    fn initial_send_side_start(
        starts: &mut Self::InitialSendSideStarts,
    ) -> &mut O::InitialSendSideStart {
        starts.at_mut()
    }

    fn initial_link_start(starts: &mut Self::InitialLinkStarts) -> &mut O::InitialLinkStart {
        starts.at_mut()
    }
}
