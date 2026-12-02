//! Combine what every part sends in the connection's transport parameters.

use core::marker::PhantomData;

use nitori_driver::{
    call::{Composition, PartsOf},
    capability::{
        CompositionContributions, Contribute, ContributionsOf, DispatchBranch, EachByPart, EachRun,
    },
    component::PartSequenceOf,
    driver::ShortContribution,
    export_needs,
    need::{Mut, Pos, View},
};
use nitori_hetero::list::{
    Concat, FullList, HeadTail, List1, List2, List3, List4, List5, List6, List7, NonEmpty,
    for_list_shapes,
};
use sakuya_wire::parts::{List, List0, Lookup};
use sakuya_wire_v1::{
    parameters::{ParameterList, ParametersOf, ParametersPart},
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};

use crate::{
    component_event::Happened, part::position::PartPosition,
    v1::component_events::LocalTransportParametersSent,
};

use super::{
    LocalTransportParameters, PartSlots, ResumePartParameters, send_configured_parameters,
};

/// The contributions that write the protocol parts' local parameters.
#[derive(nitori_driver::id::Numbered)]
pub struct LocalParameterWriters;

/// The contribution of a part that keeps [`LocalTransportParameters`].
pub struct WritePartParameters<O>(PhantomData<fn() -> O>);

#[export_needs(export)]
impl<O> Contribute<LocalParameterWriters> for WritePartParameters<O>
where
    O: ParametersPart<TransportParameterSpace> + 'static,
    PartSlots<O>: 'static,
{
    type Needs = Mut<LocalTransportParameters<O>>;
}

/// The local parameter slots assigned to one protocol part.
#[doc(hidden)]
pub struct WrittenSlots<O: ParametersPart<TransportParameterSpace>>(PartSlots<O>);

/// The slots and first-send notification accumulated by the parameter writers.
#[doc(hidden)]
pub struct WritingParameters<P: ParameterParts> {
    slots: P::ByPart,
    sent: Option<Happened<LocalTransportParametersSent>>,
}

impl<P: ParameterParts> WritingParameters<P> {
    fn new() -> Self {
        Self {
            slots: P::empty(),
            sent: None,
        }
    }

    /// Accumulate the declared writers' slots while checking protocol coverage.
    pub fn with_declared_writers<Q>(
        write: impl FnOnce(&mut Self),
    ) -> (
        TransportParameterSlots<P>,
        Option<Happened<LocalTransportParametersSent>>,
    )
    where
        Q: CompositionContributions<LocalParameterWriters>,
        ContributionsOf<Q, LocalParameterWriters>: ParameterWriterCoverage<P>,
    {
        let mut writing = Self::new();
        write(&mut writing);
        writing.finish()
    }

    fn finish(
        self,
    ) -> (
        TransportParameterSlots<P>,
        Option<Happened<LocalTransportParametersSent>>,
    ) {
        (P::join(self.slots), self.sent)
    }
}

impl<O, P> EachRun<LocalParameterWriters, WritingParameters<P>> for WritePartParameters<O>
where
    O: ParametersPart<TransportParameterSpace> + 'static,
    PartSlots<O>: Clone + 'static,
    P: ParameterParts + PartPosition<O>,
    P::ByPart: Lookup<WrittenSlots<O>, P::Index>,
{
    fn each_run<I: Pos>(local: View<'_, Self::Needs, I>, writing: &mut WritingParameters<P>) {
        let (slots, sent) = send_configured_parameters(local);
        Lookup::<WrittenSlots<O>, P::Index>::get_mut(&mut writing.slots).0 = slots;
        writing.sent = writing.sent.take().or(sent);
    }
}

/// A parameter-writing phase that can borrow the local parameters of part `O`.
#[doc(hidden)]
pub trait LocalParametersFor<O: ParametersPart<TransportParameterSpace>> {
    /// Borrow this part's parameters until its writer returns.
    fn local_parameters(&mut self) -> &mut LocalTransportParameters<O>;
}

impl<O: ParametersPart<TransportParameterSpace>> LocalParametersFor<O>
    for &mut LocalTransportParameters<O>
{
    fn local_parameters(&mut self) -> &mut LocalTransportParameters<O> {
        self
    }
}

impl<Loan, O, P> DispatchBranch<Loan, (), &mut WritingParameters<P>, ()> for WritePartParameters<O>
where
    O: ParametersPart<TransportParameterSpace> + 'static,
    PartSlots<O>: Clone + 'static,
    P: ParameterParts + PartPosition<O>,
    P::ByPart: Lookup<WrittenSlots<O>, P::Index>,
    Loan: LocalParametersFor<O>,
{
    fn run(loan: &mut Loan, (): (), writing: &mut WritingParameters<P>) {
        ShortContribution::<LocalParameterWriters, Self>::HANDLE
            .each(loan.local_parameters(), writing);
    }
}

/// Runs the composition's declared parameter writers in part order.
#[doc(hidden)]
pub fn write_declared_parameters<P, Q, Loan>(
    mut loan: Loan,
) -> (
    TransportParameterSlots<P>,
    Option<Happened<LocalTransportParametersSent>>,
)
where
    P: ParameterParts,
    Q: CompositionContributions<LocalParameterWriters>,
    ContributionsOf<Q, LocalParameterWriters>:
        ParameterWriterCoverage<P> + EachByPart<Loan, WritingParameters<P>>,
{
    WritingParameters::<P>::with_declared_writers::<Q>(|writing| {
        ContributionsOf::<Q, LocalParameterWriters>::each(&mut loan, writing);
    })
}

/// The concrete parameter-writer loan selected by a handshake composition.
pub trait WriteLocalParameters<P: ParametersOf<TransportParameterSpace>>: 'static {
    /// The named fields lent to the composition's local parameter writers.
    type Loan<'a>;

    /// Run the parameter writers in part order and return their joined slots.
    fn write_parameters(
        writers: Self::Loan<'_>,
    ) -> (
        TransportParameterSlots<P>,
        Option<Happened<LocalTransportParametersSent>>,
    );
}

/// Binds one short branch for every declared parameter writer.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_parameter_writers {
    ($composition:ty, $parts:ty, $choices:ty) => {
        $crate::__v1_parameter_writers!($composition, $parts, $choices;
            [$crate::v1::Part] local_transport_parameters,
        );
    };
    ($composition:ty, $parts:ty, $choices:ty; $([$part:ty] $field:ident),+ $(,)?) => {
        $crate::__v1_bind_parameter_contributions! {
            HandshakeParameterWriters, ParameterWriterLoan,
            $composition, $parts, $choices, LocalParameterWriters;
            [$(
                [$part] => [WritePartParameters<$part>] {
                    $field: [LocalTransportParameters<$part>]
                }
            ),+];
            impl $crate::v1::parameters::WriteLocalParameters<$parts> for $composition {
                type Loan<'a> = ParameterWriterLoan<'a>;

                fn write_parameters(
                    writers: Self::Loan<'_>,
                ) -> (
                    ::sakuya_wire_v1::transport_parameters::TransportParameterSlots<$parts>,
                    Option<
                        $crate::component_event::Happened<
                            $crate::v1::component_events::LocalTransportParametersSent,
                        >,
                    >,
                ) {
                    use ::nitori_driver::{capability::ContributionOf, driver::ShortContribution};

                    $crate::v1::parameters::WritingParameters::<$parts>::with_declared_writers::<Self>(
                        |writing| {
                            let remaining = writers;
                            $(
                                let ((), remaining) = remaining.next(|local| {
                                    type Owner = DriverPart<$part, ParameterChoices, ParameterProtocol>;
                                    type Writer = ContributionOf<Owner, LocalParameterWriters, ParameterComposition>;
                                    ShortContribution::<LocalParameterWriters, Writer>::HANDLE.each(local, writing);
                                });
                            )+
                            let _ = remaining;
                        },
                    )
                }
            }
        }
    };
}

/// A parameter contribution occupies its owner's slot unless its type is `()`.
#[doc(hidden)]
pub trait ParameterContributionSlot {
    /// Prepend an active branch to the already checked tail.
    type WithBranch<Owner, Tail: List>: List;
}

impl ParameterContributionSlot for () {
    type WithBranch<Owner, Tail: List> = Tail;
}

impl<O> ParameterContributionSlot for WritePartParameters<O> {
    type WithBranch<Owner, Tail: List> = Tail::Prepended<(Owner, Self)>;
}

impl<O, Policy> ParameterContributionSlot for ResumePartParameters<O, Policy> {
    type WithBranch<Owner, Tail: List> = Tail::Prepended<(Owner, Self)>;
}

/// Pairs the real contribution list with its owners, omitting empty slots.
#[doc(hidden)]
pub trait ParameterContributionBranches<Owners: List>: List {
    /// The active owner and contribution pairs in composition part order.
    type Branches: List;
}

impl ParameterContributionBranches<List0> for List0 {
    type Branches = List0;
}

macro_rules! contribution_branches {
    (empty $empty:path) => {};
    (segment $krate:ident::list::$shape:ident; $rest:ident $tail:ident;
        $(($contribution:ident $field:ident))+
    ) => {
        impl<Owners: NonEmpty, $($contribution,)+ $rest: FullList>
            ParameterContributionBranches<Owners> for $krate::list::$shape<$($contribution,)+ $rest>
        where
            Self: NonEmpty<Head: ParameterContributionSlot, Tail: ParameterContributionBranches<Owners::Tail>>,
        {
            type Branches = <<Self as NonEmpty>::Head as ParameterContributionSlot>::WithBranch<
                Owners::Head,
                <<Self as NonEmpty>::Tail as ParameterContributionBranches<Owners::Tail>>::Branches,
            >;
        }
    };
}

for_list_shapes!(contribution_branches);

/// Checks a parameter plan's named active branches against the composition.
#[doc(hidden)]
pub fn check_parameter_contributions<Q, F, Branches>()
where
    Q: Composition + CompositionContributions<F>,
    Branches: List,
    ContributionsOf<Q, F>:
        ParameterContributionBranches<PartSequenceOf<PartsOf<Q>>, Branches = Branches>,
{
}

/// Connects a parameter phase to the declared contributions in an existing root row.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_parameter_contributions {
    (
        $plan:ident, $loan:ident, $composition:ty, $parts:ty, $choices:ty, $family:ident;
        [$([$part:ty] => [$($source:tt)+] { $($field:ident: [$($state:tt)+]),+ }),+];
        $consumer:item
    ) => {
        /// The parameter phase bound by the composition.
        #[doc(hidden)]
        pub struct $plan;
        const _: () = {
            use ::nitori_driver::{
                call::BindLoan,
                capability::PartNeeds,
                driver::ScopedOperation,
                need::{SequentialNeeds, View},
                nitori_hetero::List,
                structure::KeyAddress,
            };
            #[allow(unused_imports, reason = "each phase binds one contribution family")]
            use $crate::{
                clock::ConnectionChoices,
                part::DriverPart,
                v1::parameters::{
                    LocalParameterResumers, LocalParameterWriters, LocalTransportParameters,
                    PartResumedParametersPolicy, ResumePartParameters, WritePartParameters,
                    __nitori_Contribute_ResumePartParameters, __nitori_Contribute_WritePartParameters,
                },
            };

            type ParameterComposition = $composition;
            type ParameterChoices = $choices;
            type ParameterProtocol = $parts;
            type ParameterRoot = $crate::kind::Connection<ParameterChoices, ParameterProtocol>;
            type ParameterClock = <ParameterChoices as ConnectionChoices>::Clock;

            const _: fn() = $crate::v1::parameters::check_parameter_contributions::<
                ParameterComposition, $family,
                List![$((DriverPart<$part, ParameterChoices, ParameterProtocol>, $($source)+)),+],
            >;

            type ParameterNeeds = SequentialNeeds<List![
                $(PartNeeds<$family, ParameterComposition, DriverPart<$part, ParameterChoices, ParameterProtocol>>),+
            ]>;
            type $loan<'a> = View<'a, ParameterNeeds,
                <$plan as BindLoan<ParameterComposition, ParameterRoot, ParameterNeeds>>::Position>;

            ::nitori_driver::__migration_lend! {
                tree {
                    [$plan] on [ParameterRoot] needs [SequentialNeeds<List![
                        $(PartNeeds<$family, ParameterComposition, DriverPart<$part, ParameterChoices, ParameterProtocol>>),+
                    ]>];
                    layout {
                        impl for ParameterComposition: ParameterRoot, ParameterClock,
                            $crate::kind::ConnectionPriority,
                            List![$(PartContribution<DriverPart<$part, ParameterChoices, ParameterProtocol>, $family, $($source)+>),+];
                        parts [$(DriverPart<$part, ParameterChoices, ParameterProtocol>),+];
                        views { ParameterRootView for ParameterRoot; }
                    }
                    fields [
                        $(DriverPart<$part, ParameterChoices, ParameterProtocol>: [
                            ParameterRoot: [$($field: $($state)+),+],
                        ]),+
                    ];
                }
            }

            impl ScopedOperation<ParameterComposition, ParameterRoot> for $plan {
                type View<'a> = $loan<'a>;

                fn lend<R>(
                    root: ::nitori_driver::call::RootMut<'_, ParameterComposition>,
                    at: &KeyAddress<ParameterRoot, ParameterRoot>,
                    context: &mut ::nitori_driver::call::ContextOf<ParameterComposition>,
                    f: impl for<'a> FnOnce(Self::View<'a>) -> R,
                ) -> Option<R> {
                    <Self as BindLoan<ParameterComposition, ParameterRoot, ParameterNeeds>>::bind(
                        root, at, context, f,
                    )
                }
            }

            $consumer
        };
    };
}

/// The parameter slots of each protocol part before they are joined.
#[doc(hidden)]
pub trait ParameterParts: ParametersOf<TransportParameterSpace> {
    /// One set of parameter slots per part, in protocol order.
    type ByPart: List;

    /// Prepare the empty slots every writer may fill.
    fn empty() -> Self::ByPart;

    /// Join the parameter slots in wire order.
    fn join(slots: Self::ByPart) -> TransportParameterSlots<Self>;
}

impl ParameterParts for List0 {
    type ByPart = List0;

    fn empty() -> Self::ByPart {
        List0
    }

    fn join(_: Self::ByPart) -> TransportParameterSlots<Self> {
        List0
    }
}

/// Every protocol part has its own writer, unless its parameter list is empty.
trait ParameterWriterFor<O> {}

impl<O: ParametersPart<TransportParameterSpace>> ParameterWriterFor<O> for WritePartParameters<O> {}

impl<O: ParametersPart<TransportParameterSpace, Parameters = List0>> ParameterWriterFor<O> for () {}

/// The resolved writer slots cover the protocol's local parameters.
#[doc(hidden)]
pub trait ParameterWriterCoverage<P> {}

impl ParameterWriterCoverage<List0> for List0 {}

// Once all protocol parts have been checked, each remaining driver part must be empty.
macro_rules! driver_only_slots {
    (empty $empty:path) => {};
    (
        segment $krate:ident::list::$shape:ident; $rest:ident $tail:ident;
        $(($slot:ident $field:ident))+
    ) => {
        impl<$($slot,)+ $rest: FullList> ParameterWriterCoverage<List0>
            for $krate::list::$shape<$($slot,)+ $rest>
        where
            Self: NonEmpty<Head = (), Tail: ParameterWriterCoverage<List0>>,
        {}
    };
}

for_list_shapes!(driver_only_slots);

type WrittenParts<P> = <P as ParameterParts>::ByPart;
type PrependedSlots<P, O> = <WrittenParts<P> as List>::Prepended<WrittenSlots<O>>;

macro_rules! parameter_parts {
    ($shape:ident, $tail:ty; $head:ident $(, $part:ident)*) => {
        impl<$head, $($part,)* R: FullList> ParameterParts for $shape<$head, $($part,)* R>
        where
            Self: ParametersOf<TransportParameterSpace>,
            $head: ParametersPart<TransportParameterSpace>,
            $tail: ParameterParts,
            TransportParameterSlots<$tail>: List,
            PartSlots<$head>: Concat<TransportParameterSlots<$tail>, Output = TransportParameterSlots<Self>>,
            PrependedSlots<$tail, $head>:
                NonEmpty<Head = WrittenSlots<$head>, Tail = WrittenParts<$tail>>,
        {
            type ByPart = PrependedSlots<$tail, $head>;

            fn empty() -> Self::ByPart {
                <$tail as ParameterParts>::empty().prepend(WrittenSlots($head::Parameters::empty()))
            }

            fn join(slots: Self::ByPart) -> TransportParameterSlots<Self> {
                let HeadTail { head, tail } = slots.pop_head();
                head.0.concat(<$tail as ParameterParts>::join(tail))
            }
        }

        impl<$head, $($part,)* R: FullList, Writers>
            ParameterWriterCoverage<$shape<$head, $($part,)* R>> for Writers
        where
            Writers: NonEmpty<
                Head: ParameterWriterFor<$head>,
                Tail: ParameterWriterCoverage<$tail>,
            >,
        {}
    };
}

parameter_parts!(List1, R; A);
parameter_parts!(List2, List1<B, R>; A, B);
parameter_parts!(List3, List2<B, C, R>; A, B, C);
parameter_parts!(List4, List3<B, C, D, R>; A, B, C, D);
parameter_parts!(List5, List4<B, C, D, E, R>; A, B, C, D, E);
parameter_parts!(List6, List5<B, C, D, E, F, R>; A, B, C, D, E, F);
parameter_parts!(List7, List6<B, C, D, E, F, G, R>; A, B, C, D, E, F, G);
