//! The error of a connection, from the errors of its parts.
//!
//! Each part of a composition gives the error it finds in a connection
//! ([`ConnectionErrorPart`]), which may depend on the whole list of parts;
//! the connection's error is the sum of those errors in the order of the
//! list of parts, wrapped in a [`PartsError`] ([`ConnectionErrorOf`]). A
//! part puts its own error in by type, without knowing its position.
//!
//! A failure of reading the peer's transport parameters is split the same
//! way: version 1 reads them, and a failure of the encoding as a whole is
//! its error; a value that breaks a rule of its parameter type is the
//! error of the part that defines the type
//! ([`TransportParameterValueErrorPart`]). The failures of the values are
//! a sum over the joined list of the parameter types of all the parts,
//! which [`TransportParameterValueErrorsOf`] takes apart by the length of
//! each part's list.
use crate::protocol::StreamResetsOf;
use nitori_driver::id::{False, NumberEq, Numbered, True};
use nitori_hetero::{
    list::{FullList, NonEmpty, for_list_shapes},
    position::{In, Next},
    sum::{Sum, Sum0, for_sum_shapes},
};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::PartsError;
use sakuya_wire_v1::parameters::{KeyedParameter, ParameterList, ParametersOf, ParametersPart};
use sakuya_wire_v1::transport_parameters::{
    TransportParameterSpace, TransportParameterValueErrors,
};

/// Shifts an error slot index inside a trailing [`trait@Sum`] when a part prepends
/// one or two error variants.
pub trait SumErrorSlotShift: Sum {
    /// Shifts `I` across one prepended error variant.
    type ShiftOne<I: ShiftErrorWithinSegment + 'static>: ShiftErrorWithinSegment + 'static;
    /// Shifts `I` across two prepended error variants.
    type ShiftTwo<I: ShiftErrorWithinSegment + 'static>: ShiftErrorWithinSegment + 'static;
    /// Index of the second slot when prepending two error variants onto `Self`.
    type SecondSlotIndex: 'static;
}

/// Shifts a slot index by one position within a 7-variant sum segment.
pub trait ShiftErrorWithinSegment {
    /// The shifted index.
    type Shifted: ShiftErrorWithinSegment + 'static;
}

impl<I: 'static> ShiftErrorWithinSegment for Next<I> {
    type Shifted = Self;
}

macro_rules! shift_error_slot {
    ($($from:literal => $to:literal),+) => {
        $(impl ShiftErrorWithinSegment for In<$from> { type Shifted = In<$to>; })+
    };
}

shift_error_slot!(0 => 1, 1 => 2, 2 => 3, 3 => 4, 4 => 5, 5 => 6, 6 => 6);

macro_rules! impl_sum_error_slot_shift {
    (empty $sum:path) => {
        impl SumErrorSlotShift for $sum {
            type ShiftOne<I: ShiftErrorWithinSegment + 'static> = I;
            type ShiftTwo<I: ShiftErrorWithinSegment + 'static> = I;
            type SecondSlotIndex = In<1>;
        }
    };
    (segment $krate:tt::sum::Sum6; $rest:ident $tail:ident; $(($item:ident $value:ident $variant:ident))+) => {
        impl<$($item,)+ $rest: nitori_hetero::sum::FullSum> SumErrorSlotShift
            for $krate::sum::Sum6<$($item,)+ $rest>
        {
            type ShiftOne<I: ShiftErrorWithinSegment + 'static> =
                <I as ShiftErrorWithinSegment>::Shifted;
            type ShiftTwo<I: ShiftErrorWithinSegment + 'static> =
                Next<<I as ShiftErrorWithinSegment>::Shifted>;
            type SecondSlotIndex = Next<In<0>>;
        }
    };
    (segment $krate:tt::sum::Sum7; $rest:ident $tail:ident; $(($item:ident $value:ident $variant:ident))+) => {
        impl<$($item,)+ $rest: nitori_hetero::sum::FullSum> SumErrorSlotShift
            for $krate::sum::Sum7<$($item,)+ $rest>
        {
            type ShiftOne<I: ShiftErrorWithinSegment + 'static> = Next<I>;
            type ShiftTwo<I: ShiftErrorWithinSegment + 'static> = Next<I>;
            type SecondSlotIndex = In<1>;
        }
    };
    (segment $krate:tt::sum::$shape:ident; $rest:ident $tail:ident; $(($item:ident $value:ident $variant:ident))+) => {
        impl<$($item,)+ $rest: nitori_hetero::sum::FullSum> SumErrorSlotShift
            for $krate::sum::$shape<$($item,)+ $rest>
        {
            type ShiftOne<I: ShiftErrorWithinSegment + 'static> =
                <I as ShiftErrorWithinSegment>::Shifted;
            type ShiftTwo<I: ShiftErrorWithinSegment + 'static> =
                <<I as ShiftErrorWithinSegment>::Shifted as ShiftErrorWithinSegment>::Shifted;
            type SecondSlotIndex = In<1>;
        }
    };
}

for_sum_shapes!(impl_sum_error_slot_shift);

/// How a [`ConnectionErrorPart`] prepends its own error variant(s) to trailing
/// parts' errors.
pub trait ErrorPrependMode<Own> {
    /// The choice of slot for an invalid transport parameter value.
    type ValueError = Own;

    /// Inject the selected parameter error into the composed sum.
    fn inject_value<Rest: Sum>(error: Self::ValueError) -> Self::Prepend<Rest>;

    /// The sum obtained by prepending `Own` (and any part-owned additional
    /// variants) to `Rest`.
    type Prepend<Rest: Sum>: Sum;

    /// Shifts a trailing part's error index `I` in `Rest` into [`Self::Prepend<Rest>`].
    type ShiftIndex<Rest: SumErrorSlotShift, I: ShiftErrorWithinSegment + 'static>: ShiftErrorWithinSegment + 'static;

    /// Inject this part's primary error into [`Self::Prepend<Rest>`].
    fn inject_own<Rest: Sum>(own: Own) -> Self::Prepend<Rest>;

    /// Inject the errors of subsequent parts into [`Self::Prepend<Rest>`].
    fn inject_rest<Rest: Sum>(rest: Rest) -> Self::Prepend<Rest>;
}

/// Default single-variant error prepending: places the part's single
/// [`ConnectionErrorPart::ConnectionError`] at the head slot of the sum.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SingleConnectionError;

impl<Own> ErrorPrependMode<Own> for SingleConnectionError {
    type Prepend<Rest: Sum> = Rest::Prepended<Own>;
    type ShiftIndex<Rest: SumErrorSlotShift, I: ShiftErrorWithinSegment + 'static> =
        Rest::ShiftOne<I>;

    fn inject_value<Rest: Sum>(error: Own) -> Self::Prepend<Rest> {
        Rest::inject_head(error)
    }

    fn inject_own<Rest: Sum>(own: Own) -> Self::Prepend<Rest> {
        Rest::inject_head(own)
    }

    fn inject_rest<Rest: Sum>(rest: Rest) -> Self::Prepend<Rest> {
        rest.inject_tail()
    }
}

/// The error a part finds in a connection: the failures of its own frames,
/// components and calls.
///
/// It is implemented by the marker type of each part; `L` is the whole
/// list of parts of the composition, which the error may depend on, as
/// version 1's failure of a RESET_STREAM frame depends on how the
/// composition resets streams.
pub trait ConnectionErrorPart<L> {
    /// The error.
    type ConnectionError;

    /// How this part prepends its error variant(s) to subsequent parts' error
    /// sums. Defaults to [`SingleConnectionError`].
    type ErrorPrepend: ErrorPrependMode<Self::ConnectionError> = SingleConnectionError;
}

/// The sum obtained by prepending `P`'s errors in composition `L` to `Rest`.
pub type PrependPartError<P, L, Rest> =
    <<P as ConnectionErrorPart<L>>::ErrorPrepend as ErrorPrependMode<
        <P as ConnectionErrorPart<L>>::ConnectionError,
    >>::Prepend<Rest>;

/// The errors of a list of parts in the composition of the whole list
/// `Full`: the sum of the errors of the parts
/// ([`ConnectionErrorPart::ConnectionError`] for `Full`) in the order of
/// the parts.
///
/// It is implemented for canonical lists of parts.
pub trait ConnectionErrorsIn<Full> {
    /// The canonical sum.
    type ConnectionErrors: Sum;
}

type First<L> = <L as NonEmpty>::Head;
type Rest<L> = <L as NonEmpty>::Tail;

macro_rules! connection_errors {
    (empty $empty:path) => {
        impl<Full> ConnectionErrorsIn<Full> for $empty {
            type ConnectionErrors = Sum0;
        }
    };
    (segment $krate:ident::list::$shape:ident; $r:ident $tail:ident; $(($ty:ident $value:ident))+) => {
        impl<Full, $($ty,)+ $r: FullList> ConnectionErrorsIn<Full> for $krate::list::$shape<$($ty,)+ $r>
        where
            Self: NonEmpty<Head: ConnectionErrorPart<Full>, Tail: ConnectionErrorsIn<Full>>,
        {
            type ConnectionErrors = PrependPartError<
                First<Self>,
                Full,
                <Rest<Self> as ConnectionErrorsIn<Full>>::ConnectionErrors,
            >;
        }
    };
}

for_list_shapes!(connection_errors);

/// The errors of a composition's list of parts: the sum of the errors of
/// its parts ([`ConnectionErrorsIn`] of the list itself).
///
/// The errors depend on how the list resets streams, which it also has
/// ([`StreamResetsOf`]).
pub trait ConnectionErrorsOf: StreamResetsOf {
    /// The canonical sum.
    type ConnectionErrors: Sum;
}

impl<L: ConnectionErrorsIn<L> + StreamResetsOf> ConnectionErrorsOf for L {
    type ConnectionErrors = <L as ConnectionErrorsIn<L>>::ConnectionErrors;
}

/// The position of the second error slot prepended by a two-slot root part in
/// `L`'s [`ConnectionErrorsOf`].
///
/// Resolves to `Next<In<0>>` when the trailing parts' errors form a 6-variant
/// head segment (`6 + 7k` variants), and `In<1>` otherwise.
pub type SecondConnectionErrorIndex<L> = <<<L as NonEmpty>::Tail as ConnectionErrorsIn<L>>::ConnectionErrors as SumErrorSlotShift>::SecondSlotIndex;

/// The position of part `O`'s [`ConnectionErrorPart::ConnectionError`] in
/// [`ConnectionErrorsOf`] for a list of parts.
///
/// Differs from [`PartPosition`](crate::part::PartPosition) when an earlier
/// part prepends more than one error slot (for example [`ErrorPrependMode`]
/// implementations such as `TwoSlotErrorPrepend`).
pub trait ConnectionErrorPosition<O> {
    /// The index of `O`'s error in [`ConnectionErrorsOf`].
    type Index: 'static;
}

impl<L, O> ConnectionErrorPosition<O> for L
where
    L: ConnectionErrorPositionIn<O, L>,
{
    type Index = <L as ConnectionErrorPositionIn<O, L>>::Index;
}

/// The position of part `O`'s error in [`ConnectionErrorsIn<Full>`].
pub trait ConnectionErrorPositionIn<O, Full> {
    /// The index of `O`'s error in [`ConnectionErrorsIn<Full>`].
    type Index: ShiftErrorWithinSegment + 'static;
}

#[doc(hidden)]
pub trait MatchConnectionErrorPosition<Flag, Tail, Full, O> {
    type Index: ShiftErrorWithinSegment + 'static;
}

impl<H, Tail, Full, O> MatchConnectionErrorPosition<True, Tail, Full, O> for H {
    type Index = In<0>;
}

impl<H, Tail, Full, O> MatchConnectionErrorPosition<False, Tail, Full, O> for H
where
    H: ConnectionErrorPart<Full>,
    Tail: ConnectionErrorsIn<Full, ConnectionErrors: SumErrorSlotShift>
        + ConnectionErrorPositionIn<O, Full>,
{
    type Index = <H::ErrorPrepend as ErrorPrependMode<H::ConnectionError>>::ShiftIndex<
        <Tail as ConnectionErrorsIn<Full>>::ConnectionErrors,
        <Tail as ConnectionErrorPositionIn<O, Full>>::Index,
    >;
}

impl<L, O, Full> ConnectionErrorPositionIn<O, Full> for L
where
    O: Numbered,
    L: NonEmpty<Head: Numbered<Number: NumberEq<O::Number>>>,
    L::Head: MatchConnectionErrorPosition<
            <<L::Head as Numbered>::Number as NumberEq<O::Number>>::Out,
            L::Tail,
            Full,
            O,
        >,
{
    type Index = <L::Head as MatchConnectionErrorPosition<
        <<L::Head as Numbered>::Number as NumberEq<O::Number>>::Out,
        L::Tail,
        Full,
        O,
    >>::Index;
}

/// The error of a connection of the list of parts `L`.
pub type ConnectionErrorOf<L> = PartsError<<L as ConnectionErrorsOf>::ConnectionErrors>;

/// How a part's error holds a failure of the value of one of its own
/// transport parameters: `C` is the sum of the failures of reading the
/// values of the part's transport parameter types, in the order of its
/// list, and `L` the whole list of parts.
///
/// It is implemented by the marker type of each part that defines
/// transport parameters; every part has it for `Sum0`, the sum of a part
/// without them. Only a value that breaks a rule of its type goes to the
/// part that defines the type; a failure of the encoding as a whole, such
/// as a parameter that appears twice, is an error of version 1, which
/// reads the transport parameters.
pub trait TransportParameterValueErrorPart<C, L>: ConnectionErrorPart<L> {
    /// The error that the value of the parameter `id` breaking a rule of
    /// its type (`source`) is.
    fn value_error(
        id: VarInt,
        source: PartsError<C>,
    ) -> <Self::ErrorPrepend as ErrorPrependMode<Self::ConnectionError>>::ValueError;
}

impl<L, P: ConnectionErrorPart<L>> TransportParameterValueErrorPart<Sum0, L> for P {
    fn value_error(
        _: VarInt,
        source: PartsError<Sum0>,
    ) -> <P::ErrorPrepend as ErrorPrependMode<P::ConnectionError>>::ValueError {
        match source.0 {}
    }
}

/// The errors of a list of parts in the composition of the whole list
/// `Full` for a failure of the value of a transport parameter, each given
/// by the part whose type claims the parameter
/// ([`TransportParameterValueErrorPart`]).
///
/// It is implemented for canonical lists of parts.
pub trait TransportParameterValueErrorsIn<Full>:
    ConnectionErrorsIn<Full> + ParametersOf<TransportParameterSpace>
{
    /// The error that the value of the parameter `id` breaking a rule of
    /// its type is: `source` is a failure of the joined list of the
    /// transport parameter types of the parts, and the part whose types
    /// hold its position gives the error, at the part's position.
    fn value_error(
        id: VarInt,
        source: TransportParameterValueErrors<Self>,
    ) -> <Self as ConnectionErrorsIn<Full>>::ConnectionErrors;
}

type PartParameters<L> = <First<L> as ParametersPart<TransportParameterSpace>>::Parameters;
type RemainingConnectionErrors<Full, L> = <Rest<L> as ConnectionErrorsIn<Full>>::ConnectionErrors;

macro_rules! transport_parameter_value_errors {
    (empty $empty:path) => {
        impl<Full> TransportParameterValueErrorsIn<Full> for $empty {
            fn value_error(_: VarInt, source: Sum0) -> Sum0 {
                match source {}
            }
        }
    };
    (segment $krate:ident::list::$shape:ident; $r:ident $tail:ident; $(($ty:ident $value:ident))+) => {
        impl<Full, $($ty,)+ $r: FullList> TransportParameterValueErrorsIn<Full>
            for $krate::list::$shape<$($ty,)+ $r>
        where
            Self: NonEmpty<
                    Head: ParametersPart<TransportParameterSpace>,
                    Tail: TransportParameterValueErrorsIn<Full>,
                > + ParametersOf<TransportParameterSpace>,
            First<Self>: TransportParameterValueErrorPart<ValueErrorsOfPart<First<Self>>, Full>,
            PartParameters<Self>: ValueErrorsBefore<
                TransportParameterValueErrors<Rest<Self>>,
                Joined = TransportParameterValueErrors<Self>,
            >,
        {
            fn value_error(
                id: VarInt,
                source: TransportParameterValueErrors<Self>,
            ) -> Self::ConnectionErrors {
                match PartParameters::<Self>::split(source) {
                    Ok(own) => <<First<Self> as ConnectionErrorPart<Full>>::ErrorPrepend as ErrorPrependMode<_>>::inject_value::<RemainingConnectionErrors<Full, Self>>(
                        First::<Self>::value_error(id, PartsError(own)),
                    ),
                    Err(rest) => <<First<Self> as ConnectionErrorPart<Full>>::ErrorPrepend as ErrorPrependMode<_>>::inject_rest(
                        <Rest<Self> as TransportParameterValueErrorsIn<Full>>::value_error(
                            id, rest,
                        ),
                    ),
                }
            }
        }
    };
}

for_list_shapes!(transport_parameter_value_errors);

/// The errors of a composition's list of parts for a failure of the value
/// of a transport parameter ([`TransportParameterValueErrorsIn`] of the
/// list itself).
pub trait TransportParameterValueErrorsOf:
    ConnectionErrorsOf + ParametersOf<TransportParameterSpace>
{
    /// The error that the value of the parameter `id` breaking a rule of
    /// its type is, as [`TransportParameterValueErrorsIn::value_error`].
    fn value_error(
        id: VarInt,
        source: TransportParameterValueErrors<Self>,
    ) -> Self::ConnectionErrors;
}

impl<L> TransportParameterValueErrorsOf for L
where
    L: TransportParameterValueErrorsIn<L> + StreamResetsOf,
{
    fn value_error(
        id: VarInt,
        source: TransportParameterValueErrors<Self>,
    ) -> <L as ConnectionErrorsIn<L>>::ConnectionErrors {
        <L as TransportParameterValueErrorsIn<L>>::value_error(id, source)
    }
}

/// The sum of the failures of reading the values of the transport
/// parameter types of the part `P`.
type ValueErrorsOfPart<P> =
    <<P as ParametersPart<TransportParameterSpace>>::Parameters as ParameterList<
        TransportParameterSpace,
    >>::ValueErrors;

/// A list of transport parameter types whose failures come first in a sum
/// `Joined`, before the failures `Rest` of the types after it, as when the
/// lists of the parts are joined.
pub(crate) trait ValueErrorsBefore<Rest>: ParameterList<TransportParameterSpace> {
    /// The failures of this list, then `Rest`.
    type Joined: Sum;

    /// The failure of this list that `joined` is, or the failure of the
    /// types after it.
    fn split(joined: Self::Joined) -> Result<Self::ValueErrors, Rest>;
}

type FirstValueError<L> = <First<L> as KeyedParameter>::ValueError;
type RemainingValueErrors<L> = <Rest<L> as ParameterList<TransportParameterSpace>>::ValueErrors;
type RemainingJoined<L, S> = <Rest<L> as ValueErrorsBefore<S>>::Joined;

macro_rules! value_errors_before {
    (empty $empty:path) => {
        impl<S: Sum> ValueErrorsBefore<S> for $empty {
            type Joined = S;

            fn split(joined: S) -> Result<Sum0, S> {
                Err(joined)
            }
        }
    };
    (segment $krate:ident::list::$shape:ident; $r:ident $tail:ident; $(($ty:ident $value:ident))+) => {
        impl<S, $($ty,)+ $r: FullList> ValueErrorsBefore<S> for $krate::list::$shape<$($ty,)+ $r>
        where
            Self: NonEmpty<
                    Head: KeyedParameter<Space = TransportParameterSpace>,
                    Tail: ValueErrorsBefore<S>,
                >
                + ParameterList<
                    TransportParameterSpace,
                    ValueErrors = <RemainingValueErrors<Self> as Sum>::Prepended<FirstValueError<Self>>,
                >,
            RemainingValueErrors<Self>: Sum,
        {
            type Joined = <RemainingJoined<Self, S> as Sum>::Prepended<FirstValueError<Self>>;

            fn split(joined: Self::Joined) -> Result<Self::ValueErrors, S> {
                match RemainingJoined::<Self, S>::split_head(joined) {
                    Ok(error) => Ok(RemainingValueErrors::<Self>::inject_head(error)),
                    Err(rest) => Rest::<Self>::split(rest).map(Sum::inject_tail),
                }
            }
        }
    };
}

for_list_shapes!(value_errors_before);
