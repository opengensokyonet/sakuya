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
use nitori_hetero::{
    list::{FullList, NonEmpty, for_list_shapes},
    sum::{Sum, Sum0},
};
use sakuya_stream_sets::resets::StreamResetsOf;
use sakuya_var_int::VarInt;
use sakuya_wire::parts::PartsError;
use sakuya_wire_v1::parameters::{KeyedParameter, ParameterList, ParametersOf, ParametersPart};
use sakuya_wire_v1::transport_parameters::{
    TransportParameterSpace, TransportParameterValueErrors,
};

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
}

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
            type ConnectionErrors =
                <<Rest<Self> as ConnectionErrorsIn<Full>>::ConnectionErrors as Sum>::Prepended<
                    <First<Self> as ConnectionErrorPart<Full>>::ConnectionError,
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
    fn value_error(id: VarInt, source: PartsError<C>) -> Self::ConnectionError;
}

impl<L, P: ConnectionErrorPart<L>> TransportParameterValueErrorPart<Sum0, L> for P {
    fn value_error(_: VarInt, source: PartsError<Sum0>) -> P::ConnectionError {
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
                    Ok(own) => RemainingConnectionErrors::<Full, Self>::inject_head(
                        First::<Self>::value_error(id, PartsError(own)),
                    ),
                    Err(rest) => <Rest<Self> as TransportParameterValueErrorsIn<Full>>::value_error(
                        id, rest,
                    ).inject_tail(),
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
