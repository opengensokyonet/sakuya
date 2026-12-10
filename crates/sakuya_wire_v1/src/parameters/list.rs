//! Canonical lists of parameter types, slots and read errors.
use super::{
    DuplicateError, InvalidParametersError, KeyedParameter, NotAdmittedSnafu, ParameterIds,
    ParameterList, ParameterSpace, ParametersOf, ParametersPart, ReservedIds, ValueLengthError,
    ValueSource, codec::ReadParametersError, codec::read_parameters_error::InvalidValueSnafu,
    item_head, item_len,
};
use bytes::{Buf, BufMut};
use nitori_hetero::{
    for_list_sum_shapes,
    list::{Concat, FullList, List, NonEmpty},
    sum::FullSum,
};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::PartsError;
use snafu::{IntoError, ResultExt};

macro_rules! parameter_ids {
    ($tail:expr;) => { $tail };
    ($tail:expr; $first:expr, $($rest:expr,)*) => {
        const { &ParameterIds::with($first, parameter_ids!($tail; $($rest,)*)) }
    };
}

// The tail checks its own IDs. Here each ID in the first segment is checked
// against both the remaining IDs of that segment and all IDs of the tail.
const fn segment_ids_are_distinct_and_unreserved(
    mut ids: &ParameterIds,
    mut count: usize,
    reserved: &ReservedIds,
) -> bool {
    while count > 0
        && let Some((id, rest)) = ids.0
    {
        if rest.contains(id) || reserved.contains(id) {
            return false;
        }
        count -= 1;
        ids = rest;
    }
    true
}

// The slot and error projections keep the widths of the parameter list.
// Each operation visits the slots of a segment in order before its tail.
macro_rules! parameter_segment {
    (empty $empty_list:path, $empty_sum:path) => {
        impl<S: ParameterSpace> ParameterList<S> for $empty_list {
            type Slots = $empty_list;
            type ValueErrors = $empty_sum;

            const IDS: &'static ParameterIds = &ParameterIds::EMPTY;

            const DISTINCT_AND_UNRESERVED: bool = true;

            fn empty() -> $empty_list {
                $empty_list
            }

            fn read_into<D: Buf>(
                _slots: &mut $empty_list,
                _id: VarInt,
                value: D,
                _context: S::Context,
            ) -> Result<Option<D>, ReadParametersError<S::AdmitError, $empty_sum>> {
                Ok(Some(value))
            }

            fn validate(
                _slots: &$empty_list,
                _context: S::Context,
            ) -> Result<(), InvalidParametersError<S::AdmitError>> {
                Ok(())
            }

            fn retain<K: FnMut(&S::Attributes) -> bool>(_slots: &mut $empty_list, _keep: &mut K) {}

            fn encoded_len(_slots: &$empty_list) -> usize {
                0
            }

            fn write<B: BufMut>(_slots: &$empty_list, _dst: &mut B) {}
        }

        impl<S: ParameterSpace> ParametersOf<S> for $empty_list {
            type Parameters = $empty_list;
        }
    };
    (segment $klist:ident::list::$list:ident, $ksum:ident::sum::$sum:ident;
        $r:ident $tail:ident, $s:ident $next:ident;
        $(($P:ident $st:ident $slot:ident $variant:ident $idx:literal))+
    ) => {
        impl<S, $($P,)+ $r> ParameterList<S> for $klist::list::$list<$($P,)+ $r>
        where
            S: ParameterSpace,
            $($P: KeyedParameter<Space = S>,)+
            $r: FullList + ParameterList<S, Slots: FullList, ValueErrors: FullSum>,
        {
            type Slots = $klist::list::$list<$(Option<$P>,)+ $r::Slots>;
            type ValueErrors = $ksum::sum::$sum<$($P::ValueError,)+ $r::ValueErrors>;

            const IDS: &'static ParameterIds = parameter_ids!($r::IDS; $($P::ID,)+);

            const DISTINCT_AND_UNRESERVED: bool = $r::DISTINCT_AND_UNRESERVED
                && segment_ids_are_distinct_and_unreserved(
                    <Self as ParameterList<S>>::IDS,
                    Self::LEN - $r::LEN,
                    &S::RESERVED,
                );

            fn empty() -> Self::Slots {
                $klist::list::$list($(None::<$P>,)+ $r::empty())
            }

            fn read_into<Input: Buf>(
                slots: &mut Self::Slots,
                id: VarInt,
                value: Input,
                context: S::Context,
            ) -> Result<Option<Input>, ReadParametersError<S::AdmitError, Self::ValueErrors>> {
                let $klist::list::$list($($slot,)+ $tail) = slots;
                $(
                    if id == $P::ID {
                        if $slot.is_some() {
                            return Err(DuplicateError { id }.into());
                        }
                        S::admit(id, &$P::ATTRIBUTES, context).context(NotAdmittedSnafu { id })?;
                        let mut source = ValueSource::new(value);
                        let parameter = $P::read_value(&mut source)
                            .and_then(|parameter| {
                                source.finish()?;
                                Ok(parameter)
                            })
                            .map_err(|error| {
                                InvalidValueSnafu { id }
                                    .into_error(PartsError($ksum::sum::$sum::$variant(error)))
                            })?;
                        *$slot = Some(parameter);
                        return Ok(None);
                    }
                )+
                $r::read_into($tail, id, value, context)
                    .map_err(|error| error.map_value_errors($ksum::sum::$sum::$next))
            }

            fn validate(
                slots: &Self::Slots,
                context: S::Context,
            ) -> Result<(), InvalidParametersError<S::AdmitError>> {
                let $klist::list::$list($($slot,)+ $tail) = slots;
                $(
                    if let Some(parameter) = $slot {
                        S::admit($P::ID, &$P::ATTRIBUTES, context)
                            .context(NotAdmittedSnafu { id: $P::ID })?;
                        ValueLengthError::check($P::ID, parameter.value_len())?;
                    }
                )+
                $r::validate($tail, context)
            }

            fn retain<K: FnMut(&S::Attributes) -> bool>(slots: &mut Self::Slots, keep: &mut K) {
                let $klist::list::$list($($slot,)+ $tail) = slots;
                $(
                    if !keep(&$P::ATTRIBUTES) {
                        *$slot = None;
                    }
                )+
                $r::retain($tail, keep);
            }

            fn encoded_len(slots: &Self::Slots) -> usize {
                let $klist::list::$list($($slot,)+ $tail) = slots;
                let len = 0usize;
                $(let len = len.saturating_add(parameter_len::<$P>($slot));)+
                len.saturating_add($r::encoded_len($tail))
            }

            fn write<Output: BufMut>(slots: &Self::Slots, dst: &mut Output) {
                let $klist::list::$list($($slot,)+ $tail) = slots;
                $(write_slot::<$P, _>($slot, dst);)+
                $r::write($tail, dst);
            }
        }

        impl<S, $($P,)+ $r> ParametersOf<S> for $klist::list::$list<$($P,)+ $r>
        where
            S: ParameterSpace,
            $r: FullList,
            Self: NonEmpty<Tail: ParametersOf<S, Parameters: List>>,
            <Self as NonEmpty>::Head: ParametersPart<S>,
            FirstParameters<S, Self>: Concat<RemainingParameters<S, Self>, Output: ParameterList<S>>,
        {
            type Parameters = <FirstParameters<S, Self> as Concat<RemainingParameters<S, Self>>>::Output;
        }
    };
}

for_list_sum_shapes!(parameter_segment);

type FirstParameters<S, L> = <<L as NonEmpty>::Head as ParametersPart<S>>::Parameters;
type RemainingParameters<S, L> = <<L as NonEmpty>::Tail as ParametersOf<S>>::Parameters;

fn parameter_len<P: KeyedParameter>(slot: &Option<P>) -> usize {
    slot.as_ref()
        .map_or(0, |parameter| item_len(P::ID, parameter.value_len()))
}

fn write_slot<P: KeyedParameter, B: BufMut>(slot: &Option<P>, dst: &mut B) {
    if let Some(parameter) = slot {
        dst.put_slice(item_head(P::ID, parameter.value_len()).as_slice());
        parameter.write_value(dst);
    }
}
