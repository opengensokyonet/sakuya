//! Canonical lists of parameter types, slots and read errors.
use super::{
    DuplicateError, InvalidParametersError, KeyedParameter, NotAdmittedSnafu, ParameterIds,
    ParameterList, ParameterSpace, ParametersOf, ParametersPart, ReservedIds, ValueLengthError,
    ValueSource, codec::ReadParametersError, codec::read_parameters_error::InvalidValueSnafu,
    item_head, item_len,
};
use bytes::{Buf, BufMut};
use nitori_hetero::list::{
    Concat, FullList, List, List0, List1, List2, List3, List4, List5, List6, List7, NonEmpty,
};
use nitori_hetero::sum::{FullSum, Sum0, Sum1, Sum2, Sum3, Sum4, Sum5, Sum6, Sum7};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::PartsError;
use snafu::{IntoError, ResultExt};

impl<S: ParameterSpace> ParameterList<S> for List0 {
    type Slots = List0;
    type ValueErrors = Sum0;

    const IDS: &'static ParameterIds = &ParameterIds::EMPTY;

    const DISTINCT_AND_UNRESERVED: bool = true;

    fn empty() -> List0 {
        List0
    }

    fn read_into<D: Buf>(
        _slots: &mut List0,
        _id: VarInt,
        value: D,
        _context: S::Context,
    ) -> Result<Option<D>, ReadParametersError<S::AdmitError, Sum0>> {
        Ok(Some(value))
    }

    fn validate(
        _slots: &List0,
        _context: S::Context,
    ) -> Result<(), InvalidParametersError<S::AdmitError>> {
        Ok(())
    }

    fn retain<K: FnMut(&S::Attributes) -> bool>(_slots: &mut List0, _keep: &mut K) {}

    fn encoded_len(_slots: &List0) -> usize {
        0
    }

    fn write<B: BufMut>(_slots: &List0, _dst: &mut B) {}
}

impl<S: ParameterSpace> ParametersOf<S> for List0 {
    type Parameters = List0;
}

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
    ($list:ident, $sum:ident; $(($P:ident $slot:ident $variant:ident))+) => {
        impl<S, $($P,)+ R> ParameterList<S> for $list<$($P,)+ R>
        where
            S: ParameterSpace,
            $($P: KeyedParameter<Space = S>,)+
            R: FullList + ParameterList<S, Slots: FullList, ValueErrors: FullSum>,
        {
            type Slots = $list<$(Option<$P>,)+ R::Slots>;
            type ValueErrors = $sum<$($P::ValueError,)+ R::ValueErrors>;

            const IDS: &'static ParameterIds = parameter_ids!(R::IDS; $($P::ID,)+);

            const DISTINCT_AND_UNRESERVED: bool = R::DISTINCT_AND_UNRESERVED
                && segment_ids_are_distinct_and_unreserved(
                    <Self as ParameterList<S>>::IDS,
                    Self::LEN - R::LEN,
                    &S::RESERVED,
                );

            fn empty() -> Self::Slots {
                $list($(None::<$P>,)+ R::empty())
            }

            fn read_into<Input: Buf>(
                slots: &mut Self::Slots,
                id: VarInt,
                value: Input,
                context: S::Context,
            ) -> Result<Option<Input>, ReadParametersError<S::AdmitError, Self::ValueErrors>> {
                let $list($($slot,)+ tail) = slots;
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
                                InvalidValueSnafu { id }.into_error(PartsError($sum::$variant(error)))
                            })?;
                        *$slot = Some(parameter);
                        return Ok(None);
                    }
                )+
                R::read_into(tail, id, value, context)
                    .map_err(|error| error.map_value_errors($sum::Next))
            }

            fn validate(
                slots: &Self::Slots,
                context: S::Context,
            ) -> Result<(), InvalidParametersError<S::AdmitError>> {
                let $list($($slot,)+ tail) = slots;
                $(
                    if let Some(parameter) = $slot {
                        S::admit($P::ID, &$P::ATTRIBUTES, context)
                            .context(NotAdmittedSnafu { id: $P::ID })?;
                        ValueLengthError::check($P::ID, parameter.value_len())?;
                    }
                )+
                R::validate(tail, context)
            }

            fn retain<K: FnMut(&S::Attributes) -> bool>(slots: &mut Self::Slots, keep: &mut K) {
                let $list($($slot,)+ tail) = slots;
                $(
                    if !keep(&$P::ATTRIBUTES) {
                        *$slot = None;
                    }
                )+
                R::retain(tail, keep);
            }

            fn encoded_len(slots: &Self::Slots) -> usize {
                let $list($($slot,)+ tail) = slots;
                let len = 0usize;
                $(let len = len.saturating_add(parameter_len::<$P>($slot));)+
                len.saturating_add(R::encoded_len(tail))
            }

            fn write<Output: BufMut>(slots: &Self::Slots, dst: &mut Output) {
                let $list($($slot,)+ tail) = slots;
                $(write_slot::<$P, _>($slot, dst);)+
                R::write(tail, dst);
            }
        }

        impl<S, $($P,)+ R> ParametersOf<S> for $list<$($P,)+ R>
        where
            S: ParameterSpace,
            R: FullList,
            Self: NonEmpty<Tail: ParametersOf<S, Parameters: List>>,
            <Self as NonEmpty>::Head: ParametersPart<S>,
            FirstParameters<S, Self>: Concat<RemainingParameters<S, Self>, Output: ParameterList<S>>,
        {
            type Parameters = <FirstParameters<S, Self> as Concat<RemainingParameters<S, Self>>>::Output;
        }
    };
}

parameter_segment!(List1, Sum1; (A a V0));
parameter_segment!(List2, Sum2; (A a V0) (B b V1));
parameter_segment!(List3, Sum3; (A a V0) (B b V1) (C c V2));
parameter_segment!(List4, Sum4; (A a V0) (B b V1) (C c V2) (D d V3));
parameter_segment!(List5, Sum5; (A a V0) (B b V1) (C c V2) (D d V3) (E e V4));
parameter_segment!(List6, Sum6; (A a V0) (B b V1) (C c V2) (D d V3) (E e V4) (F f V5));
parameter_segment!(List7, Sum7; (A a V0) (B b V1) (C c V2) (D d V3) (E e V4) (F f V5) (G g V6));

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
