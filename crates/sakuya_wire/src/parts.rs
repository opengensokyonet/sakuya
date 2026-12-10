//! Compositions of parts, and the sums of what each part gives.
//!
//! A composition is a list of parts, such as
//! `List![v1::Part, datagram::Part]`. What the parts give one each, such as
//! the frame, the kind or the failure of reading a frame, is a sum with one
//! alternative per part in list order. [`List!`] and [`Sum!`] write these
//! types. [`get`] and [`uninject`] select an alternative by type, and
//! [`Sum1::extract`] takes the sole alternative out of a one-part sum.
//! For a list of values, such as the slots of a parameter set, [`Lookup`]
//! borrows one element by type and [`Sculpt`] takes several at once.
//!
//! [`PartsError`] wraps the sum of the failures of the parts, so that it is
//! one error that shows and chains as the failure of the part it holds.
use core::{
    error::Error,
    fmt::{self, Debug, Display},
};

pub use nitori_hetero::{
    for_list_sum_shapes,
    list::{
        FullList, List, List0, List1, List2, List3, List4, List5, List6, List7, Lookup, Sculpt,
        Selection, ToMut, ToRef, for_list_shapes, list, list_pat,
    },
    position::{In, Next},
    sum::{
        Alternative, FullSum, Sum, Sum0, Sum1, Sum2, Sum3, Sum4, Sum5, Sum6, Sum7, Uninject,
        for_sum_shapes, get, inject, take, uninject,
    },
};

/// A sum of the failures of the parts of a composition, wrapped to be one
/// error.
///
/// It shows as the failure it holds, and its source is that failure's
/// source. `C` is a sum of errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PartsError<C>(pub C);

/// A sum of errors.
///
/// It lets [`PartsError`] reach the error the sum holds.
pub trait ErrorSum {
    /// The error this sum holds.
    fn as_error(&self) -> &(dyn Error + 'static);
}

macro_rules! impl_error_sum {
    (empty $sum:path) => {
        impl ErrorSum for $sum {
            fn as_error(&self) -> &(dyn Error + 'static) {
                match *self {}
            }
        }
    };
    (segment $root:tt::sum::$segment:ident; $rest:ident $tail:ident; $(($item:ident $value:ident $variant:ident))+) => {
        impl<$($item: Error + 'static,)+ $rest: FullSum + ErrorSum>
            ErrorSum for $root::sum::$segment<$($item,)+ $rest>
        {
            fn as_error(&self) -> &(dyn Error + 'static) {
                match self {
                    $(Self::$variant($value) => $value,)+
                    Self::$tail(rest) => rest.as_error(),
                }
            }
        }
    };
}

for_sum_shapes!(impl_error_sum);

impl<C: ErrorSum> Display for PartsError<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Display::fmt(self.0.as_error(), f)
    }
}

impl<C: ErrorSum + Debug> Error for PartsError<C> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.0.as_error().source()
    }
}
