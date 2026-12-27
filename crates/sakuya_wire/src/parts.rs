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

pub use nitori_hetero::{
    ErrorSum, PartsError, for_list_sum_shapes,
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
