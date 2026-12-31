//! Named positions in sequential path loans.

// Item signatures cannot infer the index argument of NeedPos. Derive it
// from the same declaration as the branches, including segment boundaries.
// The marker list is used only for type-level lookup.
macro_rules! path_branches {
    ($branches:ident<$t:ident, $p:ident>, $names:ident $(=> $labels:ident)? {
        $($name:ident: $need:ty),+ $(,)?
    }) => {
        pub(super) type $branches<$t, $p> = nitori_driver::nitori_hetero::List![$($need),+];

        pub(super) mod $names {
            $(#[derive(nitori_driver::id::Numbered)]
            pub struct $name;)+

            pub type Names = nitori_driver::nitori_hetero::List![$($name),+];
            $crate::branches::path_branches!(@labels [$($labels)?] [$($name),+]);
            pub type Index<N> = <Names as sakuya_connection::part::PartPosition<N>>::Index;
        }
    };
    (@labels [] $names:tt) => {};
    (@labels [$labels:ident] [$($name:ident),+]) => {
        pub type $labels = nitori_driver::nitori_hetero::List![$(nitori_driver::need::Ref<$name>),+];
    };
}

pub(crate) use path_branches;

#[cfg(test)]
mod tests {
    use core::marker::PhantomData;

    use nitori_driver::{
        need::{EmptyPos, NeedPos, Pos, Ref, subset_pos},
        nitori_hetero::List,
    };

    path_branches! {
        Needs<T, P>, branch {
            First: Ref<T>,
            Byte: Ref<u8>,
            Short: Ref<u16>,
            Word: Ref<u32>,
            Long: Ref<u64>,
            Signed: Ref<i8>,
            Flag: Ref<bool>,
            Last: Ref<P>,
        }
    }

    struct Start;
    impl Pos for Start {}
    struct End;
    impl Pos for End {}

    #[test]
    fn named_and_inferred_positions_agree_across_segments() {
        type Inputs = Needs<char, i32>;
        type Positions = List![
            Start, EmptyPos, EmptyPos, EmptyPos, EmptyPos, EmptyPos, EmptyPos, End
        ];
        type First = NeedPos<Positions, Inputs, Ref<char>, branch::Index<branch::First>>;
        type Last = NeedPos<Positions, Inputs, Ref<i32>, branch::Index<branch::Last>>;
        let _: PhantomData<List![Last, First]> =
            PhantomData::<subset_pos!(Positions, Inputs; Ref<i32>, Ref<char>)>;
        let _: PhantomData<List![End, Start]> = PhantomData::<List![Last, First]>;
    }
}
