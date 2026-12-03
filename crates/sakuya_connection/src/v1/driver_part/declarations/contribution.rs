//! Keep the position inferred at a contribution boundary.

use core::marker::PhantomData;

use nitori_driver::{
    capability::{Capability, Contribute, DispatchRun, EachRun},
    need::{Need, Pos, View},
};

/// Borrow one contribution while keeping the position of its needs.
#[doc(hidden)]
pub struct Contributed<N>(PhantomData<fn() -> N>);

#[nitori_driver::export_needs(export)]
impl<N: Need> Capability for Contributed<N> {
    type Needs = N;
    type Object<'a, I: Pos> = ContributedLoan<'a, N, I>;

    fn assemble<'a, I: Pos>(view: View<'a, N, I>) -> Self::Object<'a, I> {
        ContributedLoan(view)
    }
}

/// The borrowed contribution, together with its inferred position.
#[doc(hidden)]
pub struct ContributedLoan<'a, N: Need, I: Pos>(View<'a, N, I>);

impl<N: Need, I: Pos> ContributedLoan<'_, N, I> {
    /// Collect this part's contents at the position of its loan.
    pub fn each<F, C, Arg>(self, arg: &mut Arg)
    where
        C: EachRun<F, Arg> + Contribute<F, Needs = N>,
    {
        C::each_run::<I>(self.0, arg);
    }

    /// Run the contribution at the position with which it was borrowed.
    pub fn dispatch<F, C, Item, Arg, R>(self, item: Item, arg: Arg) -> R
    where
        C: Contribute<F, Needs = N> + DispatchRun<F, Item, Arg, R>,
    {
        C::dispatch_run::<I>(self.0, item, arg)
    }
}
