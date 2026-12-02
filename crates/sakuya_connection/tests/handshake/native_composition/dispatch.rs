//! Dispatches v1 and preserves empty branches for the watch protocol.

macro_rules! bind_protocol_dispatch {
    ($driver:ty, $choices:ty, $protocol:ty; $($empty:ty),*) => {
        crate::native_composition::bind_feedback_dispatch!(
            $driver, $choices, $protocol;
            $(crate::native_composition::dispatch::empty_feedback!($empty)),*
        );
        crate::native_composition::bind_frame_dispatch!($driver, $choices, $protocol; $($empty),*);
    };
}

macro_rules! bind_frame_dispatch {
    ($q:ty, $choices:ty, $parts:ty; $($extra:ty),*) => {
        sakuya_connection::__v1_bind_receive_frames!($q, $choices, $parts; empty [$($extra),*]);
    };
}

macro_rules! bind_feedback_dispatch {
    ($q:ty, $choices:ty, $parts:ty; $($extra:ty),*) => {
        sakuya_connection::__v1_bind_single_feedback_dispatch!($q, $choices, $parts; extra [$($extra),*]);
    };
}

// Unlike a frame branch, a feedback branch wraps the empty protocol sum.
#[allow(
    dead_code,
    reason = "some handshake test targets use only the v1 protocol"
)]
pub(crate) struct EmptyFeedback<P>(core::marker::PhantomData<fn() -> P>);

impl<P> nitori_driver::capability::BranchOwner for EmptyFeedback<P> {
    type Part = P;
}

impl<P, Loan, Arg>
    nitori_driver::capability::DispatchBranch<
        Loan,
        sakuya_connection::feedback::SummaryFeedback<'_, nitori_hetero::sum::Sum0>,
        Arg,
        (),
    > for EmptyFeedback<P>
{
    fn run(
        _: &mut Loan,
        item: sakuya_connection::feedback::SummaryFeedback<'_, nitori_hetero::sum::Sum0>,
        _: Arg,
    ) {
        use sakuya_connection::feedback::SummaryFeedback;

        match item {
            SummaryFeedback::Delivered(empty) => match empty {},
            SummaryFeedback::Lost(empty) => match *empty {},
        }
    }
}

#[allow(
    unused_macros,
    reason = "some handshake test targets use only the v1 protocol"
)]
macro_rules! empty_feedback {
    ($empty:ty) => {
        crate::native_composition::dispatch::EmptyFeedback<$empty>
    };
}

pub(crate) use bind_feedback_dispatch;
pub(crate) use bind_frame_dispatch;
pub(crate) use bind_protocol_dispatch;
#[allow(
    unused_imports,
    reason = "some handshake test targets use only the v1 protocol"
)]
pub(crate) use empty_feedback;
