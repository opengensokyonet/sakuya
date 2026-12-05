//! Feedback from frames written into a packet.
//!
//! Each written frame leaves a summary in the send journal. The composition
//! combines its parts' summaries in protocol order ([`FeedbackSummaryOf`]).
//! [`InjectSummary`] places a frame's summary at its position in that sum.
//!
//! When a packet is acknowledged, the frame sources receive their summaries
//! by value. When a packet is declared lost, the sources borrow their
//! summaries, which the journal keeps for a possible late acknowledgment.
mod driver;
mod protocol_feedback;
pub use driver::{FeedbackRun, FeedbackRunOf, FrameFeedback, SummaryFeedback};

use sakuya_wire::parts::{List0, Sum0};

use crate::{clock::InstantOf, send_strategy::NestedAlternative};

/// The summaries of a list of parts: the sum of the summaries of the
/// frame sources each part lists, in the order of the parts.
///
pub trait FeedbackSummariesOf {
    /// The segmented sum of the parts' summaries.
    type FeedbackSummaries<I>: FeedbackRun;
}

impl FeedbackSummariesOf for List0 {
    type FeedbackSummaries<I> = Sum0;
}

/// The summary of one frame of a connection of the choices `T` and the
/// list of parts `L`.
pub type FeedbackSummaryOf<T, L> = <L as FeedbackSummariesOf>::FeedbackSummaries<InstantOf<T>>;

/// Putting a summary `S` into a sum of the parts' summaries `Self`: into
/// its part's sum, then at its place in that sum. The compiler infers
/// the pair of positions.
pub trait InjectSummary<S, Idx> {
    /// The sum holding `summary`.
    fn inject_summary(summary: S) -> Self;
}

impl<S, C, Outer, Inner> InjectSummary<S, (Outer, Inner)> for C
where
    C: NestedAlternative<S, Outer, Inner>,
{
    fn inject_summary(summary: S) -> Self {
        C::inject_nested(summary)
    }
}

#[cfg(test)]
mod tests {
    use nitori_hetero::sum::{Sum1, Sum2, Sum3};

    use super::InjectSummary;

    #[derive(Debug, PartialEq)]
    struct First;
    #[derive(Debug, PartialEq)]
    struct Second;
    #[derive(Debug, PartialEq)]
    struct Third;

    /// Three parts: the first has two summaries, the second none, the third
    /// one.
    type Sum = nitori_hetero::Sum![
        nitori_hetero::Sum![First, Second],
        nitori_hetero::Sum![],
        nitori_hetero::Sum![Third]
    ];

    #[test]
    fn a_summary_goes_into_its_part_past_an_empty_part() {
        let sum = Sum::inject_summary(Third);
        assert!(matches!(sum, Sum3::V2(Sum1::V0(Third))));
    }

    #[test]
    fn a_summary_goes_into_its_place_in_the_first_part() {
        let sum = Sum::inject_summary(Second);
        assert!(matches!(sum, Sum3::V0(Sum2::V1(Second))));
    }
}
