//! Give the disposition of a frame back to the part that wrote it.

use frunk_core::{
    coproduct::{CNil, Coproduct},
    hlist::{HCons, HNil},
};
use nitori_driver::capability::{DispatchRun, DispatchSum};

/// The driver contribution family for returning frame summaries.
#[derive(nitori_driver::id::Numbered)]
pub struct FrameFeedback;

/// What the sender learned about a frame written into a packet.
pub enum SummaryFeedback<'a, S> {
    /// The packet was acknowledged. The frame's summary is consumed.
    Delivered(S),
    /// The packet was declared lost. Its summary stays for a late ACK.
    Lost(&'a S),
}

impl<A, O> DispatchSum<FrameFeedback, SummaryFeedback<'_, CNil>, A, O> for HNil {
    fn dispatch_sum(&mut self, feedback: SummaryFeedback<'_, CNil>, _: A) -> O {
        impossible(feedback)
    }
}

impl<A, O> DispatchRun<FrameFeedback, SummaryFeedback<'_, CNil>, A, O> for () {
    fn dispatch_run(&mut self, feedback: SummaryFeedback<'_, CNil>, _: A) -> O {
        impossible(feedback)
    }
}

fn impossible<O>(feedback: SummaryFeedback<'_, CNil>) -> O {
    match feedback {
        SummaryFeedback::Delivered(summary) => match summary {},
        SummaryFeedback::Lost(summary) => match *summary {},
    }
}

impl<'a, H, T, Sh, St, A, O>
    DispatchSum<FrameFeedback, SummaryFeedback<'a, Coproduct<Sh, St>>, A, O> for HCons<H, T>
where
    H: DispatchRun<FrameFeedback, SummaryFeedback<'a, Sh>, A, O>,
    T: DispatchSum<FrameFeedback, SummaryFeedback<'a, St>, A, O>,
{
    fn dispatch_sum(&mut self, feedback: SummaryFeedback<'a, Coproduct<Sh, St>>, arg: A) -> O {
        use Coproduct::{Inl, Inr};
        use SummaryFeedback::{Delivered, Lost};

        match feedback {
            Delivered(Inl(head)) => self.head.dispatch_run(Delivered(head), arg),
            Delivered(Inr(tail)) => self.tail.dispatch_sum(Delivered(tail), arg),
            Lost(Inl(head)) => self.head.dispatch_run(Lost(head), arg),
            Lost(Inr(tail)) => self.tail.dispatch_sum(Lost(tail), arg),
        }
    }
}

#[cfg(test)]
mod tests {
    use frunk_core::{Coprod, hlist};

    use super::*;

    #[derive(Default)]
    struct Recorder {
        losses: usize,
        acknowledged: Option<String>,
    }

    impl DispatchRun<FrameFeedback, SummaryFeedback<'_, String>, (), ()> for Recorder {
        fn dispatch_run(&mut self, feedback: SummaryFeedback<'_, String>, _: ()) {
            match feedback {
                SummaryFeedback::Delivered(summary) => self.acknowledged = Some(summary),
                SummaryFeedback::Lost(summary) => {
                    assert_eq!(summary, "recorded frame");
                    self.losses += 1;
                }
            }
        }
    }

    #[test]
    fn a_loss_leaves_the_summary_for_late_delivery_to_the_same_part() {
        let mut parts = hlist![Recorder::default(), (), Recorder::default()];
        let summary: Coprod![String, CNil, String] =
            Coproduct::Inr(Coproduct::Inr(Coproduct::Inl("recorded frame".into())));
        parts.dispatch_sum(SummaryFeedback::Lost(&summary), ());
        parts.dispatch_sum(SummaryFeedback::Delivered(summary), ());

        assert_eq!(parts.head.losses, 0);
        assert_eq!(parts.head.acknowledged, None);
        assert_eq!(parts.tail.tail.head.losses, 1);
        assert_eq!(
            parts.tail.tail.head.acknowledged.as_deref(),
            Some("recorded frame")
        );
    }
}
