//! Give the disposition of a frame back to the part that wrote it.

use frunk_core::coproduct::{CNil, Coproduct};
use nitori_driver::{capability::DispatchRun, need::Pos};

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

/// Put the delivery or loss inside the corresponding part's alternative.
pub trait FeedbackRun: Sized {
    /// The sum of the parts' feedback.
    type Run<'a>
    where
        Self: 'a;

    /// Keep the part's position and whether its summary is owned or borrowed.
    fn feedback_run(feedback: SummaryFeedback<'_, Self>) -> Self::Run<'_>;
}

/// The per-part alternatives for dispatching feedback of a summary `S`.
pub type FeedbackRunOf<'a, S> = <S as FeedbackRun>::Run<'a>;

impl<'a, S: FeedbackRun> SummaryFeedback<'a, S> {
    /// Route this feedback to its part's alternative.
    pub fn into_run(self) -> FeedbackRunOf<'a, S> {
        S::feedback_run(self)
    }
}

impl FeedbackRun for CNil {
    type Run<'a> = CNil;

    fn feedback_run(feedback: SummaryFeedback<'_, Self>) -> CNil {
        impossible(feedback)
    }
}

fn impossible<O>(feedback: SummaryFeedback<'_, CNil>) -> O {
    match feedback {
        SummaryFeedback::Delivered(summary) => match summary {},
        SummaryFeedback::Lost(summary) => match *summary {},
    }
}

impl<H, T: FeedbackRun> FeedbackRun for Coproduct<H, T> {
    type Run<'a>
        = Coproduct<SummaryFeedback<'a, H>, T::Run<'a>>
    where
        Self: 'a;

    fn feedback_run(feedback: SummaryFeedback<'_, Self>) -> Self::Run<'_> {
        use Coproduct::{Inl, Inr};
        use SummaryFeedback::{Delivered, Lost};

        match feedback {
            Delivered(Inl(head)) => Inl(Delivered(head)),
            Delivered(Inr(tail)) => Inr(T::feedback_run(Delivered(tail))),
            Lost(Inl(head)) => Inl(Lost(head)),
            Lost(Inr(tail)) => Inr(T::feedback_run(Lost(tail))),
        }
    }
}

impl<A, O> DispatchRun<FrameFeedback, SummaryFeedback<'_, CNil>, A, O> for () {
    fn dispatch_run<P: Pos>(
        _: frunk_core::hlist::HNil,
        feedback: SummaryFeedback<'_, CNil>,
        _: A,
    ) -> O {
        impossible(feedback)
    }
}

#[cfg(test)]
mod tests {
    use core::{
        future::{Pending, pending},
        time::Duration,
    };

    use frunk_core::{Coprod, HList, hlist};
    use nitori_clock::MonotonicClock;
    use nitori_driver::{
        capability::{Contribute, Contributed, PartContribution},
        component::{ArgsOf, Build, Component, Part, PartList},
        composition,
        driver::Driver,
        id::Numbered,
        need::{Mut, Ref, View},
        structure::{KeyAddress, NodeKind, Share},
    };

    use super::*;

    #[derive(Clone)]
    struct Clock;

    impl MonotonicClock for Clock {
        type Instant = Duration;
        type Sleep = Pending<()>;

        fn now(&self) -> Duration {
            Duration::ZERO
        }

        fn checked_add(&self, at: Duration, by: Duration) -> Option<Duration> {
            at.checked_add(by)
        }

        fn sleep_until(&self, _: Duration) -> Self::Sleep {
            pending()
        }

        fn timer_granularity(&self) -> Duration {
            Duration::ZERO
        }
    }

    #[derive(Numbered)]
    struct Root;
    impl NodeKind for Root {
        type Children = frunk_core::hlist::HNil;
    }

    #[derive(Numbered)]
    struct First;
    impl<L> Part<L> for First {
        type Args = ();
        type Shares = HList![Share<Root, HList![Recorders]>];
    }

    #[derive(Numbered)]
    struct Gap;
    impl<L> Part<L> for Gap {
        type Args = ();
    }

    #[derive(Numbered)]
    struct Last;
    impl<L> Part<L> for Last {
        type Args = ();
    }

    #[derive(Default, Numbered)]
    struct Recorders(HList![Recorder, (), Recorder]);

    impl<L: PartList<L>> Build<First, L, Root> for Recorders {
        fn build<I: Pos>(
            _: &mut (),
            _: &(),
            _: &ArgsOf<L>,
            _: View<'_, Self::BuildNeeds, I>,
        ) -> Self {
            Self::default()
        }
    }
    impl<L: PartList<L>> Component<First, L, Root> for Recorders {}

    struct Record<const FIRST: bool>;
    impl<const FIRST: bool> Contribute<FrameFeedback> for Record<FIRST> {
        type Needs = Mut<Recorders>;
    }
    impl<const FIRST: bool> DispatchRun<FrameFeedback, SummaryFeedback<'_, String>, (), ()>
        for Record<FIRST>
    {
        fn dispatch_run<I: Pos>(
            recorders: View<'_, Self::Needs, I>,
            feedback: SummaryFeedback<'_, String>,
            _: (),
        ) {
            let recorder = if FIRST {
                &mut recorders.0.head
            } else {
                &mut recorders.0.tail.tail.head
            };
            recorder.record(feedback);
        }
    }

    struct Q;
    composition!(
        impl for Q: Root, HList![First, Gap, Last], Clock, u8,
        HList![
            PartContribution<First, FrameFeedback, Record<true>>,
            PartContribution<Last, FrameFeedback, Record<false>>,
        ],
    );

    #[derive(Default)]
    struct Recorder {
        losses: usize,
        acknowledged: Option<String>,
    }

    impl Recorder {
        fn record(&mut self, feedback: SummaryFeedback<'_, String>) {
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
        let mut driver = Driver::<Q>::new(Clock, (), hlist![(), (), ()], 0);
        let root = KeyAddress::here();
        let summary: Coprod![String, CNil, String] =
            Coproduct::Inr(Coproduct::Inr(Coproduct::Inl("recorded frame".into())));
        driver
            .operate::<Root, Contributed<FrameFeedback, Q>, _, _, _>(&root, |mut feedback| {
                feedback.dispatch_sum(SummaryFeedback::Lost(&summary).into_run(), ());
                feedback.dispatch_sum(SummaryFeedback::Delivered(summary).into_run(), ());
            })
            .unwrap()
            .unwrap();
        driver
            .operate::<Root, Ref<Recorders>, _, _, _>(&root, |recorders| {
                let parts = &recorders.0;
                assert_eq!(parts.head.losses, 0);
                assert_eq!(parts.head.acknowledged, None);
                assert_eq!(parts.tail.tail.head.losses, 1);
                assert_eq!(
                    parts.tail.tail.head.acknowledged.as_deref(),
                    Some("recorded frame")
                );
            })
            .unwrap()
            .unwrap();
    }
}
