//! Give the disposition of a frame back to the part that wrote it.

use nitori_driver::{capability::DispatchRun, need::Pos};
use nitori_hetero::sum::{FullSum, Sum, Sum0};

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
    type Run<'a>: Sum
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

fn impossible<O>(feedback: SummaryFeedback<'_, Sum0>) -> O {
    match feedback {
        SummaryFeedback::Delivered(summary) => match summary {},
        SummaryFeedback::Lost(summary) => match *summary {},
    }
}

/// Maps a full tail segment while preserving its layout.
#[doc(hidden)]
pub trait FullFeedbackRun: FullSum {
    type FullRun<'a>: FullSum
    where
        Self: 'a;

    fn full_feedback_run(feedback: SummaryFeedback<'_, Self>) -> Self::FullRun<'_>;
}

impl FeedbackRun for Sum0 {
    type Run<'a> = Sum0;

    fn feedback_run(feedback: SummaryFeedback<'_, Self>) -> Self::Run<'_> {
        impossible(feedback)
    }
}

impl FullFeedbackRun for Sum0 {
    type FullRun<'a> = Sum0;

    fn full_feedback_run(feedback: SummaryFeedback<'_, Self>) -> Self::FullRun<'_> {
        Self::feedback_run(feedback)
    }
}

macro_rules! feedback_run {
    (empty $sum:path) => {};
    (segment $root:tt::sum::$sum:ident; $rest:ident $tail:ident;
        $(($item:ident $value:ident $variant:ident))+
    ) => {
        impl<$($item,)+ $rest: FullFeedbackRun> FeedbackRun for $root::sum::$sum<$($item,)+ $rest> {
            type Run<'a> = $root::sum::$sum<$(SummaryFeedback<'a, $item>,)+ $rest::FullRun<'a>>
            where Self: 'a;

            fn feedback_run(feedback: SummaryFeedback<'_, Self>) -> Self::Run<'_> {
                match feedback {
                    SummaryFeedback::Delivered(sum) => match sum {
                        $(Self::$variant($value) => $root::sum::$sum::$variant(SummaryFeedback::Delivered($value)),)+
                        Self::$tail($tail) => $root::sum::$sum::Next($rest::full_feedback_run(SummaryFeedback::Delivered($tail))),
                    },
                    SummaryFeedback::Lost(sum) => match sum {
                        $(Self::$variant($value) => $root::sum::$sum::$variant(SummaryFeedback::Lost($value)),)+
                        Self::$tail($tail) => $root::sum::$sum::Next($rest::full_feedback_run(SummaryFeedback::Lost($tail))),
                    },
                }
            }
        }
        feedback_run!(@full $root $sum $rest [$($item),+]);
    };
    (@full $root:tt Sum7 $rest:ident [$($item:ident),+]) => {
        impl<$($item,)+ $rest: FullFeedbackRun> FullFeedbackRun for $root::sum::Sum7<$($item,)+ $rest> {
            type FullRun<'a> = <Self as FeedbackRun>::Run<'a> where Self: 'a;

            fn full_feedback_run(feedback: SummaryFeedback<'_, Self>) -> Self::FullRun<'_> {
                Self::feedback_run(feedback)
            }
        }
    };
    (@full $root:tt $sum:ident $rest:ident [$($item:ident),+]) => {};
}

sakuya_wire::parts::for_sum_shapes!(feedback_run);

impl<A, O> DispatchRun<FrameFeedback, SummaryFeedback<'_, Sum0>, A, O> for () {
    fn dispatch_run<P: Pos>(
        _: nitori_hetero::list::List0,
        feedback: SummaryFeedback<'_, Sum0>,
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

    use nitori_clock::MonotonicClock;
    use nitori_driver::{
        call::{Composition, PartsOf},
        capability::{
            BranchOwner, BranchParts, Contribute, ContributionOf, DispatchBranch, DispatchByPart,
            PartContribution,
        },
        component::{ArgsOf, Build, Component, Part, PartList, PartSequenceOf},
        composition,
        driver::{Driver, ShortContribution},
        export_needs,
        id::Numbered,
        need::{Mut, Ref, View},
        part,
        structure::{KeyAddress, NodeKind},
    };
    use nitori_hetero::{List, list};
    use sakuya_wire::parts::{Sum, Sum3};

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
        type Children = List![];
    }

    #[derive(Numbered)]
    struct First;
    part! {
        impl<L> Part<L> for First {
            type Args = ();
            components [Root: [Recorders]];
        }
    }

    #[derive(Numbered)]
    struct Gap;
    part! {
        impl<L> Part<L> for Gap {
            type Args = ();
            components [];
        }
    }

    #[derive(Numbered)]
    struct Last;
    part! {
        impl<L> Part<L> for Last {
            type Args = ();
            components [];
        }
    }

    #[derive(Default, Numbered)]
    struct Recorders(::nitori_driver::nitori_hetero::List![Recorder, (), Recorder]);

    #[export_needs]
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
    #[export_needs]
    impl<L: PartList<L>> Component<First, L, Root> for Recorders {}

    struct Record<const FIRST: bool>;
    #[export_needs]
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
                &mut recorders.0.0
            } else {
                &mut recorders.0.2
            };
            recorder.record(feedback);
        }
    }

    struct Q;
    type FirstFeedback = ShortContribution<FrameFeedback, ContributionOf<First, FrameFeedback, Q>>;
    type LastFeedback = ShortContribution<FrameFeedback, ContributionOf<Last, FrameFeedback, Q>>;

    composition! {
        impl for Q: Root, Clock, u8, List![
            PartContribution<First, FrameFeedback, Record<true>>,
            PartContribution<Last, FrameFeedback, Record<false>>,
        ];
        parts [First, Gap, Last];
        views { FeedbackRootView for Root; }
        scoped {
            record_feedback [RecordFeedback] on [Root] needs [Mut<Recorders>];
            recorded_feedback [RecordedFeedback] on [Root] needs [Ref<Recorders>];
        }
    }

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

    impl DispatchBranch<Recorders, SummaryFeedback<'_, String>, (), ()> for First {
        fn run(recorders: &mut Recorders, feedback: SummaryFeedback<'_, String>, _: ()) {
            FirstFeedback::HANDLE.dispatch(recorders, feedback, ());
        }
    }

    impl DispatchBranch<Recorders, SummaryFeedback<'_, String>, (), ()> for Last {
        fn run(recorders: &mut Recorders, feedback: SummaryFeedback<'_, String>, _: ()) {
            LastFeedback::HANDLE.dispatch(recorders, feedback, ());
        }
    }

    struct EmptyFeedback;
    impl BranchOwner for EmptyFeedback {
        type Part = Gap;
    }

    impl<Loan, A, O> DispatchBranch<Loan, SummaryFeedback<'_, Sum0>, A, O> for EmptyFeedback {
        fn run(_: &mut Loan, feedback: SummaryFeedback<'_, Sum0>, _: A) -> O {
            impossible(feedback)
        }
    }

    impl BranchOwner for First {
        type Part = First;
    }

    impl BranchOwner for Last {
        type Part = Last;
    }

    trait FeedbackTable: Composition {
        type Branches: BranchParts<Parts = PartSequenceOf<PartsOf<Self>>>
            + for<'a> DispatchByPart<Recorders, FeedbackRunOf<'a, Sum![String, Sum0, String]>, (), ()>;
    }

    impl FeedbackTable for Q {
        type Branches = List![First, EmptyFeedback, Last];
    }

    fn dispatch_feedback(
        recorders: &mut Recorders,
        feedback: SummaryFeedback<'_, Sum![String, Sum0, String]>,
    ) {
        <Q as FeedbackTable>::Branches::dispatch(recorders, feedback.into_run(), ());
    }

    #[test]
    fn a_loss_leaves_the_summary_for_late_delivery_to_the_same_part() {
        let mut driver = Driver::<Q>::new(Clock, (), list![(), (), ()], 0);
        let root = KeyAddress::here();
        let summary: Sum![String, Sum0, String] = Sum3::V2("recorded frame".into());
        driver
            .operate_named()
            .record_feedback(&root, |recorders| {
                dispatch_feedback(recorders, SummaryFeedback::Lost(&summary));
                dispatch_feedback(recorders, SummaryFeedback::Delivered(summary));
            })
            .unwrap()
            .unwrap();
        driver
            .operate_named()
            .recorded_feedback(&root, |recorders| {
                let parts = &recorders.0;
                assert_eq!(parts.0.losses, 0);
                assert_eq!(parts.0.acknowledged, None);
                assert_eq!(parts.2.losses, 1);
                assert_eq!(parts.2.acknowledged.as_deref(), Some("recorded frame"));
            })
            .unwrap()
            .unwrap();
    }
}
