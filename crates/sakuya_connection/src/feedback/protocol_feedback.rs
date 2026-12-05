use sakuya_wire::parts::{
    FullList, FullSum, List0, List1, List2, List3, List4, List5, List6, List7, Sum0, Sum1, Sum2,
    Sum3, Sum4, Sum5, Sum6, Sum7,
};

use crate::{frame_source::FrameSourceKinds, send_strategy::SendIntentPart};

use super::{FeedbackRun, FeedbackSummariesOf};

pub trait FeedbackTail: FeedbackSummariesOf {
    type TailSummaries<I>: FullSum + FeedbackRun + super::driver::FullFeedbackRun;
}

impl FeedbackTail for List0 {
    type TailSummaries<I> = Sum0;
}

impl<A, B, C, D, E, F, G, R> FeedbackTail for List7<A, B, C, D, E, F, G, R>
where
    A: SendIntentPart,
    B: SendIntentPart,
    C: SendIntentPart,
    D: SendIntentPart,
    E: SendIntentPart,
    F: SendIntentPart,
    G: SendIntentPart,
    R: FullList + FeedbackTail,
{
    type TailSummaries<I> = Self::FeedbackSummaries<I>;
}

type Summary<P, I> = <<P as SendIntentPart>::FrameSources as FrameSourceKinds>::Summaries<I>;

macro_rules! feedback_parts {
    ($list:ident, $sum:ident; $(($part:ident))+) => {
        impl<$($part: SendIntentPart,)+ R: FullList + FeedbackTail>
            FeedbackSummariesOf for $list<$($part,)+ R>
        {
            type FeedbackSummaries<I> = $sum<$(Summary<$part, I>,)+ R::TailSummaries<I>>;
        }

    };
}

feedback_parts!(List1, Sum1; (A));
feedback_parts!(List2, Sum2; (A) (B));
feedback_parts!(List3, Sum3; (A) (B) (C));
feedback_parts!(List4, Sum4; (A) (B) (C) (D));
feedback_parts!(List5, Sum5; (A) (B) (C) (D) (E));
feedback_parts!(List6, Sum6; (A) (B) (C) (D) (E) (F));
feedback_parts!(List7, Sum7; (A) (B) (C) (D) (E) (F) (G));
