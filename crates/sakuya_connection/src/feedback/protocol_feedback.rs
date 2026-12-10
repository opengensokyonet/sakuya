use sakuya_wire::parts::{FullList, FullSum, List0, List7, Sum0, for_list_sum_shapes};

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
    (empty $empty_list:path, $empty_sum:path) => {};
    (segment $klist:ident::list::$list:ident, $ksum:ident::sum::$sum:ident;
        $r:ident $tail:ident, $s:ident $next:ident;
        $(($part:ident $st:ident $val:ident $variant:ident $idx:literal))+
    ) => {
        impl<$($part: SendIntentPart,)+ $r: FullList + FeedbackTail>
            FeedbackSummariesOf for $klist::list::$list<$($part,)+ $r>
        {
            type FeedbackSummaries<I> =
                $ksum::sum::$sum<$(Summary<$part, I>,)+ $r::TailSummaries<I>>;
        }
    };
}

for_list_sum_shapes!(feedback_parts);
