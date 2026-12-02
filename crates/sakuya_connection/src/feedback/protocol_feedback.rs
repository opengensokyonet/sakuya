use super::*;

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
    ($list:ident, $sum:ident; $(($part:ident $need:ident $variant:ident))+) => {
        impl<$($part: SendIntentPart,)+ R: FullList + FeedbackTail>
            FeedbackSummariesOf for $list<$($part,)+ R>
        {
            type FeedbackSummaries<I> = $sum<$(Summary<$part, I>,)+ R::TailSummaries<I>>;
        }

        impl<T, L, V, $($part, $need,)+ R, Rs> PartsSendFeedback<T, L, V, $list<$($need,)+ Rs>>
            for $list<$($part,)+ R>
        where
            T: ConnectionChoices,
            $($part: SendIntentPart, $part::FrameSources: FeedFrameSources<T, L, V, $need>,)+
            Rs: FullList,
            R: FullList + FeedbackTail
                + PartsSendFeedback<T, L, V, Rs>
                + FeedbackSummariesOf<FeedbackSummaries<InstantOf<T>> = R::TailSummaries<InstantOf<T>>>
                + SendIntentsOf<SendIntents: FullSum, FrameSourceIds: FullSum>,
        {
            fn delivered(lineage: &mut Lineage<'_, V>, now: InstantOf<T>, space: PacketNumberSpaceKind,
                value: Self::FeedbackSummaries<InstantOf<T>>,
            ) {
                match value {
                    $($sum::$variant(value) => <$part::FrameSources as FeedFrameSources<T, L, V, $need>>::delivered(
                        lineage, now, space, value,
                    ),)+
                    $sum::Next(value) => R::delivered(lineage, now, space, value),
                }
            }

            fn lost(lineage: &mut Lineage<'_, V>, now: InstantOf<T>, space: PacketNumberSpaceKind,
                value: &Self::FeedbackSummaries<InstantOf<T>>,
            ) {
                match value {
                    $($sum::$variant(value) => <$part::FrameSources as FeedFrameSources<T, L, V, $need>>::lost(
                        lineage, now, space, value,
                    ),)+
                    $sum::Next(value) => R::lost(lineage, now, space, value),
                }
            }

            fn unfulfilled(lineage: &mut Lineage<'_, V>, now: InstantOf<T>,
                value: &Self::SendIntents, cause: Unfulfilled,
            ) {
                match value {
                    $($sum::$variant(value) => <$part::FrameSources as FeedFrameSources<T, L, V, $need>>::unfulfilled(
                        lineage, now, $part::intent_item(value), cause,
                    ),)+
                    $sum::Next(value) => R::unfulfilled(lineage, now, value, cause),
                }
            }
        }
    };
}

feedback_parts!(List1, Sum1; (A NA V0));
feedback_parts!(List2, Sum2; (A NA V0) (B NB V1));
feedback_parts!(List3, Sum3; (A NA V0) (B NB V1) (C NC V2));
feedback_parts!(List4, Sum4; (A NA V0) (B NB V1) (C NC V2) (D ND V3));
feedback_parts!(List5, Sum5; (A NA V0) (B NB V1) (C NC V2) (D ND V3) (E NE V4));
feedback_parts!(List6, Sum6; (A NA V0) (B NB V1) (C NC V2) (D ND V3) (E NE V4) (F NF V5));
feedback_parts!(List7, Sum7; (A NA V0) (B NB V1) (C NC V2) (D ND V3) (E NE V4) (F NF V5) (G NG V6));
