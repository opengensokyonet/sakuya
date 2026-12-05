use super::*;

pub trait FullFrameSourceKinds: FullList + FrameSourceKinds {
    type TailItems<'a>: FullSum;
    type TailSummaries<I>: FullSum;
}

impl FullFrameSourceKinds for List0 {
    type TailItems<'a> = Sum0;
    type TailSummaries<I> = Sum0;
}

impl<A, B, C, D, E, F, G, R> FullFrameSourceKinds for List7<A, B, C, D, E, F, G, R>
where
    A: FrameSourceKind,
    B: FrameSourceKind,
    C: FrameSourceKind,
    D: FrameSourceKind,
    E: FrameSourceKind,
    F: FrameSourceKind,
    G: FrameSourceKind,
    R: FullFrameSourceKinds,
{
    type TailItems<'a> = Self::Items<'a>;
    type TailSummaries<I> = Self::Summaries<I>;
}

macro_rules! protocol_sources {
    ($list:ident, $sum:ident; $(($part:ident $need:ident $variant:ident $slot:literal))+) => {
        impl<K: PacketKind, $($part,)+ R> FrameSourceSet for PartsFrameSources<K, $list<$($part,)+ R>>
        where
            $($part: FrameSourcePart<K>,)+
            R: FullList,
            PartsFrameSources<K, R>: FrameSourceSet<Intents: FullSum>,
            for<'a> <PartsFrameSources<K, R> as FrameSourceSet>::Item<'a>: FullSum,
        {
            type Intents =
                $sum<$($part::SendIntents,)+ <PartsFrameSources<K, R> as FrameSourceSet>::Intents>;
            type Item<'a> =
                $sum<$(FrameSourceItemsOf<'a, $part>,)+ <PartsFrameSources<K, R> as FrameSourceSet>::Item<'a>>;

            fn item(intent: &Self::Intents) -> Option<Self::Item<'_>> {
                match intent {
                    $($sum::$variant(intent) => $part::item(intent).map($sum::$variant),)+
                    $sum::Next(rest) => PartsFrameSources::<K, R>::item(rest).map($sum::Next),
                }
            }
        }

    };
}

protocol_sources!(List1, Sum1; (A NA V0 0));
protocol_sources!(List2, Sum2; (A NA V0 0) (B NB V1 1));
protocol_sources!(List3, Sum3; (A NA V0 0) (B NB V1 1) (C NC V2 2));
protocol_sources!(List4, Sum4; (A NA V0 0) (B NB V1 1) (C NC V2 2) (D ND V3 3));
protocol_sources!(List5, Sum5; (A NA V0 0) (B NB V1 1) (C NC V2 2) (D ND V3 3) (E NE V4 4));
protocol_sources!(List6, Sum6; (A NA V0 0) (B NB V1 1) (C NC V2 2) (D ND V3 3) (E NE V4 4) (F NF V5 5));
protocol_sources!(List7, Sum7; (A NA V0 0) (B NB V1 1) (C NC V2 2) (D ND V3 3) (E NE V4 4) (F NF V5 5) (G NG V6 6));
