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
    (empty $empty_list:path, $empty_sum:path) => {};
    (segment $klist:ident::list::$list:ident, $ksum:ident::sum::$sum:ident;
        $r:ident $tail:ident, $s:ident $next:ident;
        $(($part:ident $st:ident $val:ident $variant:ident $slot:literal))+
    ) => {
        impl<K: PacketKind, $($part,)+ $r> FrameSourceSet for PartsFrameSources<K, $klist::list::$list<$($part,)+ $r>>
        where
            $($part: FrameSourcePart<K>,)+
            $r: FullList,
            PartsFrameSources<K, $r>: FrameSourceSet<Intents: FullSum>,
            for<'a> <PartsFrameSources<K, $r> as FrameSourceSet>::Item<'a>: FullSum,
        {
            type Intents =
                $ksum::sum::$sum<$($part::SendIntents,)+ <PartsFrameSources<K, $r> as FrameSourceSet>::Intents>;
            type Item<'a> =
                $ksum::sum::$sum<$(FrameSourceItemsOf<'a, $part>,)+ <PartsFrameSources<K, $r> as FrameSourceSet>::Item<'a>>;

            fn item(intent: &Self::Intents) -> Option<Self::Item<'_>> {
                match intent {
                    $($ksum::sum::$sum::$variant(intent) => $part::item(intent).map($ksum::sum::$sum::$variant),)+
                    $ksum::sum::$sum::$next(rest) => PartsFrameSources::<K, $r>::item(rest).map($ksum::sum::$sum::$next),
                }
            }
        }
    };
}

for_list_sum_shapes!(protocol_sources);
