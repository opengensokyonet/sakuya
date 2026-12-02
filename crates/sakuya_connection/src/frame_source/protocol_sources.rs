use super::*;
use crate::send_strategy::SendIntentsOf;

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
        impl<T, L, V, $($part, $need,)+ R, Rs> DriverContentOf<T, L, V, $list<$($need,)+ Rs>>
            for $list<$($part,)+ R>
        where
            T: ConnectionChoices,
            L: LogicalPathKeys,
            $($part: DriverContentPart<T, L, V, $need>,)+
            Rs: FullList,
            R: FullList + DriverContentOf<T, L, V, Rs> + SendIntentsOf<SendIntents: FullSum, FrameSourceIds: FullSum>,
        {
            fn pending<J>(
                lineage: &Lineage<'_, V>,
                link_path: &LinkPathIdentifierOf<T, L>,
                out: &mut DriverContent<J>,
                inject: impl Fn(Self::SendIntents) -> J,
            ) {
                $($part::pending(lineage, link_path, out, |i| inject($sum::$variant(i)));)+
                R::pending(lineage, link_path, out, |i| inject($sum::Next(i)));
            }
        }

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

        impl<T, L, K, V, S, $($part, $need,)+ R, Rs>
            PartsFrameSourceDispatch<T, L, K, V, S, $list<$($need,)+ Rs>>
                for $list<$($part,)+ R>
        where
            T: ConnectionChoices,
            K: PacketKind,
            $($part: FrameSourcePart<K>,
              $part::FrameSources: SupplyFrameSources<T, L, V, S, $need>,)+
            Rs: FullList,
            R: FullList + PartsFrameSourceDispatch<T, L, K, V, S, Rs>,
            PartsFrameSources<K, R>: FrameSourceSet<Intents: FullSum>,
            for<'a> <PartsFrameSources<K, R> as FrameSourceSet>::Item<'a>: FullSum,
        {
            fn supply<W, Q>(
                lineage: &mut Lineage<'_, V>,
                now: InstantOf<T>,
                item: <PartsFrameSources<K, Self> as FrameSourceSet>::Item<'_>,
                packet: OpenPacket<W, ClassOfSource, Q>,
                fill: &W::FillToken,
            ) -> Supplied<W, ClassOfSource, Q>
            where
                W: PacketWriting,
                W::Attempt: sakuya_recovery_v1::send_journals::PacketSendAttempt<Summary = S>,
                Q: PacketPosition,
            {
                match item {
                    $($sum::$variant(item) => <$part::FrameSources as SupplyFrameSources<T, L, V, S, $need>>::supply(lineage, now, item, packet, fill),)+
                    $sum::Next(rest) => R::supply(lineage, now, rest, packet, fill),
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
