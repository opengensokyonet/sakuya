//! Construction and component operations over canonical list segments.

use core::ops::Add;
use nitori_hetero::list::{FullList, Sculpt, Selection, for_list_shapes};

use super::*;

type First<L> = <L as NonEmpty>::Head;
type Rest<L> = <L as NonEmpty>::Tail;

macro_rules! component_lists {
    (empty $empty:path) => {};
    (segment $root:ident::list::$shape:ident; $rest:ident $tail:ident; $(($item:ident $slot:ident))+) => {
        impl<$($item,)+ $rest: FullList> ComponentTypeList for $root::list::$shape<$($item,)+ $rest>
        where
            Self: NonEmpty<Head: 'static, Tail: ComponentTypeList>,
        {
            type Refs<'s> = <<Rest<Self> as ComponentTypeList>::Refs<'s> as List>::Prepended<&'s First<Self>>;
        }

        impl<$($item,)+ $rest: FullList> NonemptyComponentTypeList for $root::list::$shape<$($item,)+ $rest>
        where
            Self: NonEmpty<Head: 'static, Tail: ComponentTypeList>,
        {
            fn join_refs<'s>(head: &'s First<Self>, tail: <Rest<Self> as ComponentTypeList>::Refs<'s>) -> Self::Refs<'s> {
                tail.prepend(head)
            }
        }

        impl<T: ConnectionChoices, L, Lv: LayerLineage, Bh, Iu, Hu, $($item,)+ $rest: FullList>
            BuildUnits<T, L, Lv, ((Bh, Iu), Hu)> for $root::list::$shape<$($item,)+ $rest>
        where
            for<'v> L: LineageLists<'v, T>,
            Self: NonEmpty<
                Head: Build<T, L, Lv, Bh> + Add<<Rest<Self> as BuildUnits<T, L, Lv, Hu>>::Flat>,
                Tail: BuildUnits<T, L, Lv, Hu>,
            >,
            <First<Self> as Add<<Rest<Self> as BuildUnits<T, L, Lv, Hu>>::Flat>>::Output:
                Sculpt<First<Self>, Iu, Rest = <Rest<Self> as BuildUnits<T, L, Lv, Hu>>::Flat>,
            First<Self>: List,
        {
            type Flat = <First<Self> as Add<<Rest<Self> as BuildUnits<T, L, Lv, Hu>>::Flat>>::Output;

            fn build_units<'v>(
                parents: &mut ParentsOf<'v, T, L, Lv>,
                args: &mut ArgsOf<T, L, Lv>,
            ) -> Self::Flat {
                let unit = First::<Self>::build(parents, args);
                unit + Rest::<Self>::build_units(parents, args)
            }

            fn end_units<'v, Bundle: CallBundle>(
                flat: Self::Flat,
                parents: &mut ParentsOf<'v, T, L, Lv>,
                others: &mut OtherNodes<'v, T, L, Bundle>,
            ) {
                let Selection { selected, rest } = flat.sculpt();
                selected.end(parents, others);
                Rest::<Self>::end_units(rest, parents, others);
            }
        }

        impl<T: ConnectionChoices, L, Lv: LayerLineage, Hu, Hp, $($item,)+ $rest: FullList>
            BuildNode<T, L, Lv, (Hu, Hp)> for $root::list::$shape<$($item,)+ $rest>
        where
            for<'v> L: LineageLists<'v, T>,
            Self: LayerShares<T, L, Lv> + NonEmpty<Head: LayerShare<T, L, Lv>, Tail: BuildNode<T, L, Lv, Hp>>,
            <First<Self> as LayerShare<T, L, Lv>>::Units:
                BuildUnits<T, L, Lv, Hu, Flat = <First<Self> as LayerShare<T, L, Lv>>::Data>,
            <Self as LayerShares<T, L, Lv>>::Data: NonEmpty<
                Head = <First<Self> as LayerShare<T, L, Lv>>::Data,
                Tail = <Rest<Self> as LayerShares<T, L, Lv>>::Data,
            >,
        {
            fn build_node<'v>(
                parents: &mut ParentsOf<'v, T, L, Lv>,
                args: &mut ArgsOf<T, L, Lv>,
            ) -> <Self as LayerShares<T, L, Lv>>::Data {
                let head = <First<Self> as LayerShare<T, L, Lv>>::Units::build_units(parents, args);
                let tail = Rest::<Self>::build_node(parents, args);
                NonEmpty::join_head(head, tail)
            }

            fn end_node<'v, Bundle: CallBundle>(
                data: <Self as LayerShares<T, L, Lv>>::Data,
                parents: &mut ParentsOf<'v, T, L, Lv>,
                others: &mut OtherNodes<'v, T, L, Bundle>,
            ) {
                let unit = data.pop_head();
                <First<Self> as LayerShare<T, L, Lv>>::Units::end_units(unit.head, parents, others);
                Rest::<Self>::end_node(unit.tail, parents, others);
            }
        }

        impl<T: ConnectionChoices, L, Lv: LayerLineage, H, Hs, $($item,)+ $rest: FullList>
            PartPositions<T, L, Lv, (H, Hs)> for $root::list::$shape<$($item,)+ $rest>
        where
            for<'v> L: LineageLists<'v, T>,
            Self: NonEmpty<Head: DataComponent<T, L, Lv, H> + 'static, Tail: PartPositions<T, L, Lv, Hs>>,
        {
        const LEN: usize = 1 + <Rest<Self> as PartPositions<T, L, Lv, Hs>>::LEN;
        fn types(out: &mut Vec<TypeId>) {
            out.push(TypeId::of::<First<Self>>());
            <Rest<Self> as PartPositions<T, L, Lv, Hs>>::types(out);
        }
        fn deadlines(out: &mut Vec<bool>) {
            out.push(<First<Self> as DataComponent<T, L, Lv, H>>::DEADLINE);
            <Rest<Self> as PartPositions<T, L, Lv, Hs>>::deadlines(out);
        }
        fn subscribes(out: &mut Vec<EventSubscriptions>) {
            let mut subscriptions = EventSubscriptions::default();
            <First<Self> as DataComponent<T, L, Lv, H>>::subscribes(&mut subscriptions);
            out.push(subscriptions);
            <Rest<Self> as PartPositions<T, L, Lv, Hs>>::subscribes(out);
        }
        fn acts_before_calls(out: &mut Vec<bool>) {
            out.push(<First<Self> as DataComponent<T, L, Lv, H>>::ACTS_BEFORE_CALLS);
            <Rest<Self> as PartPositions<T, L, Lv, Hs>>::acts_before_calls(out);
        }
        #[inline(always)]
        fn try_deadline<'v>(
            lineage: &LineageOf<'v, T, L, Lv>,
            r: usize,
            after: usize,
        ) -> Option<Option<InstantOf<T>>> {
            if r == <Rest<Self> as PartPositions<T, L, Lv, Hs>>::LEN + after {
                Some(<First<Self> as DataComponent<T, L, Lv, H>>::deadline(lineage))
            } else {
                <Rest<Self> as PartPositions<T, L, Lv, Hs>>::try_deadline(lineage, r, after)
            }
        }
        #[inline(always)]
        fn try_expire<'v, Bundle: CallBundle>(
            lineage: LineageOf<'v, T, L, Lv>,
            others: &mut OtherNodes<'v, T, L, Bundle>,
            r: usize,
            after: usize,
            now: InstantOf<T>,
        ) -> Result<Option<RequestOf<T, L>>, LineageOf<'v, T, L, Lv>> {
            if r == <Rest<Self> as PartPositions<T, L, Lv, Hs>>::LEN + after {
                Ok(<First<Self> as DataComponent<T, L, Lv, H>>::expire(lineage, others, now))
            } else {
                <Rest<Self> as PartPositions<T, L, Lv, Hs>>::try_expire(lineage, others, r, after, now)
            }
        }
        #[inline(always)]
        fn try_on_events<'v, Bundle: CallBundle>(
            events: TriggeredEvents<'_>,
            lineage: LineageOf<'v, T, L, Lv>,
            others: &mut OtherNodes<'v, T, L, Bundle>,
            r: usize,
            after: usize,
            now: InstantOf<T>,
        ) -> Result<Option<RequestOf<T, L>>, LineageOf<'v, T, L, Lv>> {
            if r == <Rest<Self> as PartPositions<T, L, Lv, Hs>>::LEN + after {
                Ok(<First<Self> as DataComponent<T, L, Lv, H>>::on_events(events, lineage, others, now))
            } else {
                <Rest<Self> as PartPositions<T, L, Lv, Hs>>::try_on_events(events, lineage, others, r, after, now)
            }
        }
        #[inline(always)]
        fn try_before_calls<'v, Bundle: CallBundle>(
            lineage: LineageOf<'v, T, L, Lv>,
            others: &mut OtherNodes<'v, T, L, Bundle>,
            r: usize,
            after: usize,
            now: InstantOf<T>,
            waker: &Waker,
        ) -> Result<Option<RequestOf<T, L>>, LineageOf<'v, T, L, Lv>> {
            if r == <Rest<Self> as PartPositions<T, L, Lv, Hs>>::LEN + after {
                Ok(<First<Self> as DataComponent<T, L, Lv, H>>::before_calls(lineage, others, now, waker))
            } else {
                <Rest<Self> as PartPositions<T, L, Lv, Hs>>::try_before_calls(lineage, others, r, after, now, waker)
            }
        }
        #[inline(always)]
        fn future_dropped_each<'v>(lineage: &mut LineageOf<'v, T, L, Lv>, cause: AbortCause) {
            <First<Self> as DataComponent<T, L, Lv, H>>::future_dropped(lineage, cause);
            <Rest<Self> as PartPositions<T, L, Lv, Hs>>::future_dropped_each(lineage, cause);
        }
        #[inline(always)]
        fn remains_each<'v>(lineage: &mut LineageOf<'v, T, L, Lv>, out: &mut RemainsOf<T, L>) {
            <First<Self> as DataComponent<T, L, Lv, H>>::remains(lineage, out);
            <Rest<Self> as PartPositions<T, L, Lv, Hs>>::remains_each(lineage, out);
        }

        }

        impl<T: ConnectionChoices, L, Lv: LayerLineage, H, Hs, $($item,)+ $rest: FullList>
            NodePositions<T, L, Lv, (H, Hs)> for $root::list::$shape<$($item,)+ $rest>
        where
            for<'v> L: LineageLists<'v, T>,
            Self: NonEmpty<Head: PartPositions<T, L, Lv, H>, Tail: NodePositions<T, L, Lv, Hs>>,
        {
        const LEN: usize = <First<Self> as PartPositions<T, L, Lv, H>>::LEN + <Rest<Self> as NodePositions<T, L, Lv, Hs>>::LEN;
        fn types(out: &mut Vec<TypeId>) {
            <First<Self> as PartPositions<T, L, Lv, H>>::types(out);
            <Rest<Self> as NodePositions<T, L, Lv, Hs>>::types(out);
        }
        fn deadlines(out: &mut Vec<bool>) {
            <First<Self> as PartPositions<T, L, Lv, H>>::deadlines(out);
            <Rest<Self> as NodePositions<T, L, Lv, Hs>>::deadlines(out);
        }
        fn subscribes(out: &mut Vec<EventSubscriptions>) {
            <First<Self> as PartPositions<T, L, Lv, H>>::subscribes(out);
            <Rest<Self> as NodePositions<T, L, Lv, Hs>>::subscribes(out);
        }
        fn acts_before_calls(out: &mut Vec<bool>) {
            <First<Self> as PartPositions<T, L, Lv, H>>::acts_before_calls(out);
            <Rest<Self> as NodePositions<T, L, Lv, Hs>>::acts_before_calls(out);
        }
        #[inline(always)]
        fn deadline_from_end<'v>(lineage: &LineageOf<'v, T, L, Lv>, r: usize) -> Option<InstantOf<T>> {
            match <First<Self> as PartPositions<T, L, Lv, H>>::try_deadline(lineage, r, <Rest<Self> as NodePositions<T, L, Lv, Hs>>::LEN) {
                Some(deadline) => deadline,
                None => <Rest<Self> as NodePositions<T, L, Lv, Hs>>::deadline_from_end(lineage, r),
            }
        }
        #[inline(always)]
        fn expire_from_end<'v, Bundle: CallBundle>(
            lineage: LineageOf<'v, T, L, Lv>,
            others: &mut OtherNodes<'v, T, L, Bundle>,
            r: usize,
            now: InstantOf<T>,
        ) -> Option<RequestOf<T, L>> {
            match <First<Self> as PartPositions<T, L, Lv, H>>::try_expire(lineage, others, r, <Rest<Self> as NodePositions<T, L, Lv, Hs>>::LEN, now) {
                Ok(request) => request,
                Err(lineage) => <Rest<Self> as NodePositions<T, L, Lv, Hs>>::expire_from_end(lineage, others, r, now),
            }
        }
        #[inline(always)]
        fn on_events_from_end<'v, Bundle: CallBundle>(
            events: TriggeredEvents<'_>,
            lineage: LineageOf<'v, T, L, Lv>,
            others: &mut OtherNodes<'v, T, L, Bundle>,
            r: usize,
            now: InstantOf<T>,
        ) -> Option<RequestOf<T, L>> {
            match <First<Self> as PartPositions<T, L, Lv, H>>::try_on_events(events, lineage, others, r, <Rest<Self> as NodePositions<T, L, Lv, Hs>>::LEN, now) {
                Ok(request) => request,
                Err(lineage) => <Rest<Self> as NodePositions<T, L, Lv, Hs>>::on_events_from_end(events, lineage, others, r, now),
            }
        }
        #[inline(always)]
        fn before_calls_from_end<'v, Bundle: CallBundle>(
            lineage: LineageOf<'v, T, L, Lv>,
            others: &mut OtherNodes<'v, T, L, Bundle>,
            r: usize,
            now: InstantOf<T>,
            waker: &Waker,
        ) -> Option<RequestOf<T, L>> {
            match <First<Self> as PartPositions<T, L, Lv, H>>::try_before_calls(lineage, others, r, <Rest<Self> as NodePositions<T, L, Lv, Hs>>::LEN, now, waker) {
                Ok(request) => request,
                Err(lineage) => <Rest<Self> as NodePositions<T, L, Lv, Hs>>::before_calls_from_end(lineage, others, r, now, waker),
            }
        }
        #[inline(always)]
        fn future_dropped_each<'v>(lineage: &mut LineageOf<'v, T, L, Lv>, cause: AbortCause) {
            <First<Self> as PartPositions<T, L, Lv, H>>::future_dropped_each(lineage, cause);
            <Rest<Self> as NodePositions<T, L, Lv, Hs>>::future_dropped_each(lineage, cause);
        }
        #[inline(always)]
        fn remains_each<'v>(lineage: &mut LineageOf<'v, T, L, Lv>, out: &mut RemainsOf<T, L>) {
            <First<Self> as PartPositions<T, L, Lv, H>>::remains_each(lineage, out);
            <Rest<Self> as NodePositions<T, L, Lv, Hs>>::remains_each(lineage, out);
        }

        }
    };
}

for_list_shapes!(component_lists);
