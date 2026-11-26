//! The deadline of the link path's congestion control and pacer.

use core::marker::PhantomData;

use frunk_core::{HList, hlist::HNil, hlist_pat};
use nitori_driver::{
    component::{ArgsOf, Build, Component, ComponentView, EndCause, PartList},
    id::Numbered,
    need::{At, Cap, Clock, Members, Mut, OwnKey, Plus, Pos, Ref, Under, View, WakerOf},
    react::{NodeStarted, Reaction, ReactionPoint},
};
use nitori_driver_timer::TimerTable;
use sakuya_link::Link;
use sakuya_recovery_v1::{factory::LendCongestion, pmtu::PmtuPolicy, rtt::RttEstimator};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    kind::{self, ConnectionPriority},
    part::DriverPart,
    share::LogicalPathKeys,
    v1::{
        Choices, DriverConnectionArgs, Part, component_events::CongestionChanged,
        confirmation::HandshakeConfirmation, link::LinkClone,
    },
};

use super::{
    CongestionPartOf, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf,
    congestion_driver::{CongestionNeeds, lend_congestion},
    driver::{ConnectionRecoveryFactory, RecoveryCongestion, RecoveryRtt},
    max_datagram_size_in_use,
    pmtu_driver::RecoveryPmtu,
    refill,
};

pub struct CongestionTimer<I> {
    armed: Option<Armed<I>>,
}

#[derive(Clone, Copy)]
struct Armed<I> {
    at: I,
    peer_max_udp_payload: Option<usize>,
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct CongestionTimer;

    #[derive(nitori_driver::id::Numbered)]
    pub struct CongestionChanged;

    #[derive(nitori_driver::id::Numbered)]
    pub struct CongestionDeadlineChanged;
}

impl<I> Numbered for CongestionTimer<I> {
    type Number = <number::CongestionTimer as Numbered>::Number;
}

impl Numbered for CongestionChanged {
    type Number = <number::CongestionChanged as Numbered>::Number;
}

impl ReactionPoint for CongestionChanged {
    type Payload<'a> = ();
}

pub struct CongestionDeadlineChanged;

impl Numbered for CongestionDeadlineChanged {
    type Number = <number::CongestionDeadlineChanged as Numbered>::Number;
}

impl ReactionPoint for CongestionDeadlineChanged {
    type Payload<'a> = Option<usize>;
}

type Ck<T> = <T as ConnectionChoices>::Clock;
type Table<T> = TimerTable<Ck<T>, ConnectionPriority>;
type Factory<T, P> = ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>;
type PartState<T, P> = RecoveryCongestion<CongestionPartOf<T, P>>;
type Update<T, P> = HList![
    Mut<Table<T>>,
    WakerOf<CongestionTimer<InstantOf<T>>>,
    Ref<Factory<T, P>>,
    Ref<PartState<T, P>>,
    Clock<Ck<T>>,
];
type Refill<T, P> = HList![
    CongestionNeeds<T, P>,
    Ref<RecoveryRtt<RttOf<T, P>>>,
    Ref<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
    At<HandshakeConfirmation, Under<HandshakeConfirmation, HList![
        OwnKey<LinkIdOf<T>>,
        Ref<LinkClone<<T as ConnectionChoices>::Link>>
    ]>>,
];

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::Recovery<T, P>>
    for CongestionTimer<InstantOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut kind::RecoveryStart,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, HNil, I>,
    ) -> Self {
        Self { armed: None }
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Recovery<T, P>>
    for CongestionTimer<InstantOf<T>>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = Plus<HList![Update<T, P>, Refill<T, P>, Cap<CongestionChanged>]>;

    fn wake<I: Pos>(view: ComponentView<'_, Self, Self::Needs, I>) {
        let frunk_core::hlist::HCons {
            head: timer,
            tail: mut needs,
        } = view;
        let Some(armed) = timer.armed else {
            return;
        };
        let (now, due) = {
            let hlist_pat![table, waker, factory, part, clock] = needs.take::<Update<T, P>, _>();
            if table.get(&waker).is_some() {
                return;
            }
            let now = clock.now().max(armed.at);
            let due = factory.0.next_deadline(&part.0).is_some_and(|at| at <= now);
            (now, due)
        };
        let refilled = if due {
            let hlist_pat![
                hlist_pat![factory, path, link, mut members],
                rtt,
                pmtu,
                links
            ] = needs.take::<Refill<T, P>, _>();
            let (_, hlist_pat![_, link_value]) = links
                .iter()
                .find(|(_, hlist_pat![id, _])| id == &link)
                .expect("the parent link path has a link entry");
            let size = max_datagram_size_in_use(
                pmtu.policy.conclusion(),
                armed.peer_max_udp_payload,
                link_value.0.max_datagram_size().ok(),
            );
            lend_congestion::<T, P, _>(factory, &path, &link, &mut members, |mut access| {
                refill(&mut access, now, &rtt.0.estimate(), size)
            })
        } else {
            false
        };
        update::<T, P>(
            timer,
            needs.take::<Update<T, P>, _>(),
            armed.peer_max_udp_payload,
        );
        if refilled {
            needs.take::<Cap<CongestionChanged>, _>().fire(());
        }
    }

    fn end<I: Pos>(view: ComponentView<'_, Self, Self::Needs, I>, _: EndCause<'_, ()>) {
        let frunk_core::hlist::HCons {
            tail: mut needs, ..
        } = view;
        let hlist_pat![table, waker, _, _, _] = needs.take::<Update<T, P>, _>();
        table.clear(&waker);
    }
}

fn update<T, P>(
    timer: &mut CongestionTimer<InstantOf<T>>,
    hlist_pat![table, waker, factory, part, _]: View<
        '_,
        Update<T, P>,
        nitori_driver::need::EmptyPos,
    >,
    peer_max_udp_payload: Option<usize>,
) where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    timer.armed = factory.0.next_deadline(&part.0).map(|at| Armed {
        at,
        peer_max_udp_payload,
    });
    if let Some(armed) = timer.armed {
        table.set(armed.at, &waker, ConnectionPriority::Timer);
    } else {
        table.clear(&waker);
    }
}

pub struct RefreshCongestionTimer<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P> Reaction<NodeStarted<kind::Recovery<T, P>>> for RefreshCongestionTimer<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Needs = HList![Mut<CongestionTimer<InstantOf<T>>>, Update<T, P>];

    fn run<I: Pos>(hlist_pat![timer, needs]: View<'_, Self::Needs, I>, (): ()) {
        update::<T, P>(timer, needs, None);
    }
}

impl<T, P> Reaction<CongestionDeadlineChanged> for RefreshCongestionTimer<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Needs = HList![Mut<CongestionTimer<InstantOf<T>>>, Update<T, P>];

    fn run<I: Pos>(
        hlist_pat![timer, needs]: View<'_, Self::Needs, I>,
        peer_max_udp_payload: Option<usize>,
    ) {
        update::<T, P>(timer, needs, peer_max_udp_payload);
    }
}
