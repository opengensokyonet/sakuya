//! The path validation policy and its deadline in the connection driver.

use core::{marker::PhantomData, time::Duration};

use frunk_core::{HList, hlist::HNil, hlist_pat};
use nitori_driver::{
    component::{ArgsOf, Build, Component, ComponentView, EndCause, PartList},
    id::Numbered,
    need::{
        At, Cap, Clock, Members, Mut, OneAtATime, OwnKey, Plus, Pos, Ref, Under, View, WakerOf,
    },
    react::{Reaction, ReactionPoint},
};
use nitori_driver_timer::TimerTable;
use sakuya_recovery_v1::rtt::{INITIAL_RTT, RttEstimate, RttEstimator};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    kind::{self, ConnectionPriority},
    part::DriverPart,
    role::{LinkPathRole, LinkPathRoleChanged},
    share::LogicalPathKeys,
    v1::{
        Choices, DriverConnectionArgs, Part,
        component_events::{PathChallengePendingChanged, PathValidationConcluded},
        migration::{
            ConnectionMigration, MigrationPolicy, PathChallengeContext,
            rules::{ConnectionMigrationOf, hold_fallback},
        },
        pto::driver::RecoveryThresholds,
        recovery::{RttOf, driver::RecoveryRtt},
        spaces::{DEFAULT_MAX_ACK_DELAY, driver::PacketNumbers},
        state_choices::MigrationPolicyOf,
    },
};

use super::{PathValidation, PathValidationOf, pto_of};

pub struct ValidationTimingChanged;

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct PathValidation;
    #[derive(nitori_driver::id::Numbered)]
    pub struct ConnectionMigration;
    #[derive(nitori_driver::id::Numbered)]
    pub struct PathChallengePendingChanged;
    #[derive(nitori_driver::id::Numbered)]
    pub struct PathValidationConcluded;
    #[derive(nitori_driver::id::Numbered)]
    pub struct ValidationTimingChanged;
}

impl<I> Numbered for PathValidation<I> {
    type Number = <number::PathValidation as Numbered>::Number;
}
impl<M, L, P> Numbered for ConnectionMigration<M, L, P> {
    type Number = <number::ConnectionMigration as Numbered>::Number;
}

impl Numbered for PathChallengePendingChanged {
    type Number = <number::PathChallengePendingChanged as Numbered>::Number;
}
impl ReactionPoint for PathChallengePendingChanged {
    type Payload<'a> = ();
}

impl Numbered for PathValidationConcluded {
    type Number = <number::PathValidationConcluded as Numbered>::Number;
}
impl ReactionPoint for PathValidationConcluded {
    type Payload<'a> = ();
}

impl Numbered for ValidationTimingChanged {
    type Number = <number::ValidationTimingChanged as Numbered>::Number;
}
impl ReactionPoint for ValidationTimingChanged {
    type Payload<'a> = Option<Duration>;
}

type ClockOf<T> = <T as ConnectionChoices>::Clock;
type Table<T> = TimerTable<ClockOf<T>, ConnectionPriority>;
type Role<T> = LinkPathRole<InstantOf<T>>;
type TimerNeeds<T> = HList![
    Mut<Table<T>>,
    WakerOf<PathValidationOf<T>>,
    Clock<ClockOf<T>>
];
type Due<T> = HList![TimerNeeds<T>, Ref<Role<T>>];
type KeepRole<T> = HList![OwnKey<LinkIdOf<T>>, Mut<Role<T>>];
type HoldMembers<T> = Under<
    PacketNumbers,
    OneAtATime<At<Role<T>, Plus<HList![KeepRole<T>, Cap<LinkPathRoleChanged>]>>>,
>;
type Hold<T> = HList![
    Ref<ConnectionMigrationOf<T>>,
    Ref<RecoveryThresholds>,
    Clock<ClockOf<T>>,
    HoldMembers<T>
];

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::LinkPath<T, P>> for PathValidationOf<T>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        start: &mut kind::LinkPathStart<T::Link, InstantOf<T>>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, HNil, I>,
    ) -> Self {
        let mut validation = Self::default();
        if start.role == LinkPathRole::Candidate {
            let _ = validation.challenge_due();
        }
        validation
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::LinkPath<T, P>> for PathValidationOf<T>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = Plus<
        HList![
            Due<T>,
            Hold<T>,
            Cap<PathValidationConcluded>,
            Cap<PathChallengePendingChanged>
        ],
    >;

    fn wake<I: Pos>(view: ComponentView<'_, Self, Self::Needs, I>) {
        let frunk_core::hlist::HCons {
            head: validation,
            tail: mut needs,
        } = view;
        let (failed, challenge, now, active) = {
            let hlist_pat![hlist_pat![table, waker, clock], role] = needs.take::<Due<T>, _>();
            if table.get(&waker).is_some() {
                return;
            }
            let Some(armed) = validation.armed else {
                return;
            };
            let now = clock.now().max(armed);
            let (failed, challenge) =
                if matches!(role, LinkPathRole::Closing(_) | LinkPathRole::Draining(_)) {
                    validation.dropped();
                    (false, false)
                } else if validation.deadline().is_some_and(|at| at <= now) {
                    let failed = validation.expired(now);
                    (failed, validation.is_due())
                } else {
                    (false, false)
                };
            update_timer::<T>(validation, table, &waker);
            (failed, challenge, now, *role == LinkPathRole::Active)
        };
        if failed {
            if active {
                keep_fallback::<T, <<I::Inner as Pos>::Tail as Pos>::Head>(
                    needs.take::<Hold<T>, _>(),
                    now,
                );
            }
            needs.take::<Cap<PathValidationConcluded>, _>().fire(());
        } else if challenge {
            needs.take::<Cap<PathChallengePendingChanged>, _>().fire(());
        }
    }

    fn end<I: Pos>(view: ComponentView<'_, Self, Self::Needs, I>, _: EndCause<'_, ()>) {
        let frunk_core::hlist::HCons {
            tail: mut needs, ..
        } = view;
        let hlist_pat![hlist_pat![table, waker, _], _] = needs.take::<Due<T>, _>();
        table.clear(&waker);
    }
}

fn update_timer<T: Choices<Clock: 'static>>(
    validation: &mut PathValidationOf<T>,
    timers: &mut Table<T>,
    waker: &nitori_driver::need::ComponentWaker,
) {
    validation.armed = validation.deadline();
    if let Some(at) = validation.armed {
        timers.set(at, waker, ConnectionPriority::Timer);
    } else {
        timers.clear(waker);
    }
}

fn keep_fallback<T: Choices<Clock: 'static>, I: Pos>(
    hlist_pat![migration, thresholds, clock, mut paths]: View<'_, Hold<T>, I>,
    at: InstantOf<T>,
) {
    let Some(link) = migration.fallback() else {
        return;
    };
    let Some(until) = clock.checked_add(at, thresholds.0.granularity()) else {
        return;
    };
    paths.for_each_mut(|_, mut needs| {
        let hlist_pat![here, role] = needs.take::<KeepRole<T>, _>();
        if &here == link && hold_fallback(role, until).is_some() {
            needs.take::<Cap<LinkPathRoleChanged>, _>().fire(());
        }
    });
}

type RecoveryPtos<T, P> = Under<
    PacketNumbers,
    At<
        RecoveryRtt<RttOf<T, P>>,
        HList![
            Ref<RecoveryRtt<RttOf<T, P>>>,
            At<Role<T>, HList![OwnKey<LinkIdOf<T>>, Ref<Role<T>>]>,
        ],
    >,
>;
type Retiming<T, P> = HList![
    Mut<PathValidationOf<T>>,
    Ref<ConnectionMigrationOf<T>>,
    Ref<RecoveryThresholds>,
    OwnKey<LinkIdOf<T>>,
    Ref<Role<T>>,
    RecoveryPtos<T, P>,
    TimerNeeds<T>,
];

pub struct UpdateValidationTiming<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P> Reaction<ValidationTimingChanged> for UpdateValidationTiming<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    MigrationPolicyOf<T>: MigrationPolicy<
            <T::Link as sakuya_link::Link>::Local,
            <T::Link as sakuya_link::Link>::Peer,
            InstantOf<T>,
        >,
{
    type Needs = Plus<HList![Retiming<T, P>, Hold<T>]>;

    fn run<I: Pos>(mut needs: View<'_, Self::Needs, I>, max_ack_delay: Option<Duration>) {
        let abandon_at = {
            let hlist_pat![
                validation,
                migration,
                thresholds,
                own_link,
                own_role,
                rtts,
                hlist_pat![table, waker, clock]
            ] = needs.take::<Retiming<T, P>, _>();
            let mut hold_until = None;
            if let Some(attempt) = validation.untimed_attempt() {
                let delay = max_ack_delay.unwrap_or(DEFAULT_MAX_ACK_DELAY);
                let granularity = thresholds.0.granularity();
                let initial_pto = pto_of(&RttEstimate::initial(INITIAL_RTT), granularity, delay);
                let mut path_pto = None;
                let mut active_pto = None;
                for (_, hlist_pat![rtt, hlist_pat![link, role]]) in rtts.iter() {
                    let pto = pto_of(&rtt.0.estimate(), granularity, delay);
                    if link == &own_link {
                        path_pto = Some(pto);
                    }
                    if **role == LinkPathRole::Active {
                        active_pto = Some(pto);
                    }
                }
                let timing = migration.policy().challenge_timing(&PathChallengeContext {
                    attempt,
                    path_pto,
                    active_pto: active_pto.unwrap_or(initial_pto),
                    initial_pto,
                });
                validation.timed_with(
                    clock.now(),
                    timing.resend_after.max(path_pto.unwrap_or(initial_pto)),
                    timing.abandon_after,
                    |at, by| clock.checked_add(at, by),
                );
                if *own_role == LinkPathRole::Active {
                    hold_until = validation.abandon_at();
                }
            }
            update_timer::<T>(validation, table, &waker);
            hold_until
        };
        if let Some(at) = abandon_at {
            keep_fallback::<T, <<I::Inner as Pos>::Tail as Pos>::Head>(
                needs.take::<Hold<T>, _>(),
                at,
            );
        }
    }
}

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::LogicalPath<T, P>> for ConnectionMigrationOf<T>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut (),
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, HNil, I>,
    ) -> Self {
        Self::default()
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::LogicalPath<T, P>>
    for ConnectionMigrationOf<T>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
