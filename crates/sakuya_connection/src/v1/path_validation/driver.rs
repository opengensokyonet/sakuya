//! The path validation policy and its deadline in the connection driver.

use core::{marker::PhantomData, time::Duration};

use nitori_driver::{
    component::{ArgsOf, Build, Component, ComponentView, EndCause, PartList},
    id::Numbered,
    need::{Clock, EmptyPos, Mut, Need, Pos, View, WakerOf},
    react::{Reaction, ReactionPoint},
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::list::List0;
use sakuya_recovery_v1::rtt::{INITIAL_RTT, RttEstimate, RttEstimator};

use crate::{
    clock::{ConnectionChoices, InstantOf},
    kind::{self, ConnectionPriority},
    part::DriverPart,
    role::LinkPathRole,
    share::LogicalPathKeys,
    v1::{
        Choices, DriverConnectionArgs, Part,
        component_events::{PathChallengePendingChanged, PathValidationConcluded},
        migration::{
            ConnectionMigration, MigrationPolicy, PathChallengeContext,
            rules::ConnectionMigrationOf,
        },
        pto::driver::RecoveryThresholds,
        recovery::driver::RecoveryRtt,
        spaces::DEFAULT_MAX_ACK_DELAY,
        state_choices::MigrationPolicyOf,
    },
};

use super::{PathValidation, PathValidationOf, pto_of};

#[doc(hidden)]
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
type TimerNeeds<T> = ::nitori_driver::nitori_hetero::List![
    Mut<Table<T>>,
    WakerOf<PathValidationOf<T>>,
    Clock<ClockOf<T>>
];
#[doc(hidden)]
pub struct ValidationNeeds<T>(PhantomData<fn() -> T>);

#[doc(hidden)]
pub struct ValidationFields<'a, T: Choices<Clock: 'static>> {
    pub timer: View<'a, TimerNeeds<T>, EmptyPos>,
    pub role: &'a Role<T>,
    pub notice: &'a mut Option<ValidationNotice<InstantOf<T>>>,
}

impl<T: Choices<Clock: 'static>> Need for ValidationNeeds<T> {
    type View<'a, I: Pos> = ValidationFields<'a, T>;
}

#[doc(hidden)]
pub enum ValidationNotice<I> {
    Failed { hold_fallback_at: Option<I> },
    ChallengeDue,
}

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::LinkPath<T, P>> for PathValidationOf<T>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        start: &mut kind::LinkPathBuildStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        let mut validation = Self::default();
        if start.initial.role == LinkPathRole::Candidate {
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
    type Needs = ValidationNeeds<T>;

    fn wake<I: Pos>(view: ComponentView<'_, Self, Self::Needs, I>) {
        let ComponentView {
            state: validation,
            needs,
        } = view;
        let ::nitori_driver::nitori_hetero::list_pat![table, waker, clock] = needs.timer;
        if table.get(&waker).is_some() {
            return;
        }
        let Some(armed) = validation.armed else {
            return;
        };
        let now = clock.now().max(armed);
        let (failed, challenge) = if matches!(
            needs.role,
            LinkPathRole::Closing(_) | LinkPathRole::Draining(_)
        ) {
            validation.dropped();
            (false, false)
        } else if validation.deadline().is_some_and(|at| at <= now) {
            let failed = validation.expired(now);
            (failed, validation.is_due())
        } else {
            (false, false)
        };
        update_timer::<T>(validation, table, &waker);
        if failed {
            *needs.notice = Some(ValidationNotice::Failed {
                hold_fallback_at: (*needs.role == LinkPathRole::Active).then_some(now),
            });
        } else if challenge {
            *needs.notice = Some(ValidationNotice::ChallengeDue);
        }
    }

    fn end<I: Pos>(view: ComponentView<'_, Self, Self::Needs, I>, _: EndCause<'_, ()>) {
        let ::nitori_driver::nitori_hetero::list_pat![table, waker, _] = view.needs.timer;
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

#[doc(hidden)]
pub struct ValidationTimingNeeds<T>(PhantomData<fn() -> T>);

#[doc(hidden)]
pub struct ValidationTimingFields<'a, T: Choices<Clock: 'static>> {
    pub validation: &'a mut PathValidationOf<T>,
    pub migration: &'a ConnectionMigrationOf<T>,
    pub thresholds: &'a RecoveryThresholds,
    pub role: &'a Role<T>,
    pub rtts: ValidationRtts,
    pub timer: View<'a, TimerNeeds<T>, EmptyPos>,
    pub hold_fallback_at: &'a mut Option<InstantOf<T>>,
}

impl<T: Choices<Clock: 'static>> Need for ValidationTimingNeeds<T> {
    type View<'a, I: Pos> = ValidationTimingFields<'a, T>;
}

#[derive(Default)]
#[doc(hidden)]
pub struct ValidationRtts {
    own: Option<RttEstimate>,
    active: Option<RttEstimate>,
}

impl ValidationRtts {
    pub fn record<I, R: RttEstimator<I>>(&mut self, rtt: &RecoveryRtt<R>, own: bool, active: bool) {
        let estimate = rtt.0.estimate();
        if own {
            self.own = Some(estimate);
        }
        if active {
            self.active = Some(estimate);
        }
    }
}

#[doc(hidden)]
pub struct UpdateValidationTiming<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P> UpdateValidationTiming<T, P>
where
    T: Choices,
{
    pub fn needs_rtt(validation: &PathValidationOf<T>) -> bool {
        validation.untimed_attempt().is_some()
    }
}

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
    type Needs = ValidationTimingNeeds<T>;

    fn run<I: Pos>(needs: View<'_, Self::Needs, I>, max_ack_delay: Option<Duration>) {
        let ValidationTimingFields {
            validation,
            migration,
            thresholds,
            role,
            rtts,
            timer,
            hold_fallback_at,
        } = needs;
        let ::nitori_driver::nitori_hetero::list_pat![table, waker, clock] = timer;
        if let Some(attempt) = validation.untimed_attempt() {
            let delay = max_ack_delay.unwrap_or(DEFAULT_MAX_ACK_DELAY);
            let granularity = thresholds.0.granularity();
            let initial_pto = pto_of(&RttEstimate::initial(INITIAL_RTT), granularity, delay);
            let path_pto = rtts.own.map(|rtt| pto_of(&rtt, granularity, delay));
            let active_pto = rtts.active.map(|rtt| pto_of(&rtt, granularity, delay));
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
            if *role == LinkPathRole::Active {
                *hold_fallback_at = validation.abandon_at();
            }
        }
        update_timer::<T>(validation, table, &waker);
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
        _: View<'_, List0, I>,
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

/// Declares the validation timing reaction at one link path.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_path_validation_reactions {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($choices:ty, $parts:ty, $timing:ty)
    ) => {
        $($callback)+! {
            $($state)* => [
                reaction [FireValidationTimingChanged] [ValidationTimingFiring]
                    point [$crate::v1::path_validation::ValidationTimingChanged]
                    on [$crate::kind::LinkPath<$choices, $parts>] from_scoped shares {
                        [$crate::__v1_path_validation_reactions]($choices, $parts, $timing)
                    }
            ]
        }
    };
    (
        reactions [$($callback:tt)+] ($($state:tt)*)
        ($choices:ty, $parts:ty, $timing:ty)
    ) => {
        $($callback)+! {
            $($state)* => [
                [$crate::v1::path_validation::UpdateValidationTiming<$choices, $parts>] with [$timing]
            ]
        }
    };
}

/// Binds validation and retiming, releasing the current link path before visiting its fallback.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_path_validation {
    (
        $q:ty, $choices:ty, $parts:ty, $row:ty,
        $component:ident, $timing:ident, $role_changed:ty,
        $concluded:ty, $concluded_loan:ty, $challenge:ty, $challenge_loan:ty $(,)?
    ) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            PathValidationInputs on Link: [List![
                Mut<PathValidationOf<Choices>>,
                Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
                WakerOf<PathValidationOf<Choices>>, Clock<ClockOf<Q>>,
                Ref<LinkPathRole<InstantOf<Choices>>>,
            ]];
            ReadValidationNeedsRtt on Link: [Ref<PathValidationOf<Choices>>];
            ValidationRttInputs on Link: [List![
                OwnKey<LinkIdOf<Choices>>,
                Under<KeyPhaseNumbers, Ref<LinkPathRole<InstantOf<Choices>>>>,
                Under<KeyPhaseNumbers, List![
                    Ref<RecoveryRtt<RttOf<Choices, Protocol>>>, OwnAddress<KeyAddress<Root, Recovery>>,
                ]>,
            ]];
            ValidationTimingInputs on Link: [List![
                Mut<PathValidationOf<Choices>>, Ref<ConnectionMigrationOf<Choices>>,
                Ref<RecoveryThresholds>, Ref<LinkPathRole<InstantOf<Choices>>>,
                Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
                WakerOf<PathValidationOf<Choices>>, Clock<ClockOf<Q>>,
            ]];
            ReadValidationFallback on Link: [List![
                Ref<ConnectionMigrationOf<Choices>>, Ref<RecoveryThresholds>, Clock<ClockOf<Q>>,
            ]];
            HoldValidationFallback on Link: [Under<KeyPhaseNumbers, Mut<LinkPathRole<InstantOf<Choices>>>>];
            NotifyPathValidationConcluded on Link: [Mut<LogicalPathInput<Transport, Receiver>>];
            NotifyPathChallengeDue on Link: [Mut<DriverLinkPathPlannerOf<Choices, Protocol>>];
        }

        #[doc(hidden)]
        pub struct $component;

        impl
            ::nitori_driver::call::BindComponent<
                $q,
                $crate::kind::LinkPath<$choices, $parts>,
                $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>,
                <$row as $crate::v1::LinkPathSlots>::path_validation,
            > for $component
        {
            fn bind<R>(
                mut root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>,
                    $crate::kind::LinkPath<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(
                    ::nitori_driver::component::ComponentView<
                        'a,
                        <$row as $crate::v1::LinkPathSlots>::path_validation,
                        $crate::v1::path_validation::ValidationNeeds<$choices>,
                        ::nitori_driver::need::EmptyPos,
                    >,
                ) -> R,
            ) -> Option<R> {
                use ::nitori_driver::{
                    component::ComponentView,
                    driver::{ScopedOperation, ShortReaction},
                    nitori_hetero::{list, list_pat},
                };
                use $crate::v1::path_validation::{ValidationFields, ValidationNotice};

                type Kind = $crate::kind::LinkPath<$choices, $parts>;
                let mut notice = None;
                let result = <PathValidationInputs as ScopedOperation<$q, Kind>>::lend(
                    root.reborrow(), at, context, |list_pat![state, table, waker, clock, role]| {
                        f(ComponentView {
                            state,
                            needs: ValidationFields {
                                timer: list![table, waker, clock],
                                role,
                                notice: &mut notice,
                            },
                        })
                    },
                )?;
                match notice {
                    Some(ValidationNotice::Failed { hold_fallback_at }) => {
                        if let Some(when) = hold_fallback_at {
                            $timing::hold_fallback(root.reborrow(), at, context, when);
                        }
                        <NotifyPathValidationConcluded as ScopedOperation<$q, Kind>>::lend(
                            root.reborrow(), at, context, |input| {
                                ShortReaction::<$concluded>::HANDLE
                                    .fire(<$concluded_loan>::from_fields(input), ());
                            },
                        )?;
                    }
                    Some(ValidationNotice::ChallengeDue) => {
                        <NotifyPathChallengeDue as ScopedOperation<$q, Kind>>::lend(
                            root.reborrow(), at, context, |planner| {
                                ShortReaction::<$challenge>::HANDLE
                                    .fire(<$challenge_loan>::from_fields(planner), ());
                            },
                        )?;
                    }
                    None => {}
                }
                Some(result)
            }
        }

        #[doc(hidden)]
        pub struct $timing;

        impl ::nitori_driver::driver::PlanDepth<$q, $crate::kind::LinkPath<$choices, $parts>>
            for $timing
        {
            const DEPTH: usize = 1 + <$role_changed as ::nitori_driver::driver::PlanDepth<
                $q,
                $crate::kind::LinkPath<$choices, $parts>,
            >>::DEPTH;
        }

        impl $timing {
            fn hold_fallback(
                mut root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>,
                    $crate::kind::LinkPath<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                when: $crate::clock::InstantOf<$choices>,
            ) {
                use ::nitori_driver::{
                    driver::{ScopedOperation, child_key_step},
                    nitori_hetero::list_pat,
                    structure::KeyAddress,
                };

                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                type Kind = $crate::kind::LinkPath<$choices, $parts>;
                let Some(path) = child_key_step::<Root, Path, _>(at.route()) else {
                    return;
                };
                let Some((fallback, until)) =
                    <ReadValidationFallback as ScopedOperation<$q, Kind>>::lend(
                        root.reborrow(), at, context, |list_pat![migration, thresholds, clock]| {
                            let fallback = migration.fallback()?;
                            let granularity = thresholds.0.granularity();
                            let until = clock.checked_add(when, granularity)?;
                            Some((fallback.clone(), until))
                        },
                    ).flatten()
                else {
                    return;
                };
                let target = KeyAddress::<Root, Root>::below::<Path, _, _>(
                    path.key.clone(),
                    KeyAddress::<Path, Path>::child::<Kind, _>(fallback.clone()),
                );
                let changed = <HoldValidationFallback as ScopedOperation<$q, Kind>>::lend(
                    root.reborrow(), at, context, |mut links| {
                        links.get_mut(&fallback).is_some_and(|role| {
                            $crate::v1::migration::rules::hold_fallback(role, until).is_some()
                        })
                    },
                );
                if changed == Some(true) {
                    // The fallback path was just borrowed to change its role.
                    <$role_changed as ScopedOperation<$q, Kind>>::lend(
                        root,
                        &target,
                        context,
                        |mut firing| firing.fire(()),
                    )
                    .flatten()
                    .expect("the live node must lend role_changed");
                }
            }
        }

        impl
            ::nitori_driver::call::BindLoan<
                $q,
                $crate::kind::LinkPath<$choices, $parts>,
                $crate::v1::path_validation::ValidationTimingNeeds<$choices>,
            > for $timing
        {
            fn bind<R>(
                mut root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>,
                    $crate::kind::LinkPath<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(
                    $crate::v1::path_validation::ValidationTimingFields<'a, $choices>,
                ) -> R,
            ) -> Option<R> {
                use ::nitori_driver::{
                    driver::{ScopedOperation, child_key_step},
                    nitori_hetero::{list, list_pat},
                };
                use $crate::v1::path_validation::{
                    UpdateValidationTiming, ValidationRtts, ValidationTimingFields,
                };

                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                type Kind = $crate::kind::LinkPath<$choices, $parts>;

                let needs_rtt = <ReadValidationNeedsRtt as ScopedOperation<$q, Kind>>::lend(
                    root.reborrow(), at, context, UpdateValidationTiming::<$choices, $parts>::needs_rtt,
                )?;
                let mut rtts = ValidationRtts::default();
                if needs_rtt {
                    <ValidationRttInputs as ScopedOperation<$q, Kind>>::lend(
                        root.reborrow(), at, context, |list_pat![own, roles, recoveries]| {
                            for (_, list_pat![rtt, address]) in recoveries.iter() {
                                let path = child_key_step::<Root, Path, _>(address.route())
                                    .expect("a recovery is below a logical path");
                                let link = child_key_step::<Path, Kind, _>(path.below)
                                    .expect("a recovery is below a link path").key;
                                let role = roles.get(link)
                                    .expect("a live recovery has a link path role");
                                rtts.record::<$crate::clock::InstantOf<$choices>, _>(
                                    rtt, link == &own, **role == $crate::role::LinkPathRole::Active,
                                );
                            }
                        },
                    )?;
                }

                let mut hold_fallback_at = None;
                let result = <ValidationTimingInputs as ScopedOperation<$q, Kind>>::lend(
                    root.reborrow(), at, context,
                    |list_pat![validation, migration, thresholds, role, table, waker, clock]| {
                        f(ValidationTimingFields {
                            validation,
                            migration,
                            thresholds,
                            role,
                            rtts,
                            timer: list![table, waker, clock],
                            hold_fallback_at: &mut hold_fallback_at,
                        })
                    },
                )?;
                if let Some(when) = hold_fallback_at {
                    Self::hold_fallback(root, at, context, when);
                }
                Some(result)
            }
        }
    };
}
