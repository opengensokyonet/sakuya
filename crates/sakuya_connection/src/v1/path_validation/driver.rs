//! The path validation policy and its deadline in the connection driver.

use core::{marker::PhantomData, time::Duration};

use nitori_driver::{
    call::Composition,
    component::{ArgsOf, Build, Component, EndCause, PartList},
    driver::{ScopedNeed, ScopedOperation},
    id::Numbered,
    need::{Clock, EmptyPos, Mut, Pos, Ref, View, WakerOf},
    react::{Reaction, ReactionPoint},
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::list::List0;
use sakuya_recovery_v1::rtt::{INITIAL_RTT, RttEstimate, RttEstimator};

use crate::{
    clock::{ConnectionChoices, InstantOf},
    kind::{self, ConnectionPriority},
    part::{DriverComposition, DriverPart},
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
/// The timer's short loans and its existing fallback reaction.
#[doc(hidden)]
pub struct ValidationWakePlan<T, P>(PhantomData<fn() -> (T, P)>);

/// Short phases of the path-validation timer.
#[doc(hidden)]
pub trait ValidationWakePhases<T: Choices> {
    fn expire(&mut self) -> Option<ValidationNotice<InstantOf<T>>>;
    fn hold_fallback(&mut self, when: InstantOf<T>);
    fn notify_concluded(&mut self);
    fn notify_challenge(&mut self);
    fn clear(&mut self);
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
    L: PartList<L> + DriverComposition<Composition: Composition>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
    ValidationWakePlan<T, P>: ScopedOperation<L::Composition, kind::LinkPath<T, P>>,
    for<'a> <ValidationWakePlan<T, P> as ScopedOperation<L::Composition, kind::LinkPath<T, P>>>::View<'a>:
        ValidationWakePhases<T>,
{
    type Needs = ScopedNeed<L::Composition, kind::LinkPath<T, P>, ValidationWakePlan<T, P>>;

    fn wake<I: Pos>(mut phases: View<'_, Self::Needs, I>) {
        match phases.expire() {
            Some(ValidationNotice::Failed { hold_fallback_at }) => {
                if let Some(when) = hold_fallback_at {
                    phases.hold_fallback(when);
                }
                phases.notify_concluded();
            }
            Some(ValidationNotice::ChallengeDue) => phases.notify_challenge(),
            None => {}
        }
    }

    fn end<I: Pos>(mut phases: View<'_, Self::Needs, I>, _: EndCause<'_, ()>) {
        phases.clear();
    }
}

/// Apply a validation deadline and rearm before publishing its result.
#[doc(hidden)]
pub fn expire_validation<T: Choices<Clock: 'static>>(
    validation: &mut PathValidationOf<T>,
    ::nitori_hetero::list_pat![table, waker, clock]: View<'_, TimerNeeds<T>, EmptyPos>,
    role: &Role<T>,
) -> Option<ValidationNotice<InstantOf<T>>> {
    if table.get(&waker).is_some() {
        return None;
    }
    let armed = validation.armed?;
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
    if failed {
        Some(ValidationNotice::Failed {
            hold_fallback_at: (*role == LinkPathRole::Active).then_some(now),
        })
    } else if challenge {
        Some(ValidationNotice::ChallengeDue)
    } else {
        None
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

/// The link-path loans used by the validation timing reaction.
#[doc(hidden)]
pub struct ValidationTimingPlan<T, P>(PhantomData<fn() -> (T, P)>);

/// Short phases of a validation retiming.
#[doc(hidden)]
pub trait ValidationTimingPhases<T: Choices> {
    fn retime(&mut self, max_ack_delay: Option<Duration>) -> Option<InstantOf<T>>;
    fn hold_fallback(&mut self, when: InstantOf<T>);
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

type ValidationTimingTypes<T, P, Q> = fn() -> (T, P, Q);

#[doc(hidden)]
pub struct UpdateValidationTiming<T, P, Q>(PhantomData<ValidationTimingTypes<T, P, Q>>);

#[doc(hidden)]
pub fn validation_needs_rtt<T: Choices>(validation: &PathValidationOf<T>) -> bool {
    validation.untimed_attempt().is_some()
}

impl<T, P, Q> Reaction<ValidationTimingChanged> for UpdateValidationTiming<T, P, Q>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    Q: Composition,
    ValidationTimingPlan<T, P>: ScopedOperation<Q, kind::LinkPath<T, P>>,
    for<'a> <ValidationTimingPlan<T, P> as ScopedOperation<Q, kind::LinkPath<T, P>>>::View<'a>:
        ValidationTimingPhases<T>,
{
    type Needs = ScopedNeed<Q, kind::LinkPath<T, P>, ValidationTimingPlan<T, P>>;

    fn run<I: Pos>(mut phases: View<'_, Self::Needs, I>, max_ack_delay: Option<Duration>) {
        if let Some(when) = phases.retime(max_ack_delay) {
            phases.hold_fallback(when);
        }
    }
}

type ValidationRetiming<T> = ::nitori_hetero::List![
    Mut<PathValidationOf<T>>,
    Ref<ConnectionMigrationOf<T>>,
    Ref<RecoveryThresholds>,
    Ref<Role<T>>,
    Mut<Table<T>>,
    WakerOf<PathValidationOf<T>>,
    Clock<ClockOf<T>>,
];

/// Retime the validation and return the new fallback deadline, if needed.
#[doc(hidden)]
pub fn retime_validation<T: Choices<Clock: 'static>>(
    ::nitori_hetero::list_pat![validation, migration, thresholds, role, table, waker, clock]: View<
        '_,
        ValidationRetiming<T>,
        EmptyPos,
    >,
    rtts: ValidationRtts,
    max_ack_delay: Option<Duration>,
) -> Option<InstantOf<T>>
where
    MigrationPolicyOf<T>: MigrationPolicy<
            <T::Link as sakuya_link::Link>::Local,
            <T::Link as sakuya_link::Link>::Peer,
            InstantOf<T>,
        >,
{
    let mut hold_fallback_at = None;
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
            hold_fallback_at = validation.abandon_at();
        }
    }
    update_timer::<T>(validation, table, &waker);
    hold_fallback_at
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
        ($q:ty, $choices:ty, $parts:ty, $timing:ty)
    ) => {
        $($callback)+! {
            $($state)* => [
                reaction [FireValidationTimingChanged] [ValidationTimingFiring]
                    point [$crate::v1::path_validation::ValidationTimingChanged]
                    on [$crate::kind::LinkPath<$choices, $parts>] from_scoped shares {
                        [$crate::__v1_path_validation_reactions]($q, $choices, $parts, $timing)
                    }
            ]
        }
    };
    (
        reactions [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty, $timing:ty)
    ) => {
        $($callback)+! {
            $($state)* => [
                [$crate::v1::path_validation::UpdateValidationTiming<$choices, $parts, $q>] with [$timing]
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
            NotifyPathValidationConcluded on Link: [Mut<LogicalPathInput<<Choices as ConnectionChoices>::Link, <Choices as MakerChoices>::Receiver>>];
            NotifyPathChallengeDue on Link: [Mut<DriverLinkPathPlannerOf<Choices, Protocol>>];
        }

        #[doc(hidden)]
        pub type $component = $crate::v1::path_validation::ValidationWakePlan<$choices, $parts>;
        #[doc(hidden)]
        pub type $timing = $crate::v1::path_validation::ValidationTimingPlan<$choices, $parts>;
        $crate::__v1_bind_loan_scope! {
            @plan $q, $crate::kind::Connection<$choices, $parts>, $crate::kind::LinkPath<$choices, $parts>;
            $component, pub ValidationWakeLoan;
            depth [{
                use ::nitori_driver::driver::PlanDepth;
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                let role = <$role_changed as PlanDepth<$q, Link>>::DEPTH;
                let concluded = <NotifyPathValidationConcluded as PlanDepth<$q, Link>>::DEPTH;
                let challenge = <NotifyPathChallengeDue as PlanDepth<$q, Link>>::DEPTH;
                let deepest = if concluded > role { concluded } else { role };
                1 + if challenge > deepest { challenge } else { deepest }
            }]
        }
        $crate::__v1_bind_loan_scope! {
            @plan $q, $crate::kind::Connection<$choices, $parts>, $crate::kind::LinkPath<$choices, $parts>;
            $timing, pub ValidationTimingLoan;
            depth [1 + <$role_changed as ::nitori_driver::driver::PlanDepth<
                $q, $crate::kind::LinkPath<$choices, $parts>,
            >>::DEPTH]
        }

        impl $crate::v1::path_validation::ValidationWakePhases<$choices> for ValidationWakeLoan<'_> {
            fn expire(&mut self) -> Option<$crate::v1::path_validation::ValidationNotice<$crate::clock::InstantOf<$choices>>> {
                use ::nitori_driver::{driver::{ScopedOperation, expect_live_plan}, nitori_hetero::{list, list_pat}};
                type Kind = $crate::kind::LinkPath<$choices, $parts>;
                let result = <PathValidationInputs as ScopedOperation<$q, Kind>>::lend(
                    self.root.reborrow(), &self.at, self.context, |list_pat![state, table, waker, clock, role]| {
                        $crate::v1::path_validation::expire_validation::<$choices>(state, list![table, waker, clock], role)
                    },
                );
                expect_live_plan::<Kind, PathValidationInputs, _>(result, "validation wake")
            }

            fn hold_fallback(&mut self, when: $crate::clock::InstantOf<$choices>) {
                ValidationTimingLoan::hold_fallback_at(self.root.reborrow(), &self.at, self.context, when);
            }

            $crate::__v1_bind_path_validation!(@notify $q, $choices, $parts;
                notify_concluded, NotifyPathValidationConcluded, $concluded, $concluded_loan);
            $crate::__v1_bind_path_validation!(@notify $q, $choices, $parts;
                notify_challenge, NotifyPathChallengeDue, $challenge, $challenge_loan);

            fn clear(&mut self) {
                use ::nitori_driver::{driver::{ScopedOperation, expect_live_plan}, nitori_hetero::list_pat};
                type Kind = $crate::kind::LinkPath<$choices, $parts>;
                let result = <PathValidationInputs as ScopedOperation<$q, Kind>>::lend(
                    self.root.reborrow(), &self.at, self.context,
                    |list_pat![_, table, waker, _, _]| { table.clear(&waker); },
                );
                expect_live_plan::<Kind, PathValidationInputs, _>(result, "validation timer end");
            }
        }

        impl ValidationTimingLoan<'_> {
            fn hold_fallback_at(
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

        impl $crate::v1::path_validation::ValidationTimingPhases<$choices> for ValidationTimingLoan<'_> {
            fn retime(&mut self, max_ack_delay: Option<::core::time::Duration>) -> Option<$crate::clock::InstantOf<$choices>> {
                use ::nitori_driver::{driver::{ScopedOperation, child_key_step, expect_live_plan}, nitori_hetero::list_pat};
                use $crate::v1::path_validation::{ValidationRtts, validation_needs_rtt, retime_validation};

                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                type Kind = $crate::kind::LinkPath<$choices, $parts>;

                let needs_rtt = <ReadValidationNeedsRtt as ScopedOperation<$q, Kind>>::lend(
                    self.root.reborrow(), &self.at, self.context, validation_needs_rtt::<$choices>,
                );
                let needs_rtt = expect_live_plan::<Kind, ReadValidationNeedsRtt, _>(needs_rtt, "validation retiming");
                let mut rtts = ValidationRtts::default();
                if needs_rtt {
                    let read = <ValidationRttInputs as ScopedOperation<$q, Kind>>::lend(
                        self.root.reborrow(), &self.at, self.context, |list_pat![own, roles, recoveries]| {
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
                    );
                    expect_live_plan::<Kind, ValidationRttInputs, _>(read, "validation RTT scan");
                }

                let result = <ValidationTimingInputs as ScopedOperation<$q, Kind>>::lend(
                    self.root.reborrow(), &self.at, self.context,
                    |inputs| retime_validation::<$choices>(inputs, rtts, max_ack_delay),
                );
                expect_live_plan::<Kind, ValidationTimingInputs, _>(result, "validation retiming")
            }

            fn hold_fallback(&mut self, when: $crate::clock::InstantOf<$choices>) {
                Self::hold_fallback_at(self.root.reborrow(), &self.at, self.context, when);
            }
        }
    };
    (@notify $q:ty, $choices:ty, $parts:ty; $method:ident, $plan:ty, $reaction:ty, $loan:ty) => {
        fn $method(&mut self) {
            use ::nitori_driver::driver::{ScopedOperation, ShortReaction, expect_live_plan};
            type Kind = $crate::kind::LinkPath<$choices, $parts>;
            let result = <$plan as ScopedOperation<$q, Kind>>::lend(
                self.root.reborrow(), &self.at, self.context, |input| {
                    ShortReaction::<$reaction>::HANDLE.fire(<$loan>::from_fields(input), ());
                },
            );
            expect_live_plan::<Kind, $plan, _>(result, "validation notification");
        }
    };
}
