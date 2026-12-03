//! The path validation policy and its deadline in the connection driver.

use core::{marker::PhantomData, time::Duration};

use nitori_driver::{
    call::Composition,
    component::{ArgsOf, Build, Component, EndCause, PartList},
    id::Numbered,
    need::{
        At, Clock, EachChild, Fire, Members, Mut, OwnKey, Pos, Ref, SequentialNeeds, Under, View,
        WakerOf,
    },
    react::{Reaction, ReactionPoint},
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::{List, list::List0, list_pat};
use sakuya_recovery_v1::rtt::{INITIAL_RTT, RttEstimate, RttEstimator};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    kind::{self, ConnectionPriority},
    part::DriverPart,
    role::{LinkPathRole, LinkPathRoleChanged},
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, DriverConnectionArgs, Part,
        component_events::{PathChallengePendingChanged, PathValidationConcluded},
        key_phase::KeyPhaseNumbers,
        migration::{
            ConnectionMigration, MigrationPolicy, PathChallengeContext,
            rules::{ConnectionMigrationOf, hold_fallback},
        },
        pto::driver::RecoveryThresholds,
        recovery::{RttOf, driver::RecoveryRtt},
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

type Role<T> = LinkPathRole<InstantOf<T>>;
enum ValidationNotice<I> {
    Failed { hold_fallback_at: Option<I> },
    ChallengeDue,
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::LinkPath<T, P>>
    for PathValidationOf<T>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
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

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LinkPath<T, P>>
    for PathValidationOf<T>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Mut<PathValidationOf<T>>, Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>, WakerOf<PathValidationOf<T>>,
                Clock<<T as ConnectionChoices>::Clock>, Ref<LinkPathRole<InstantOf<T>>>,
            ],
            List![Ref<ConnectionMigrationOf<T>>, Ref<RecoveryThresholds>, Clock<<T as ConnectionChoices>::Clock>],
            EachChild<KeyPhaseNumbers, LinkPathRole<InstantOf<T>>, SequentialNeeds<List![
                Mut<LinkPathRole<InstantOf<T>>>, Fire<LinkPathRoleChanged>,
            ]>>,
            Fire<PathValidationConcluded>,
            Fire<PathChallengePendingChanged>,
        ],
    >;

    fn wake<I: Pos>(needs: View<'_, Self::Needs, I>) {
        let (notice, next) = needs.next(|list_pat![validation, table, waker, clock, role]| {
            expire_validation::<T>(validation, table, waker, clock, role)
        });
        match notice {
            Some(ValidationNotice::Failed { hold_fallback_at }) => {
                let (target, next) = if let Some(when) = hold_fallback_at {
                    next.next(|list_pat![migration, thresholds, clock]| {
                        fallback_target::<T>(migration, thresholds, clock, when)
                    })
                } else {
                    (None, next.skip())
                };
                let next = if let Some((fallback, until)) = target {
                    next.next(|links| hold_validation_fallback::<T, _>(links, &fallback, until))
                        .1
                } else {
                    next.skip()
                };
                next.next(|mut firing| firing.fire(()));
            }
            Some(ValidationNotice::ChallengeDue) => {
                next.skip().skip().skip().next(|mut firing| firing.fire(()));
            }
            None => {}
        }
    }

    fn end<I: Pos>(needs: View<'_, Self::Needs, I>, _: EndCause<'_, ()>) {
        needs.next(|list_pat![_, table, waker, _, _]| table.clear(&waker));
    }
}

/// Apply a validation deadline and rearm before publishing its result.
fn expire_validation<T: Choices<Clock: 'static>>(
    validation: &mut PathValidationOf<T>,
    table: &mut TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>,
    waker: nitori_driver::need::ComponentWaker,
    clock: &nitori_driver::need::LentClock<<T as ConnectionChoices>::Clock>,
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
    timers: &mut TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>,
    waker: &nitori_driver::need::ComponentWaker,
) {
    validation.armed = validation.deadline();
    if let Some(at) = validation.armed {
        timers.set(at, waker, ConnectionPriority::Timer);
    } else {
        timers.clear(waker);
    }
}

#[derive(Default)]
struct ValidationRtts {
    own: Option<RttEstimate>,
    active: Option<RttEstimate>,
}

impl ValidationRtts {
    fn record<I, R: RttEstimator<I>>(&mut self, rtt: &RecoveryRtt<R>, own: bool, active: bool) {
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

#[nitori_driver::export_needs(export)]
impl<T, P, Q> Reaction<ValidationTimingChanged> for UpdateValidationTiming<T, P, Q>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
    RttOf<T, P>: 'static,
    MigrationPolicyOf<T>: MigrationPolicy<
            <T::Link as sakuya_link::Link>::Local,
            <T::Link as sakuya_link::Link>::Peer,
            InstantOf<T>,
        >,
{
    type Needs = SequentialNeeds<
        List![
            Ref<PathValidationOf<T>>,
            List![
                OwnKey<LinkIdOf<T>>,
                Under<KeyPhaseNumbers, List![
                    At<LinkPathRole<InstantOf<T>>, List![
                        OwnKey<LinkIdOf<T>>, Ref<LinkPathRole<InstantOf<T>>>,
                    ]>,
                    Ref<RecoveryRtt<RttOf<T, P>>>,
                ]>,
            ],
            List![
                Mut<PathValidationOf<T>>, Ref<ConnectionMigrationOf<T>>,
                Ref<RecoveryThresholds>, Ref<LinkPathRole<InstantOf<T>>>,
                Mut<nitori_driver_timer::TimerTable<
                    nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>
                >>,
                WakerOf<PathValidationOf<T>>, Clock<nitori_driver::call::ClockOf<Q>>,
            ],
            List![
                Ref<ConnectionMigrationOf<T>>, Ref<RecoveryThresholds>,
                Clock<nitori_driver::call::ClockOf<Q>>,
            ],
            EachChild<KeyPhaseNumbers, LinkPathRole<InstantOf<T>>, SequentialNeeds<List![
                Mut<LinkPathRole<InstantOf<T>>>, Fire<LinkPathRoleChanged>,
            ]>>,
        ],
    >;

    fn run<I: Pos>(needs: View<'_, Self::Needs, I>, max_ack_delay: Option<Duration>) {
        let (needs_rtt, next) = needs.next(|validation| validation.untimed_attempt().is_some());
        // Read each Recovery's owning role in the same loan as its RTT.
        let (rtts, next) = if needs_rtt {
            next.next(|list_pat![own, recoveries]| {
                let mut rtts = ValidationRtts::default();
                for (_, list_pat![list_pat![link, role], rtt]) in recoveries.iter() {
                    rtts.record::<InstantOf<T>, _>(
                        rtt,
                        link == &own,
                        **role == LinkPathRole::Active,
                    );
                }
                rtts
            })
        } else {
            (ValidationRtts::default(), next.skip())
        };
        let (when, next) = next.next(|fields| retime_validation::<T>(fields, rtts, max_ack_delay));
        if let Some(when) = when {
            let (target, next) = next.next(|list_pat![migration, thresholds, clock]| {
                fallback_target::<T>(migration, thresholds, clock, when)
            });
            if let Some((fallback, until)) = target {
                next.next(|links| hold_validation_fallback::<T, _>(links, &fallback, until));
            }
        }
    }
}

/// Retime the validation and return the new fallback deadline, if needed.
fn retime_validation<T: Choices<Clock: 'static>>(
    list_pat![validation, migration, thresholds, role, table, waker, clock]: List![
        &mut PathValidationOf<T>,
        &ConnectionMigrationOf<T>,
        &RecoveryThresholds,
        &Role<T>,
        &mut TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>,
        nitori_driver::need::ComponentWaker,
        &nitori_driver::need::LentClock<<T as ConnectionChoices>::Clock>,
    ],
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

fn fallback_target<T: Choices<Clock: 'static>>(
    migration: &ConnectionMigrationOf<T>,
    thresholds: &RecoveryThresholds,
    clock: &nitori_driver::need::LentClock<<T as ConnectionChoices>::Clock>,
    when: InstantOf<T>,
) -> Option<(LinkIdOf<T>, InstantOf<T>)> {
    let fallback = migration.fallback()?;
    let until = clock.checked_add(when, thresholds.0.granularity())?;
    Some((fallback.clone(), until))
}

type HoldFallback<T> = EachChild<
    KeyPhaseNumbers,
    LinkPathRole<InstantOf<T>>,
    SequentialNeeds<List![Mut<LinkPathRole<InstantOf<T>>>, Fire<LinkPathRoleChanged>,]>,
>;

fn hold_validation_fallback<T: Choices, I: Pos>(
    mut links: View<'_, HoldFallback<T>, I>,
    fallback: &LinkIdOf<T>,
    until: InstantOf<T>,
) {
    // EachChild targets LinkPaths, whose storage key is the link identifier.
    // The generic reaction position exposes that key as ScopeSource::Key.
    let key = (fallback as &dyn core::any::Any)
        .downcast_ref()
        .expect("the link-path scope uses link identifiers");
    let _ = links.with_key(key, |child| {
        let (changed, next) = child.next(|role| hold_fallback(role, until).is_some());
        if changed {
            next.next(|mut firing| firing.fire(()));
        }
    });
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for ConnectionMigrationOf<T>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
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

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for ConnectionMigrationOf<T>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

/// Binds validation and retiming to the current link and its fallback.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_path_validation {
    ($q:ty, $choices:ty, $parts:ty, $component:ident $(,)?) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            reactions [V1Owner: [
                Link: [
                    $crate::v1::path_validation::ValidationTimingChanged =>
                        $crate::v1::path_validation::UpdateValidationTiming<Choices, Protocol, Q>,
                    LinkPathRoleChanged =>
                        $crate::v1::operations::UpdateLinkPathExpiry<Choices, LinkPathRoleChanged, Q>,
                    LinkPathRoleChanged =>
                        $crate::v1::operations::UpdatePlannerRole<Choices, Protocol, Q>,
                    $crate::v1::component_events::PathValidationConcluded =>
                        $crate::v1::operations::WakeValidation<Choices>,
                    $crate::v1::component_events::PathChallengePendingChanged =>
                        $crate::v1::operations::WakeLinkPlanner<Choices, Protocol>,
                ],
            ]];
            checks [
                const _: fn() = ::nitori_driver::driver::check_reactions::<
                    Q, Link, $crate::v1::path_validation::ValidationTimingChanged,
                    List![$crate::v1::path_validation::UpdateValidationTiming<Choices, Protocol, Q>],
                >;
                const _: fn() = ::nitori_driver::driver::check_reactions::<
                    Q, Link, LinkPathRoleChanged,
                    List![
                        $crate::v1::operations::UpdateLinkPathExpiry<Choices, LinkPathRoleChanged, Q>,
                        $crate::v1::operations::UpdatePlannerRole<Choices, Protocol, Q>,
                    ],
                >;
                const _: fn() = ::nitori_driver::driver::check_reactions::<
                    Q, Link, $crate::v1::component_events::PathValidationConcluded,
                    List![$crate::v1::operations::WakeValidation<Choices>],
                >;
                const _: fn() = ::nitori_driver::driver::check_reactions::<
                    Q, Link, $crate::v1::component_events::PathChallengePendingChanged,
                    List![$crate::v1::operations::WakeLinkPlanner<Choices, Protocol>],
                >;
                const _: fn() = ::nitori_driver::driver::check_reactions::<
                    Q, Link, SendIntentsUnfulfilled<Choices, Protocol>, List![],
                >;
            ];
            pub $component on Link: [SequentialNeeds<List![
                List![
                    Mut<PathValidationOf<Choices>>,
                    Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
                    WakerOf<PathValidationOf<Choices>>, Clock<ClockOf<Q>>,
                    Ref<LinkPathRole<InstantOf<Choices>>>,
                ],
                List![Ref<ConnectionMigrationOf<Choices>>, Ref<RecoveryThresholds>, Clock<ClockOf<Q>>],
                EachChild<KeyPhaseNumbers, LinkPathRole<InstantOf<Choices>>, SequentialNeeds<List![
                    Mut<LinkPathRole<InstantOf<Choices>>>, Fire<LinkPathRoleChanged>,
                ]>>,
                Fire<$crate::v1::component_events::PathValidationConcluded>,
                Fire<$crate::v1::component_events::PathChallengePendingChanged>,
            ]>];
            FireValidationTimingChanged on Link: [Fire<$crate::v1::path_validation::ValidationTimingChanged>];
            FirePathValidationConcluded on Link: [Fire<$crate::v1::component_events::PathValidationConcluded>];
        }
    };
}
