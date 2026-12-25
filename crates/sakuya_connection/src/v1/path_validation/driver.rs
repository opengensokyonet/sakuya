//! The path validation policy and its deadline in the connection driver.

use core::{marker::PhantomData, time::Duration};

use nitori_driver::{
    call::Composition,
    component::{ArgsOf, Build, Component, EndCause, PartList},
    id::Numbered,
    need::{
        At, Clock, EachChild, Fire, Members, Mut, OwnAddress, OwnKey, Pos, Ref, Requests,
        SequentialNeeds, Under, View, WakerOf,
    },
    react::{NodeStarted, Reaction, ReactionPoint},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::{List, list, list::List0, list_pat};
use sakuya_recovery_v1::rtt::{INITIAL_RTT, RttEstimate, RttEstimator};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    kind::{self, ConnectionPriority, PathEntryKey},
    part::DriverPart,
    role::{ActiveLinkPath, LinkPathExpiryChanged, driver::LinkPathExpiry},
    share::{InitialLogicalPathKey, LogicalPathKeys},
    start::PartStarts,
    v1::{
        Choices, DriverConnectionArgs, Part,
        advancing::cancel_driver::HandshakeCancellation,
        close_request::DatagramAcceptance,
        component_events::{PathChallengePendingChanged, PathValidationConcluded},
        key_phase::KeyPhaseNumbers,
        migration::{
            ConnectionMigration, MigrationPolicy, PathChallengeContext, PathChallengeTiming,
            rules::{ConnectionMigrationOf, hold_fallback},
        },
        pto::driver::RecoveryThresholds,
        recovery::{RttOf, driver::RecoveryRtt},
        send::PendingProbePings,
        sending::LinkPathSendingLimits,
        spaces::DEFAULT_MAX_ACK_DELAY,
        state_choices::MigrationPolicyOf,
    },
};

use super::{PathValidation, PathValidationOf, PathValidationOutcome, pto_of};

#[doc(hidden)]
pub struct ValidationTimingChanged;

/// A link path's path validation reached a conclusion
/// (`ValidationOutcomeReached`), told with what it concluded
/// ([`PathValidationOutcome`]): a response validated the address, or the
/// address and the path's ability to carry 1200 bytes, or a validation
/// gave up. It is fired at the link path, once for each conclusion, as the
/// conclusion is reached, beside
/// [`PathValidationConcluded`](crate::v1::component_events::PathValidationConcluded);
/// the rules of connection migration act on the conclusion later.
pub struct ValidationOutcomeReached;

/// A link path of a logical path other than the initial one failed its
/// validation, with nothing to fall back to (`AdditionalPathValidationFailed`).
/// It is fired before the failed link path is removed, once, unless the
/// connection is closing. Its outcome is [`PathValidationOutcome::AddressFailed`]
/// or [`PathValidationOutcome::MinimumUnsupported`]. The part that abandons
/// the logical path can still observe its recovery state for the decision
/// on what to do if the address failure leaves no usable path.
pub struct AdditionalPathValidationFailed;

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
    #[derive(nitori_driver::id::Numbered)]
    pub struct ValidationOutcomeReached;
    #[derive(nitori_driver::id::Numbered)]
    pub struct AdditionalPathValidationFailed;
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

impl Numbered for ValidationOutcomeReached {
    type Number = <number::ValidationOutcomeReached as Numbered>::Number;
}
impl ReactionPoint for ValidationOutcomeReached {
    type Payload<'a> = PathValidationOutcome;
}

impl Numbered for AdditionalPathValidationFailed {
    type Number = <number::AdditionalPathValidationFailed as Numbered>::Number;
}
impl ReactionPoint for AdditionalPathValidationFailed {
    type Payload<'a> = PathValidationOutcome;
}

enum ValidationNotice<I> {
    Failed {
        hold_fallback_at: Option<I>,
        outcome: PathValidationOutcome,
    },
    /// The validation goes on.
    GoesOn {
        /// The instant it gives up at, when that was put off on the active
        /// link path.
        hold_fallback_at: Option<I>,
        challenge_due: bool,
    },
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::PathValidation<T, P>>
    for PathValidationOf<T>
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
        let mut validation = Self::default();
        let _ = validation.challenge_due();
        validation
    }
}

macro_rules! validation_wake_branches {
    ($($method:ident => [$($needs:tt)+];)+) => {
        type ValidationWakeNeeds<T, P> = SequentialNeeds<List![$($($needs)+),+]>;

        struct ValidationWake<'a, T: Choices<Clock: 'static>, P: LogicalPathKeys + 'static, I: Pos> {
            steps: View<'a, ValidationWakeNeeds<T, P>, I>,
        }

        crate::__v1_receive_branches! {
            @access [impl<T: Choices<Clock: 'static>, P: LogicalPathKeys + 'static, I: Pos> ValidationWake<'_, T, P, I>]
                [<I as Pos>::Inner] [];
            $($method => [$($needs)+];)+
        }

        #[nitori_driver::export_needs(export)]
        impl<T, P, L, Layout>
            Component<DriverPart<Part, T, P, Layout>, L, kind::PathValidation<T, P>>
            for PathValidationOf<T>
        where
            T: Choices<Clock: 'static>,
            P: LogicalPathKeys + 'static,
            L: PartList<L>,
            DriverPart<Part, T, P, Layout>:
                nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
        {
            type Needs = SequentialNeeds<List![$($($needs)+),+]>;

            fn wake<I: Pos>(steps: View<'_, Self::Needs, I>) {
                let mut wake = ValidationWake::<T, P, I> { steps };
                let notice = wake.timer_and_role(
                    |list_pat![validation, table, waker, clock, own, sides, open, sending]| {
                        let is_closing = open.is_empty() || sending.is_empty();
                        let is_active = !is_closing
                            && sides.iter().next().is_some_and(|(_, active)| active.is_active(&own));
                        expire_validation::<T>(
                            validation,
                            table,
                            waker,
                            clock,
                            is_closing,
                            is_active,
                        )
                    },
                );
                let Some(notice) = notice else { return };
                let (ValidationNotice::Failed { hold_fallback_at, .. }
                | ValidationNotice::GoesOn { hold_fallback_at, .. }) = notice;
                let target = hold_fallback_at.and_then(|when| {
                    wake.fallback_target(|list_pat![sides, thresholds, clock]| {
                        // An abandoned path has no fallbacks to hold.
                        let (_, migration) = sides.iter().next()?;
                        fallback_targets::<T>(migration, thresholds, clock, when)
                    })
                });
                if let Some((fallbacks, until)) = target {
                    wake.fallback_links(|links| {
                        hold_validation_fallbacks::<T, _>(links, &fallbacks, until);
                    });
                }
                match notice {
                    ValidationNotice::Failed { outcome, .. } => {
                        wake.validation_concluded(|mut firing| firing.fire(()));
                        wake.validation_outcome(|mut firing| firing.fire(outcome));
                    }
                    ValidationNotice::GoesOn { challenge_due, .. } => {
                        if challenge_due {
                            wake.challenge_pending_changed(|mut firing| firing.fire(()));
                        }
                    }
                }
            }

            fn end<I: Pos>(steps: View<'_, Self::Needs, I>, _: EndCause<'_, ()>) {
                ValidationWake::<T, P, I> { steps }
                    .timer_and_role(|list_pat![_, table, waker, _, _, _, _, _]| table.clear(&waker));
            }
        }
    };
}

validation_wake_branches! {
    timer_and_role => [List![
        Mut<PathValidationOf<T>>,
        Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
        WakerOf<PathValidationOf<T>>,
        Clock<<T as ConnectionChoices>::Clock>,
        At<PendingProbePings, OwnKey<LinkIdOf<T>>>,
        Under<PathEntryKey<P>, Ref<ActiveLinkPath<LinkIdOf<T>>>>,
        Under<DatagramAcceptance, Ref<HandshakeCancellation>>,
        Under<DatagramAcceptance, Ref<LinkPathSendingLimits>>,
    ]];
    fallback_target => [List![
        // The migration state is on the send side, a sibling of the logical path.
        Under<PathEntryKey<P>, Ref<ConnectionMigrationOf<T>>>,
        Ref<RecoveryThresholds>,
        Clock<<T as ConnectionChoices>::Clock>,
    ]];
    fallback_links => [EachChild<KeyPhaseNumbers, PendingProbePings, SequentialNeeds<List![
        Mut<LinkPathExpiry<InstantOf<T>>>, Fire<LinkPathExpiryChanged>,
    ]>>];
    validation_concluded => [At<PendingProbePings, Fire<PathValidationConcluded>>];
    validation_outcome => [At<PendingProbePings, Fire<ValidationOutcomeReached>>];
    challenge_pending_changed => [At<PendingProbePings, Fire<PathChallengePendingChanged>>];
}

/// Apply a validation deadline and rearm before publishing its result.
fn expire_validation<T: Choices<Clock: 'static>>(
    validation: &mut PathValidationOf<T>,
    table: &mut TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>,
    waker: nitori_driver::need::ComponentWaker,
    clock: &nitori_driver::need::LentClock<<T as ConnectionChoices>::Clock>,
    is_closing: bool,
    is_active: bool,
) -> Option<ValidationNotice<InstantOf<T>>> {
    if table.get(&waker).is_some() {
        return None;
    }
    let armed = validation.armed?;
    let now = clock.now().max(armed);
    let gives_up_at = validation.abandon_at();
    let (failed, challenge) = if is_closing {
        validation.dropped();
        (None, false)
    } else if validation.deadline().is_some_and(|at| at <= now) {
        let failed = validation
            .expired(now, |at, by| clock.checked_add(at, by))
            .then(|| validation.latest_outcome())
            .flatten();
        (failed, validation.is_due())
    } else {
        (None, false)
    };
    update_timer::<T>(validation, table, &waker);
    if let Some(outcome) = failed {
        Some(ValidationNotice::Failed {
            hold_fallback_at: is_active.then_some(now),
            outcome,
        })
    } else {
        let hold_fallback_at = validation
            .abandon_at()
            .filter(|at| is_active && Some(*at) != gives_up_at);
        (challenge || hold_fallback_at.is_some()).then_some(ValidationNotice::GoesOn {
            hold_fallback_at,
            challenge_due: challenge,
        })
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

/// The RTTs a PATH_CHALLENGE of a link path is timed by: the link path's
/// own, and the active link path's on its logical path.
#[derive(Default, Clone, Copy)]
pub(in crate::v1) struct ValidationRtts {
    pub(in crate::v1) own: Option<RttEstimate>,
    pub(in crate::v1) active: Option<RttEstimate>,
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
            Under<PendingProbePings, Ref<PathValidationOf<T>>>,
            List![
                OwnKey<LinkIdOf<T>>,
                Under<PathEntryKey<P>, Ref<ActiveLinkPath<LinkIdOf<T>>>>,
                Under<KeyPhaseNumbers, List![
                    At<PendingProbePings, OwnKey<LinkIdOf<T>>>,
                    Ref<RecoveryRtt<RttOf<T, P>>>,
                ]>,
            ],
            List![
                Under<PendingProbePings, List![
                    Mut<PathValidationOf<T>>,
                    WakerOf<PathValidationOf<T>>,
                ]>,
                Under<PathEntryKey<P>, List![
                    Ref<ConnectionMigrationOf<T>>,
                    Ref<ActiveLinkPath<LinkIdOf<T>>>,
                ]>,
                Ref<RecoveryThresholds>,
                OwnKey<LinkIdOf<T>>,
                Under<DatagramAcceptance, Ref<HandshakeCancellation>>,
                Under<DatagramAcceptance, Ref<LinkPathSendingLimits>>,
                Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
                Clock<nitori_driver::call::ClockOf<Q>>,
            ],
            List![
                Under<PathEntryKey<P>, Ref<ConnectionMigrationOf<T>>>, Ref<RecoveryThresholds>,
                Clock<nitori_driver::call::ClockOf<Q>>,
            ],
            EachChild<KeyPhaseNumbers, PendingProbePings, SequentialNeeds<List![
                Mut<LinkPathExpiry<InstantOf<T>>>, Fire<LinkPathExpiryChanged>,
            ]>>,
        ],
    >;

    fn run<I: Pos>(needs: View<'_, Self::Needs, I>, max_ack_delay: Option<Duration>) {
        let (needs_rtt, next) = needs.next(|validation| {
            validation
                .iter()
                .next()
                .is_some_and(|(_, v)| v.untimed_attempt().is_some())
        });
        // Read each Recovery's owning link and active status in the same loan as its RTT.
        let (rtts, next) = if needs_rtt {
            next.next(|list_pat![own, sides, recoveries]| {
                let active_link = sides.iter().next().and_then(|(_, active)| active.link());
                let mut rtts = ValidationRtts::default();
                for (_, list_pat![link, rtt]) in recoveries.iter() {
                    rtts.record::<InstantOf<T>, _>(rtt, link == &own, active_link == Some(link));
                }
                rtts
            })
        } else {
            (ValidationRtts::default(), next.skip())
        };
        let (when, next) = next.next(
            |list_pat![
                mut validations,
                sides,
                thresholds,
                own,
                open,
                sending,
                table,
                clock
            ]| {
                let (_, list_pat![validation, waker]) = validations.iter_mut().next()?;
                let side = sides.iter().next();
                let migration = side.map(|(_, list_pat![migration, _])| &**migration);
                let is_active = !open.is_empty()
                    && !sending.is_empty()
                    && side.is_some_and(|(_, list_pat![_, active])| active.is_active(&own));
                retime_validation::<T>(
                    list![
                        validation, migration, thresholds, is_active, table, *waker, clock
                    ],
                    rtts,
                    max_ack_delay,
                )
            },
        );
        if let Some(when) = when {
            let (target, next) = next.next(|list_pat![sides, thresholds, clock]| {
                let (_, migration) = sides.iter().next()?;
                fallback_targets::<T>(migration, thresholds, clock, when)
            });
            if let Some((fallbacks, until)) = target {
                next.next(|links| hold_validation_fallbacks::<T, _>(links, &fallbacks, until));
            }
        }
    }
}

/// Retime the validation and return the new fallback deadline, if needed.
/// Without the migration state the path was abandoned: its validation
/// stays untimed, and its link path ends with its expiry.
fn retime_validation<T: Choices<Clock: 'static>>(
    list_pat![
        validation, migration, thresholds, is_active, table, waker, clock
    ]: List![
        &mut PathValidationOf<T>,
        Option<&ConnectionMigrationOf<T>>,
        &RecoveryThresholds,
        bool,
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
    if let Some(migration) = migration
        && let Some(attempt) = validation.untimed_attempt()
    {
        let timing = challenge_timing::<T>(
            migration,
            attempt,
            rtts,
            thresholds.0.granularity(),
            max_ack_delay,
        );
        validation.timed_with(
            clock.now(),
            timing.resend_after,
            timing.abandon_after,
            least_resend_after(rtts, thresholds.0.granularity(), max_ack_delay),
            |at, by| clock.checked_add(at, by),
        );
        if is_active {
            hold_fallback_at = validation.abandon_at();
        }
    }
    update_timer::<T>(validation, table, &waker);
    hold_fallback_at
}

/// The timing of the `attempt`th PATH_CHALLENGE of a link path's
/// validation, 1 for the first, as the migration policy of its logical path
/// gives it, with the time to the next kept at least the link path's probe
/// timeout, or a new path's without a recovery layer (RFC 9000 §9.4,
/// §8.2.1). The probe timeouts take the peer's `max_ack_delay`, its default
/// while unknown.
pub(in crate::v1) fn challenge_timing<T: Choices>(
    migration: &ConnectionMigrationOf<T>,
    attempt: u8,
    rtts: ValidationRtts,
    granularity: Duration,
    max_ack_delay: Option<Duration>,
) -> PathChallengeTiming
where
    MigrationPolicyOf<T>: MigrationPolicy<
            <T::Link as sakuya_link::Link>::Local,
            <T::Link as sakuya_link::Link>::Peer,
            InstantOf<T>,
        >,
{
    let delay = max_ack_delay.unwrap_or(DEFAULT_MAX_ACK_DELAY);
    let initial_pto = pto_of(&RttEstimate::initial(INITIAL_RTT), granularity, delay);
    let path_pto = rtts.own.map(|rtt| pto_of(&rtt, granularity, delay));
    let active_pto = rtts.active.map(|rtt| pto_of(&rtt, granularity, delay));
    let least = least_resend_after(rtts, granularity, max_ack_delay);
    let timing = migration.policy().challenge_timing(&PathChallengeContext {
        attempt,
        path_pto,
        active_pto: active_pto.unwrap_or(initial_pto),
        initial_pto,
    });
    PathChallengeTiming {
        resend_after: timing.resend_after.max(least),
        abandon_after: timing.abandon_after,
    }
}

/// The least time from a PATH_CHALLENGE of a link path to the next: its
/// probe timeout, or a new path's without a recovery layer (RFC 9000 §9.4,
/// §8.2.1).
fn least_resend_after(
    rtts: ValidationRtts,
    granularity: Duration,
    max_ack_delay: Option<Duration>,
) -> Duration {
    let rtt = rtts.own.unwrap_or(RttEstimate::initial(INITIAL_RTT));
    pto_of(
        &rtt,
        granularity,
        max_ack_delay.unwrap_or(DEFAULT_MAX_ACK_DELAY),
    )
}

/// The fallbacks, when there are any, and the instant they keep until.
fn fallback_targets<T: Choices<Clock: 'static>>(
    migration: &ConnectionMigrationOf<T>,
    thresholds: &RecoveryThresholds,
    clock: &nitori_driver::need::LentClock<<T as ConnectionChoices>::Clock>,
    when: InstantOf<T>,
) -> Option<(Vec<LinkIdOf<T>>, InstantOf<T>)> {
    let fallbacks: Vec<_> = migration.fallbacks().cloned().collect();
    if fallbacks.is_empty() {
        return None;
    }
    let until = clock.checked_add(when, thresholds.0.granularity())?;
    Some((fallbacks, until))
}

type HoldFallback<T> = EachChild<
    KeyPhaseNumbers,
    PendingProbePings,
    SequentialNeeds<
        List![
            Mut<LinkPathExpiry<InstantOf<T>>>,
            Fire<LinkPathExpiryChanged>
        ],
    >,
>;

fn hold_validation_fallbacks<T: Choices, I: Pos>(
    mut links: View<'_, HoldFallback<T>, I>,
    fallbacks: &[LinkIdOf<T>],
    until: InstantOf<T>,
) {
    // The driver binds this EachChild to LinkPath children. LogicalPath::Children
    // in kind.rs stores them in SlotVec<LinkIdOf<T>, LinkPath<T, L>>, so the
    // ScopeSource::Key exposed by the generic loan position is LinkIdOf<T>.
    for fallback in fallbacks {
        let key = (fallback as &dyn core::any::Any)
            .downcast_ref()
            .expect("the link-path scope uses link identifiers");
        // A fallback points to a live link path until LinkPathMigration::end
        // clears the key. Structural edits cannot intervene in this loan.
        links
            .with_key(key, |child| {
                let (changed, next) = child.next(|expiry| hold_fallback(expiry, until).is_some());
                if changed {
                    next.next(|mut firing| firing.fire(()));
                }
            })
            .expect("a fallback link path stays live until LinkPathMigration::end clears it");
    }
}

/// Start a [`kind::PathValidation`] child when a candidate link path or an
/// additional logical path's link path starts while its send side is still open.
#[doc(hidden)]
pub struct StartPathValidation<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::LinkPath<T, P>>> for StartPathValidation<T, P>
where
    T: ConnectionChoices,
    P: InitialLogicalPathKey + PartStarts<T, P> + 'static,
{
    type Needs = List![
        Ref<PathEntryKey<P>>,
        OwnKey<LinkIdOf<T>>,
        OwnAddress<KeyAddress<kind::Connection<T, P>, kind::LinkPath<T, P>>>,
        Under<PathEntryKey<P>, Ref<ActiveLinkPath<LinkIdOf<T>>>>,
        Requests<NodeRequest<kind::Connection<T, P>, kind::LinkPath<T, P>>>,
    ];

    fn run<I: Pos>(
        list_pat![path, link, address, sides, requests]: View<'_, Self::Needs, I>,
        _: (),
    ) {
        let Some((_, active)) = sides.iter().next() else {
            return;
        };
        // A candidate is validated before it is used. So is the first link
        // path of a logical path other than the initial one, which the
        // handshake did not validate, though it starts active.
        if !active.is_active(&link) || path.0 != P::initial_key() {
            requests.push(NodeRequest::new(
                address,
                kind::LinkPathRequest::AddPathValidation,
            ));
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::SendSide<T, P>>
    for ConnectionMigrationOf<T>
where
    T: Choices,
    P: crate::start::PartStarts<T, P> + InitialLogicalPathKey + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type BuildNeeds = Ref<PathEntryKey<P>>;

    fn build<I: Pos>(
        _: &mut crate::start::InitialSendSideStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        key: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        if key.0 == P::initial_key() {
            Self::default()
        } else {
            Self::for_additional_path()
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::SendSide<T, P>>
    for ConnectionMigrationOf<T>
where
    T: Choices,
    P: crate::start::PartStarts<T, P> + InitialLogicalPathKey + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
