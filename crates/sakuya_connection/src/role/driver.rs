//! End a link path when its settling or closing deadline arrives.

use core::time::Duration;

use nitori_driver::{
    call::Composition,
    component::{ArgsOf, Build, Component, EndCause, Part, PartList},
    driver::child_key_step,
    id::Numbered,
    need::{
        Clock, EmptyPos, Members, Mut, OwnAddress, OwnKey, Pos, Ref, Requests, SequentialNeeds,
        Under, View, WakerOf, Wakes,
    },
    react::{Point, Reaction},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::list::List0;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    component_event::Happened,
    kind::{self, ConnectionPriority, LogicalPathRequest, PathEntryKey},
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, key_phase::KeyPhaseNumbers, migration::rules::ConnectionMigrationOf,
        path_validation::PathValidationOf, send::PendingProbePings,
    },
};

use super::{ActiveLinkPath, LinkPathExpiryChanged};

type TimerNeeds<T> = ::nitori_driver::nitori_hetero::List![
    Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
    WakerOf<LinkPathExpiry<InstantOf<T>>>
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpiryDeadline<I> {
    Settling(I),
    Closing(I),
}

/// The timer for ending a link path when its settling or closing deadline expires.
pub struct LinkPathExpiry<I> {
    deadline: Option<ExpiryDeadline<I>>,
    armed: Option<I>,
}

impl<I> Default for LinkPathExpiry<I> {
    fn default() -> Self {
        Self {
            deadline: None,
            armed: None,
        }
    }
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct LinkPathExpiry;
}

impl<I> Numbered for LinkPathExpiry<I> {
    type Number = <number::LinkPathExpiry as Numbered>::Number;
}

impl<I: Copy> LinkPathExpiry<I> {
    /// The target deadline when the link path is settling or closing.
    pub fn end_time(&self) -> Option<I> {
        match self.deadline {
            Some(ExpiryDeadline::Settling(at) | ExpiryDeadline::Closing(at)) => Some(at),
            None => None,
        }
    }

    /// Whether the link path currently has a settling deadline.
    pub fn is_settling(&self) -> bool {
        matches!(self.deadline, Some(ExpiryDeadline::Settling(_)))
    }

    /// Whether the link path has entered the closing/draining period.
    pub fn is_closing(&self) -> bool {
        matches!(self.deadline, Some(ExpiryDeadline::Closing(_)))
    }

    test_util_pub! {
        /// Set a settling deadline at `at` unless already closing/draining or
        /// already settling at the same instant.
        #[must_use = "what happened is to be published in the lend"]
        pub fn set_settling(&mut self, at: I) -> Option<Happened<LinkPathExpiryChanged>>
        where
            I: PartialEq,
        {
            if matches!(self.deadline, Some(ExpiryDeadline::Closing(_))) {
                return None;
            }
            if matches!(self.deadline, Some(ExpiryDeadline::Settling(old)) if old == at) {
                return None;
            }
            self.deadline = Some(ExpiryDeadline::Settling(at));
            Some(Happened::new())
        }
    }

    /// Extend an existing settling deadline to at least `at`.
    #[must_use = "what happened is to be published in the lend"]
    pub(crate) fn hold_settling_until(&mut self, at: I) -> Option<Happened<LinkPathExpiryChanged>>
    where
        I: Ord,
    {
        match &mut self.deadline {
            Some(ExpiryDeadline::Settling(old)) if *old < at => {
                *old = at;
                Some(Happened::new())
            }
            _ => None,
        }
    }

    test_util_pub! {
        /// Clear any settling deadline when promoting to active or returning to
        /// candidate, without disturbing a closing deadline.
        #[must_use = "what happened is to be published in the lend"]
        pub fn clear_settling(&mut self) -> Option<Happened<LinkPathExpiryChanged>> {
            if matches!(self.deadline, Some(ExpiryDeadline::Settling(_))) {
                self.deadline = None;
                Some(Happened::new())
            } else {
                None
            }
        }
    }

    test_util_pub! {
        /// Enter closing or draining, preserving an existing closing deadline
        /// (RFC 9000 §10.2.2).
        #[must_use = "what happened is to be published in the lend"]
        pub fn enter_close(&mut self, at: I) -> Option<Happened<LinkPathExpiryChanged>> {
            if matches!(self.deadline, Some(ExpiryDeadline::Closing(_))) {
                return None;
            }
            self.deadline = Some(ExpiryDeadline::Closing(at));
            Some(Happened::new())
        }
    }

    fn update<T: ConnectionChoices<Clock: crate::clock::MonotonicClock<Instant = I> + 'static>>(
        &mut self,
        ::nitori_driver::nitori_hetero::list_pat![timers, waker]: View<'_, TimerNeeds<T>, EmptyPos>,
    ) where
        I: 'static,
    {
        self.armed = self.end_time();
        if let Some(at) = self.armed {
            timers.set(at, &waker, ConnectionPriority::Timer);
        } else {
            timers.clear(&waker);
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<O, L, T, P> Build<O, L, kind::LinkPath<T, P>> for LinkPathExpiry<InstantOf<T>>
where
    O: Part<L>,
    L: PartList<L>,
    T: ConnectionChoices,
    P: LogicalPathKeys + 'static,
{
    fn build<I: Pos>(
        _: &mut kind::LinkPathBuildStartOf<T, P>,
        _: &O::Args,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self {
            deadline: None,
            armed: None,
        }
    }
}

/// How long after its deadline a fallback that is still needed is looked at
/// again: about the probe timeout of a new path (RFC 9002 §6.2.2).
const FALLBACK_RECHECK: Duration = Duration::from_secs(1);

enum WakeAction<I> {
    Done,
    Yield,
    Hold(I),
    End,
    Rearm,
}

#[nitori_driver::export_needs(export)]
impl<O, L, T, P> Component<O, L, kind::LinkPath<T, P>> for LinkPathExpiry<InstantOf<T>>
where
    O: Part<L>,
    L: PartList<L>,
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = SequentialNeeds<
        ::nitori_driver::nitori_hetero::List![
            ::nitori_driver::nitori_hetero::List![
                Ref<LinkPathExpiry<InstantOf<T>>>,
                Ref<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
                WakerOf<LinkPathExpiry<InstantOf<T>>>,
                Clock<<T as ConnectionChoices>::Clock>,
                OwnKey<LinkIdOf<T>>,
                // The migration and active-link state live on the send side.
                Under<
                    PathEntryKey<P>,
                    ::nitori_driver::nitori_hetero::List![
                        Ref<ConnectionMigrationOf<T>>,
                        Ref<ActiveLinkPath<LinkIdOf<T>>>,
                    ],
                >,
                Under<
                    KeyPhaseNumbers,
                    ::nitori_driver::nitori_hetero::List![
                        OwnKey<LinkIdOf<T>>,
                        Under<
                            PendingProbePings,
                            ::nitori_driver::nitori_hetero::List![
                                Ref<PathValidationOf<T>>,
                                WakerOf<PathValidationOf<T>>,
                            ],
                        >,
                    ],
                >,
            ],
            ::nitori_driver::nitori_hetero::List![
                Mut<LinkPathExpiry<InstantOf<T>>>,
                ::nitori_driver::nitori_hetero::List![
                    Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
                    WakerOf<LinkPathExpiry<InstantOf<T>>>,
                ],
                OwnAddress<KeyAddress<kind::Connection<T, P>, kind::LinkPath<T, P>>>,
                OwnKey<LinkIdOf<T>>,
                Requests<NodeRequest<kind::Connection<T, P>, kind::LogicalPath<T, P>>>,
                Wakes<ConnectionPriority>,
            ],
        ],
    >;

    fn wake<I: Pos>(steps: View<'_, Self::Needs, I>) {
        let (action, next) = steps.next(
            |::nitori_driver::nitori_hetero::list_pat![
                expiry, timers, waker, clock, link, sides, paths
            ]| {
                if timers.get(&waker).is_some() {
                    return WakeAction::Done;
                }
                let Some(at) = expiry.armed else {
                    return WakeAction::Done;
                };
                let now = clock.now().max(at);
                if expiry.end_time().is_some_and(|due| due <= now) {
                    if !expiry.is_settling() {
                        return WakeAction::End;
                    }
                    let later = |at| {
                        clock
                            .checked_add(at, FALLBACK_RECHECK)
                            .map(WakeAction::Hold)
                    };
                    // An abandoned path has no migration state, so no fallbacks.
                    sides
                        .iter()
                        .next()
                        .filter(
                            |(_, ::nitori_driver::nitori_hetero::list_pat![migration, _])| {
                                migration.fallbacks().any(|fallback| *fallback == link)
                            },
                        )
                        .and_then(
                            |(_, ::nitori_driver::nitori_hetero::list_pat![_, active])| {
                                paths
                                    .iter()
                                    .find(
                                        |(
                                            _,
                                            ::nitori_driver::nitori_hetero::list_pat![over, _],
                                        )| {
                                            active.is_active(over)
                                        },
                                    )
                                    .and_then(
                                        |(
                                            _,
                                            ::nitori_driver::nitori_hetero::list_pat![
                                                _,
                                                validations
                                            ],
                                        )| {
                                            let (
                                                _,
                                                ::nitori_driver::nitori_hetero::list_pat![
                                                    validation, path_waker
                                                ],
                                            ) = validations.iter().next()?;
                                            match validation.abandon_at() {
                                                // Its first challenge is yet to be
                                                // written.
                                                None if validation.is_validating() => later(now),
                                                Some(due) if due > now => later(due),
                                                // Timers due together can be queued in
                                                // registration order. Let an already
                                                // queued validation failure use its
                                                // fallback first.
                                                Some(_) if timers.get(path_waker).is_none() => {
                                                    Some(WakeAction::Yield)
                                                }
                                                // Its timer is about to expire.
                                                Some(_) => later(now),
                                                None => None,
                                            }
                                        },
                                    )
                            },
                        )
                        .unwrap_or(WakeAction::End)
                } else {
                    WakeAction::Rearm
                }
            },
        );
        match action {
            WakeAction::Done => {}
            WakeAction::Yield => {
                next.next(
                    |::nitori_driver::nitori_hetero::list_pat![_, timer, _, _, _, wakes]| {
                        wakes.wake(&timer.1, ConnectionPriority::Timer);
                    },
                );
            }
            WakeAction::Hold(at) => {
                next.next(
                    |::nitori_driver::nitori_hetero::list_pat![expiry, timer, _, _, _, _]| {
                        let _ = expiry.hold_settling_until(at);
                        expiry.update::<T>(timer);
                    },
                );
            }
            WakeAction::End => {
                next.next(
                    |::nitori_driver::nitori_hetero::list_pat![
                        expiry, _, address, link, requests, _
                    ]| {
                        let path =
                            child_key_step::<kind::Connection<T, P>, kind::PathEntry<T, P>, _>(
                                address.route(),
                            )
                            .expect("a link path is below a logical path");
                        let parent = kind::LogicalPath::<T, P>::at(path.key.clone());
                        expiry.armed = None;
                        requests.push(NodeRequest::new(
                            parent,
                            LogicalPathRequest::EndLinkPath(link),
                        ));
                    },
                );
            }
            WakeAction::Rearm => {
                next.next(
                    |::nitori_driver::nitori_hetero::list_pat![expiry, timer, _, _, _, _]| {
                        expiry.update::<T>(timer);
                    },
                );
            }
        }
    }

    fn end<I: Pos>(steps: View<'_, Self::Needs, I>, _: EndCause<'_, ()>) {
        steps.skip().next(
            |::nitori_driver::nitori_hetero::list_pat![
                _,
                ::nitori_driver::nitori_hetero::list_pat![timers, waker],
                _,
                _,
                _,
                _
            ]| {
                timers.clear(&waker);
            },
        );
    }
}

/// Rearms the expiry timer when the link path starts or its deadline changes.
pub struct UpdateLinkPathExpiry<T, E, Q>(core::marker::PhantomData<ExpiryReactionTypes<T, E, Q>>);

type ExpiryReactionTypes<T, E, Q> = fn() -> (T, E, Q);

#[nitori_driver::export_needs(export)]
impl<T, E, Q> Reaction<E> for UpdateLinkPathExpiry<T, E, Q>
where
    T: ConnectionChoices<Clock: 'static>,
    E: for<'a> Point<Payload<'a> = ()>,
    Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
{
    #[rustfmt::skip]
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<LinkPathExpiry<InstantOf<T>>>,
        Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
        WakerOf<LinkPathExpiry<InstantOf<T>>>,
    ];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![expiry, timers, waker]: View<'_, Self::Needs, I>,
        (): (),
    ) {
        expiry.update::<T>(::nitori_driver::nitori_hetero::list![timers, waker]);
    }
}
