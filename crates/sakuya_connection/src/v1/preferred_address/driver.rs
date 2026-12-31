//! Wake external observers of the client's initial logical path.

use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    marker::PhantomData,
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Poll},
};

use futures_util::task::AtomicWaker;
use nitori_driver::{
    component::{ArgsOf, Build, Component, Part, PartList},
    id::Numbered,
    need::{Clock, Members, Mut, OwnKey, Pos, Ref, Under, View},
    react::{NodeEnding, NodeStarted, Reaction},
};
use sakuya_link::Link;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    kind::{self, PathEntryKey},
    role::{ActiveLinkPath, ActiveLinkPathChanged},
    share::InitialLogicalPathKey,
    share::LogicalPathKeys,
    shared::writer_wakes::Queue,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, CloseCauseOf,
        close::CloseReasonRecord,
        component_events::{CloseReasonWritten, HandshakeConfirmed},
        migration::{
            AwaitingKind,
            rules::{ConnectionMigrationOf, LinkPathMigrationOf},
        },
        path_validation::{PathValidationOutcome, driver::ValidationOutcomeReached},
    },
};

use super::probe::{PreferredAddressOutcome as Outcome, PreferredAddressProbe};
use nitori_hetero::{List, list_pat};
mod learning;

#[doc(hidden)]
#[nitori_driver::reexport_declarations(Reaction)]
pub use learning::{LearnPeerIdsOnPathStart, LearnPreferredAddressIdWithNeeds};

struct Change {
    changed: AtomicBool,
    waker: AtomicWaker,
    queue: Queue,
}

/// A single subscription. Dropping it releases the task even if nothing changes.
#[must_use = "poll the future to observe a migration change"]
pub struct MigrationChanged(Option<Arc<Change>>);

impl MigrationChanged {
    pub(super) fn ready() -> Self {
        Self(None)
    }
}

impl Future for MigrationChanged {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let Some(change) = &self.0 else {
            return Poll::Ready(());
        };
        if change.changed.load(Ordering::Acquire) {
            return Poll::Ready(());
        }
        change.waker.register(cx.waker());
        if change.changed.load(Ordering::Acquire) {
            if let Some(task) = change.waker.take() {
                change.queue.release(task);
            }
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

impl Drop for MigrationChanged {
    fn drop(&mut self) {
        // Cancellation can itself happen inside an outer connection loan.
        if let Some(change) = &self.0
            && let Some(task) = change.waker.take()
        {
            change.queue.release(task);
        }
    }
}

pub(super) struct Subscriptions {
    queue: Queue,
    waiting: Vec<Weak<Change>>,
}

impl Subscriptions {
    pub(super) fn new(queue: Queue) -> Self {
        Self {
            queue,
            waiting: Vec::new(),
        }
    }

    pub(super) fn subscribe(&mut self) -> MigrationChanged {
        let change = Arc::new(Change {
            changed: AtomicBool::new(false),
            waker: AtomicWaker::new(),
            queue: self.queue.clone(),
        });
        self.waiting.retain(|waiter| waiter.strong_count() != 0);
        self.waiting.push(Arc::downgrade(&change));
        MigrationChanged(Some(change))
    }

    // Only move tasks here. The connection's outer hold outlives the tree
    // loan and any enclosing shared driver or application slot borrow.
    pub(super) fn notify(&mut self) {
        let tasks = self.waiting.drain(..).filter_map(|weak| {
            let waiter = weak.upgrade()?;
            waiter.changed.store(true, Ordering::Release);
            waiter.waker.take()
        });
        self.queue.wake_batch(tasks);
    }
}

type LinkEndOf<T> = <<T as ConnectionChoices>::Link as Link>::RecvError;
type ProbeOf<T, P> =
    PreferredAddressProbe<LinkIdOf<T>, InstantOf<T>, CloseCauseOf<T, P>, LinkEndOf<T>>;

enum Stage<I> {
    Queued,
    Validating(u64),
    AddressValidated { address: I },
    Validated { address: I, minimum: I },
    Switched { address: I, switched: I },
}

struct Pending<T: Choices, P: ConnectionErrorsOf> {
    probe: ProbeOf<T, P>,
    stage: Stage<InstantOf<T>>,
}

enum Attempt<T: Choices, P: ConnectionErrorsOf> {
    Idle,
    Pending(Pending<T, P>),
    // A validation failure or competing probe can precede the structural
    // removal. Do not start another candidate during that interval.
    Retiring(LinkIdOf<T>),
}

/// What migration keeps at the connection, beyond any logical path: the
/// handshake's link, a live probe and change subscriptions.
#[doc(hidden)]
pub struct MigrationObservers<T: Choices, P: ConnectionErrorsOf> {
    /// The link of the connection's first link path, which is the
    /// handshake's.
    handshake_link: Option<LinkIdOf<T>>,
    subscriptions: Option<Subscriptions>,
    attempt: Attempt<T, P>,
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct MigrationObservers;
}

impl<T: Choices, P: ConnectionErrorsOf> Numbered for MigrationObservers<T, P> {
    type Number = <number::MigrationObservers as Numbered>::Number;
}

impl<T: Choices, P: ConnectionErrorsOf> MigrationObservers<T, P> {
    /// A link path of the connection started over `link`.
    pub(in crate::v1) fn note_link(&mut self, link: &LinkIdOf<T>) {
        self.handshake_link.get_or_insert_with(|| link.clone());
    }

    pub(in crate::v1) fn handshake_link(&self) -> Option<&LinkIdOf<T>> {
        self.handshake_link.as_ref()
    }

    pub(super) fn subscribe(&mut self, queue: Queue) -> MigrationChanged {
        self.subscriptions
            .get_or_insert_with(|| Subscriptions::new(queue))
            .subscribe()
    }

    fn notify(&mut self) {
        if let Some(subscriptions) = &mut self.subscriptions {
            subscriptions.notify();
        }
    }

    pub(super) fn pending(&self) -> Option<&ProbeOf<T, P>> {
        match &self.attempt {
            Attempt::Pending(pending) => Some(&pending.probe),
            _ => None,
        }
    }

    pub(super) fn available(&self) -> bool {
        matches!(self.attempt, Attempt::Idle)
    }

    pub(super) fn start(&mut self, link: LinkIdOf<T>, queue: Queue) -> Option<ProbeOf<T, P>> {
        if !self.available() {
            return None;
        }
        let probe = PreferredAddressProbe::new(link, queue);
        self.attempt = Attempt::Pending(Pending {
            probe: probe.clone(),
            stage: Stage::Queued,
        });
        self.notify();
        Some(probe)
    }

    pub(in crate::v1) fn link_ended(
        &mut self,
        link: &LinkIdOf<T>,
        at: InstantOf<T>,
        reason: &LinkEndOf<T>,
    ) {
        if self.pending().is_some_and(|probe| probe.link() == link) {
            self.finish(Outcome::LinkEnded {
                at,
                reason: reason.clone(),
            });
        }
    }

    fn finish(&mut self, outcome: Outcome<InstantOf<T>, CloseCauseOf<T, P>, LinkEndOf<T>>) {
        if let Attempt::Pending(pending) = core::mem::replace(&mut self.attempt, Attempt::Idle) {
            if matches!(
                outcome,
                Outcome::LinkEnded { .. }
                    | Outcome::AddressFailed { .. }
                    | Outcome::MinimumUnsupported { .. }
                    | Outcome::Superseded { .. }
            ) {
                self.attempt = Attempt::Retiring(pending.probe.link().clone());
            }
            if let Some(mut waits) = pending.probe.finish(outcome) {
                // Select both groups before either can run, even for a bare tree.
                if let Some(observers) = &mut self.subscriptions {
                    waits.waiting.append(&mut observers.waiting);
                }
                waits.notify();
                return;
            }
        }
        self.notify();
    }

    fn validation(&mut self, link: &LinkIdOf<T>, at: InstantOf<T>, outcome: PathValidationOutcome) {
        let Attempt::Pending(pending) = &mut self.attempt else {
            return;
        };
        if pending.probe.link() != link {
            return;
        }
        match outcome {
            PathValidationOutcome::AddressFailed => self.finish(Outcome::AddressFailed { at }),
            PathValidationOutcome::MinimumUnsupported => {
                self.finish(Outcome::MinimumUnsupported { at })
            }
            PathValidationOutcome::AddressValidated => {
                pending.stage = Stage::AddressValidated { address: at }
            }
            PathValidationOutcome::Validated => match pending.stage {
                Stage::Switched { address, switched } => self.finish(Outcome::Switched {
                    address_validated_at: address,
                    switched_at: switched,
                    minimum_validated_at: at,
                }),
                Stage::AddressValidated { address } => {
                    pending.stage = Stage::Validated {
                        address,
                        minimum: at,
                    }
                }
                Stage::Validated { .. } => {}
                _ => {
                    pending.stage = Stage::Validated {
                        address: at,
                        minimum: at,
                    }
                }
            },
        }
    }

    fn activated(&mut self, link: &LinkIdOf<T>, at: InstantOf<T>) {
        let Attempt::Pending(pending) = &mut self.attempt else {
            return;
        };
        if pending.probe.link() != link {
            self.finish(Outcome::Superseded { at });
            return;
        }
        match pending.stage {
            Stage::Validated { address, minimum } => self.finish(Outcome::Switched {
                address_validated_at: address,
                switched_at: at,
                minimum_validated_at: minimum,
            }),
            Stage::AddressValidated { address } => {
                pending.stage = Stage::Switched {
                    address,
                    switched: at,
                }
            }
            _ => {}
        }
    }
}

impl<T: Choices, P: ConnectionErrorsOf> Drop for MigrationObservers<T, P> {
    fn drop(&mut self) {
        self.finish(Outcome::Dropped);
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, O> Build<O, L, kind::Connection<T, P>> for MigrationObservers<T, P>
where
    T: Choices,
    P: ConnectionErrorsOf + LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    O: Part<L>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        _: &O::Args,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self {
            handshake_link: None,
            subscriptions: None,
            attempt: Attempt::Idle,
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, O> Component<O, L, kind::Connection<T, P>> for MigrationObservers<T, P>
where
    T: Choices,
    P: ConnectionErrorsOf + LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    O: Part<L>,
{
}

/// Wake observers when the handshake is confirmed.
#[doc(hidden)]
pub struct NotifyMigrationObservers<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T: Choices, P: ConnectionErrorsOf + 'static> Reaction<HandshakeConfirmed>
    for NotifyMigrationObservers<T, P>
{
    type Needs = Mut<MigrationObservers<T, P>>;

    fn run<I: Pos>(observers: View<'_, Self::Needs, I>, _: ()) {
        observers.notify();
    }
}

/// Close every live probe with the connection's first recorded reason.
#[doc(hidden)]
pub struct ClosePreferredAddressProbe<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T: Choices<Clock: 'static>, P: ConnectionErrorsOf + 'static> Reaction<CloseReasonWritten>
    for ClosePreferredAddressProbe<T, P>
{
    type Needs = List![
        Mut<MigrationObservers<T, P>>,
        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
        Clock<<T as ConnectionChoices>::Clock>,
    ];

    fn run<I: Pos>(list_pat![state, record, clock]: View<'_, Self::Needs, I>, _: ()) {
        if let Some(reason) = record.reason() {
            state.finish(Outcome::Closed {
                at: clock.now(),
                reason: reason.clone(),
            });
        }
    }
}

/// Distinguish activation of the submitted candidate from a competing switch.
#[doc(hidden)]
pub struct NotePreferredAddressSwitch<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T: Choices<Clock: 'static>, P: ConnectionErrorsOf + InitialLogicalPathKey + 'static>
    Reaction<ActiveLinkPathChanged> for NotePreferredAddressSwitch<T, P>
{
    type Needs = List![
        Ref<PathEntryKey<P>>,
        OwnKey<LinkIdOf<T>>,
        Under<PathEntryKey<P>, Ref<ActiveLinkPath<LinkIdOf<T>>>>,
        Mut<MigrationObservers<T, P>>,
        Clock<<T as ConnectionChoices>::Clock>,
    ];

    fn run<I: Pos>(list_pat![key, link, sides, state, clock]: View<'_, Self::Needs, I>, _: ()) {
        if key.0 != P::initial_key() {
            return;
        }
        if sides.iter().any(|(_, active)| active.is_active(&link)) {
            state.activated(&link, clock.now());
        }
        state.notify();
    }
}

/// Follow the epoch assigned by the path's migration state at link start.
#[doc(hidden)]
pub struct NotePreferredAddressEpoch<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T: Choices<Clock: 'static>, P: ConnectionErrorsOf + InitialLogicalPathKey + 'static>
    Reaction<NodeStarted<kind::LinkPath<T, P>>> for NotePreferredAddressEpoch<T, P>
{
    type Needs = List![
        Ref<PathEntryKey<P>>,
        OwnKey<LinkIdOf<T>>,
        Ref<LinkPathMigrationOf<T>>,
        Under<PathEntryKey<P>, Ref<ConnectionMigrationOf<T>>>,
        Mut<MigrationObservers<T, P>>,
        Clock<<T as ConnectionChoices>::Clock>,
    ];

    fn run<I: Pos>(
        list_pat![key, link, migration, sides, state, clock]: View<'_, Self::Needs, I>,
        _: (),
    ) {
        if key.0 != P::initial_key() {
            return;
        }
        let Attempt::Pending(pending) = &mut state.attempt else {
            return;
        };
        if pending.probe.link() == &link {
            if let AwaitingKind::AutoActivate(Some(epoch)) = migration.awaiting_kind() {
                pending.stage = Stage::Validating(epoch);
            }
        } else if let Stage::Validating(epoch) = pending.stage
            && sides
                .iter()
                .any(|(_, path)| !path.allows_auto_activate(epoch))
        {
            state.finish(Outcome::Superseded { at: clock.now() });
        }
    }
}

/// Capture the outcome before migration acts on the address validation.
#[doc(hidden)]
pub struct NotePreferredAddressValidation<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T: Choices<Clock: 'static>, P: ConnectionErrorsOf + InitialLogicalPathKey + 'static>
    Reaction<ValidationOutcomeReached> for NotePreferredAddressValidation<T, P>
{
    type Needs = List![
        Ref<PathEntryKey<P>>,
        OwnKey<LinkIdOf<T>>,
        Mut<MigrationObservers<T, P>>,
        Clock<<T as ConnectionChoices>::Clock>,
    ];

    fn run<I: Pos>(
        list_pat![key, link, state, clock]: View<'_, Self::Needs, I>,
        outcome: PathValidationOutcome,
    ) {
        if key.0 == P::initial_key() {
            state.validation(&link, clock.now(), outcome);
        }
    }
}

/// Wake searches when a link ends, including loss of the active link without
/// a replacement. Only the candidate's own ending concludes its probe.
#[doc(hidden)]
pub struct EndPreferredAddressLink<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T: Choices<Clock: 'static>, P: ConnectionErrorsOf + InitialLogicalPathKey + 'static>
    Reaction<NodeEnding<kind::LinkPath<T, P>>> for EndPreferredAddressLink<T, P>
{
    type Needs = List![
        Ref<PathEntryKey<P>>,
        OwnKey<LinkIdOf<T>>,
        Mut<MigrationObservers<T, P>>,
        Clock<<T as ConnectionChoices>::Clock>,
    ];

    fn run<I: Pos>(list_pat![key, link, state, clock]: View<'_, Self::Needs, I>, _: ()) {
        if key.0 == P::initial_key() {
            if matches!(&state.attempt, Attempt::Retiring(id) if id == &link) {
                state.attempt = Attempt::Idle;
            }
            if state.pending().is_some_and(|probe| probe.link() == &link) {
                state.finish(Outcome::LinkPathEnded { at: clock.now() });
            } else {
                state.notify();
            }
        }
    }
}

/// The initial path no longer sends.
#[doc(hidden)]
pub struct EndPreferredAddressSending<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf + InitialLogicalPathKey + PartStarts<T, P> + 'static,
> Reaction<NodeEnding<kind::SendSide<T, P>>> for EndPreferredAddressSending<T, P>
{
    type Needs = List![
        Ref<PathEntryKey<P>>,
        Mut<MigrationObservers<T, P>>,
        Clock<<T as ConnectionChoices>::Clock>,
    ];

    fn run<I: Pos>(list_pat![key, state, clock]: View<'_, Self::Needs, I>, _: ()) {
        if key.0 == P::initial_key() {
            state.finish(Outcome::SendSideEnded { at: clock.now() });
        }
    }
}
