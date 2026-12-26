//! The routing domain shared by the bindings and connections of one endpoint.

mod closing;

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::{
    fmt,
    task::{Context, Poll},
};

use hashbrown::HashMap;
use kasen_handshake::clock::Clock as _;
use nitori_sync::{SharedState as _, Synchronization as _};
use sakuya_connection::v1::{
    input::LogicalPathDatagramReceiver, stateless_reset::StatelessResetSignal,
};
use sakuya_connection_version_negotiation::{FullyDeployedVersions, FullyDeployedVersionsError};
use sakuya_datagram_routing_v1::route::{
    acceptance::{
        InitialAcceptance, InitialDatagramReceiver, InitialReceiverFactory, PreparedReceiver,
        ResumeOutcome,
    },
    association::{MatchAssociation, PacketForms, RouteMatcher},
    index::RouteIndex,
    interpretation::RecognizedInitial,
    recognizer::ConnectionIdGenerator,
    reset::{StatelessResetDetector, StatelessResetTokens},
    router::DatagramRouter,
};
use sakuya_link::{BindingId, CopiedPayload, LinkId, ReceivedDatagram, byte_quota::ByteQuota};
use sakuya_wire::version::Version;
use sakuya_wire_v1::connection_id::StatelessResetToken;
use sakuya_wire_v1::header::VersionRecognizer as _;
use smallvec::SmallVec;

use crate::{
    address_token::{UsedNewTokens, ValidNewToken},
    binding::{
        driving::{RouteDatagram, StopSignal},
        stop_wait::{StopNotice, StopWait},
    },
    choices::{
        ConnectionDatagramReceiver, DatagramOf, EndpointChoices, EndpointDeliverer, HashBuilderOf,
        LinkOf, LocalOf, PeerOf, ReceivePosterOf, ReflowPosterOf, RegistrationOf, ResetTokensOf,
        RouteIndexOf, SharedStateOf, SynchronizationOf, WorkOf, ZeroLengthLocalsOf,
    },
    config::{BindingDeclarations, EndpointConfig},
    unmatched::UnclaimedWorkPoster,
    zero_length::{ZeroLengthLocalRecognizer, ZeroLengthLocals},
};

/// What remained possible with the input already delivered.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum InputProgress<T> {
    Ready(T),
    BindingStopped,
}

/// The result of one publication attempt. Only unpublished work retains
/// the original datagram, offer history and unclaimed byte charge.
#[must_use]
pub(crate) enum Publication<E: EndpointChoices> {
    Published(Born<E>),
    Offered,
    BindingStopped(WorkOf<E>),
    EndpointClosed(WorkOf<E>),
    PreparationFailed(WorkOf<E>),
    NewTokenChanged(WorkOf<E>),
    /// The receiver was published but the endpoint closed before handover.
    /// Its registration has been revoked and its first datagram consumed.
    ClosedAfterRegistering,
}

/// The router of an endpoint of the choices `E`.
pub(crate) type RouterOf<E> = DatagramRouter<
    CopiedPayload,
    LinkOf<E>,
    RouteIndexOf<E>,
    ZeroLengthLocalRecognizer<<E as EndpointChoices>::Recognizer, ZeroLengthLocalsOf<E>>,
    PeerGroupedResetDetector<E>,
    (),
    InitialAcceptance<BirthFactory<E>, ReflowPosterOf<E>>,
    (),
    <E as EndpointChoices>::VersionRecognizer,
>;

/// Detects the stateless resets of an endpoint of the choices `E` in its
/// table of the peers' tokens, by the peer of the arriving link.
#[doc(hidden)]
pub struct PeerGroupedResetDetector<E: EndpointChoices> {
    tokens: ResetTokensOf<E>,
}

impl<E: EndpointChoices> PeerGroupedResetDetector<E> {
    pub(crate) fn new(tokens: ResetTokensOf<E>) -> Self {
        Self { tokens }
    }
}

impl<E: EndpointChoices> StatelessResetDetector<LocalOf<E>, PeerOf<E>>
    for PeerGroupedResetDetector<E>
{
    type Target = Arc<Arc<StatelessResetSignal>>;

    fn detect(
        &self,
        tail: &StatelessResetToken,
        link: &LinkId<LocalOf<E>, PeerOf<E>>,
    ) -> Option<Self::Target> {
        self.tokens.detect_from(tail, &link.peer)
    }
}

impl<E: EndpointChoices> fmt::Debug for PeerGroupedResetDetector<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerGroupedResetDetector")
            .finish_non_exhaustive()
    }
}

/// The bindings and connections share their router and resources.
#[doc(hidden)]
pub struct Domain<E: EndpointChoices> {
    inlet: Arc<UnclaimedWorkPoster<E>>,
    pub(crate) router: RouterOf<E>,
    pub(crate) reset_tokens: ResetTokensOf<E>,
    pub(crate) zero_length: ZeroLengthLocalsOf<E>,
    pub(crate) births: Arc<Births<E>>,
    pub(crate) connection_ids: <E::ConnectionIds as ConnectionIdGenerator>::Config,
    pub(crate) crypto: E::Crypto,
    pub(crate) random: E::Random,
    pub(crate) clock: E::Clock,
    /// The calendar clock, shared with the issuers of the NEW_TOKEN tokens
    /// of the server's connections.
    pub(crate) wall_clock: Arc<E::WallClock>,
    /// What the drivers waiting for the close and the bindings' declarations
    /// share, in the wrapper the host chose.
    shared: SharedStateOf<E, DomainState<E>>,
}

/// The declarations of the bindings currently driven by the endpoint.
struct DomainState<E: EndpointChoices> {
    /// The drivers that wait for the close, each once.
    close_waiters: Vec<Arc<StopNotice>>,
    incoming_waiters: Vec<Arc<closing::IncomingWaiter>>,
    next_declaration_generation: BindingGeneration,
    declarations: HashMap<BindingRegistration, Arc<RegisteredBinding>, HashBuilderOf<E>>,
}

/// A distinct generation for each driver, even when the host adds a
/// clone of a binding whose previous driver is still receiving.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(crate) struct BindingGeneration(u64);

#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct BindingRegistration {
    pub(crate) id: BindingId,
    pub(crate) generation: BindingGeneration,
}

impl<E: EndpointChoices> Domain<E> {
    pub(crate) fn new(
        config: EndpointConfig<E>,
        births: Arc<Births<E>>,
        recognizer: E::VersionRecognizer,
        receiver: E::Unmatched,
    ) -> Arc<Self> {
        Arc::new_cyclic(|origin| {
            let inlet = Arc::new(UnclaimedWorkPoster::<E>::new(
                origin.clone(),
                receiver,
                Arc::clone(births.accounts().unclaimed()),
            ));
            let zero_length = ZeroLengthLocalsOf::<E>::new();
            let reset_tokens = ResetTokensOf::<E>::new();
            let router = DatagramRouter::with_recognizer(
                RouteIndexOf::<E>::new(),
                ZeroLengthLocalRecognizer::new(config.recognizer, zero_length.clone()),
                recognizer,
            )
            .with_stateless_reset(PeerGroupedResetDetector::new(reset_tokens.clone()))
            .with_initial_acceptance(InitialAcceptance::new(
                BirthFactory::new(Arc::clone(&births)),
                Arc::clone(&inlet),
            ));
            Self {
                inlet,
                router,
                reset_tokens,
                zero_length,
                shared: births.shared().clone(),
                births,
                connection_ids: config.connection_ids,
                crypto: config.crypto,
                random: config.random,
                clock: config.clock,
                wall_clock: Arc::new(config.wall_clock),
            }
        })
    }

    /// Always give new candidates priority, even when the driver that
    /// supplied this datagram has already stopped.
    pub(crate) fn publish(&self, work: WorkOf<E>) -> Publication<E> {
        match self.router.try_resume(work) {
            ResumeOutcome::Offered => Publication::Offered,
            ResumeOutcome::Published(born) => self.finish_publication(born),
            ResumeOutcome::Unpublished(work) => self.unpublished(work, false),
        }
    }

    /// Preparation and all delivery happen outside the token record. Only
    /// the final index recheck and the paired close read need its exclusion.
    pub(crate) fn publish_with_token(
        &self,
        work: WorkOf<E>,
        token: &ValidNewToken,
        used: &SharedStateOf<E, UsedNewTokens>,
    ) -> Publication<E> {
        enum Review {
            Changed,
            Current,
            Closed,
        }
        let mut review = Review::Changed;
        let outcome = self.router.try_resume_with(work, |publication| {
            let now = self.wall_clock.now();
            used.with(|record| {
                record.accept_if(token, now, || {
                    review = Review::Current;
                    if !publication.try_publish() {
                        return false;
                    }
                    // This is the same paired read as in finish_publication.
                    // Once it succeeds, a later close cannot undo acceptance.
                    if self.is_closed_after_registering() {
                        review = Review::Closed;
                        return false;
                    }
                    true
                })
            });
        });
        match outcome {
            ResumeOutcome::Offered => Publication::Offered,
            ResumeOutcome::Unpublished(work) => {
                self.unpublished(work, matches!(review, Review::Changed))
            }
            ResumeOutcome::Published(born) => {
                if matches!(review, Review::Closed) {
                    drop(born);
                    Publication::ClosedAfterRegistering
                } else {
                    Publication::Published(born)
                }
            }
        }
    }

    fn unpublished(&self, work: WorkOf<E>, token_changed: bool) -> Publication<E> {
        if self.is_closed() {
            Publication::EndpointClosed(work)
        } else if work.datagram().link().binding_stopped() {
            Publication::BindingStopped(work)
        } else if token_changed {
            Publication::NewTokenChanged(work)
        } else {
            Publication::PreparationFailed(work)
        }
    }

    fn finish_publication(&self, born: Born<E>) -> Publication<E> {
        // The router checked both stops under the key's lock, before
        // counting the entry. Close could have observed an empty index in
        // between. Pair this read with that observation and revoke before
        // returning. The work is already consumed, but no incoming connection
        // takes it over, so its NEW_TOKEN must remain unused.
        if self.is_closed_after_registering() {
            drop(born);
            return Publication::ClosedAfterRegistering;
        }
        // A later binding stop does not undo publication. Starting I/O
        // still checks that same generation.
        Publication::Published(born)
    }

    /// Whether the endpoint has been closed.
    pub(crate) fn is_closed(&self) -> bool {
        self.births.closed.load(Ordering::Acquire)
    }

    /// Whether the endpoint has been closed, read after registering an
    /// entry in the routing index.
    ///
    /// The close, this read and the one of a binding driver
    /// ([`poll_closed`](Self::poll_closed)) are sequentially consistent, as
    /// the count of registrations is in the index: either a driver that saw
    /// the endpoint closed then sees the registration, and does not end, or
    /// this read sees the close.
    pub(crate) fn is_closed_after_registering(&self) -> bool {
        self.births.closed.load(Ordering::SeqCst)
    }

    /// Whether the endpoint has been closed, as a flag a binding's link
    /// registry keeps.
    pub(crate) fn closed_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.births.closed)
    }

    /// Closes the endpoint: the domain offers no new connection, and every
    /// driver waiting for the close is woken.
    pub(crate) fn close(&self) {
        if self.births.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.inlet.close();
        let (drivers, incoming) = self.shared.with(|state| {
            (
                core::mem::take(&mut state.close_waiters),
                core::mem::take(&mut state.incoming_waiters),
            )
        });
        for waiter in incoming {
            waiter.notify();
        }
        for driver in drivers {
            driver.notify();
        }
    }

    /// Ready once the endpoint has been closed; otherwise arranges for the
    /// task registered in `wait` to be woken when it is.
    fn poll_closed(&self, wait: &StopWait) -> Poll<()> {
        // read as `is_closed_after_registering` says
        let closed = || self.births.closed.load(Ordering::SeqCst);
        if closed() {
            return Poll::Ready(());
        }
        let Some(notice) = wait.first_for_close() else {
            return Poll::Pending;
        };
        self.shared.with(|state| state.close_waiters.push(notice));
        // a close in between did not find the notice
        if closed() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    pub(crate) fn next_registration(&self, id: BindingId) -> BindingRegistration {
        let generation = self.shared.with(|state| {
            let next = &mut state.next_declaration_generation;
            let generation = *next;
            next.0 = next.0.wrapping_add(1);
            generation
        });
        BindingRegistration { id, generation }
    }

    /// Keep the declarations of this registration until its driver ends.
    pub(crate) fn declare(
        &self,
        registration: BindingRegistration,
        declarations: RegisteredBinding,
    ) {
        let declarations = Arc::new(declarations);
        self.shared.with(|state| {
            state.declarations.insert(registration, declarations);
        });
    }

    pub(crate) fn release_binding(&self, registration: &BindingRegistration) {
        let (incoming, driver) = self.shared.with(|state| {
            let declarations = &mut state.declarations;
            declarations.remove(registration);
            let capacity = declarations.capacity();
            if capacity >= 64 && declarations.len().saturating_mul(4) <= capacity {
                declarations.shrink_to(capacity / 2);
            }
            let incoming = state
                .incoming_waiters
                .extract_if(.., |waiter| waiter.binding.as_ref() == Some(registration))
                .collect::<Vec<_>>();
            let waiters = &mut state.close_waiters;
            let driver = waiters
                .iter()
                .position(|waiter| waiter.binding == *registration)
                .map(|index| waiters.swap_remove(index));
            (incoming, driver)
        });
        drop(driver);
        // A wake can immediately start another operation on this domain.
        for waiter in incoming {
            waiter.notify();
        }
    }

    /// Length and capacity of `declarations`, for regression tests.
    #[cfg(test)]
    pub(crate) fn declarations_len_and_capacity(&self) -> (usize, usize) {
        self.shared
            .with(|state| (state.declarations.len(), state.declarations.capacity()))
    }

    /// Registers a route entry matching `versions` under `association`,
    /// delivering to `receiver`.
    pub(crate) fn register(
        &self,
        association: MatchAssociation<LocalOf<E>>,
        receiver: &ConnectionDatagramReceiver<E>,
        versions: impl IntoIterator<Item = Version>,
    ) -> RegistrationOf<E> {
        self.register_posting(association, receiver.poster(), versions)
    }

    /// Registers `association` matching `versions` for the datagram receiver
    /// that `poster` posts to, as [`register`](Self::register) does.
    pub(crate) fn register_posting(
        &self,
        association: MatchAssociation<LocalOf<E>>,
        poster: ReceivePosterOf<E>,
        versions: impl IntoIterator<Item = Version>,
    ) -> RegistrationOf<E> {
        self.router.index().register(
            RouteMatcher::for_versions(association, PacketForms::ALL, versions),
            Arc::new(self.deliverer(poster)),
        )
    }

    /// Registers `association` as [`register_posting`](Self::register_posting)
    /// does, for a receiver that forwards datagrams as they are.
    pub(crate) fn register_forwarding(
        &self,
        association: MatchAssociation<LocalOf<E>>,
        poster: ReceivePosterOf<E>,
        versions: impl IntoIterator<Item = Version>,
    ) -> RegistrationOf<E> {
        self.router.index().register(
            RouteMatcher::for_versions(association, PacketForms::ALL, versions),
            Arc::new(self.deliverer(poster).for_forwarding()),
        )
    }

    fn deliverer(&self, poster: ReceivePosterOf<E>) -> EndpointDeliverer<E> {
        EndpointDeliverer::new(
            poster,
            Arc::clone(self.births.accounts()),
            Some(self.reset_tokens.clone()),
        )
    }
}

impl<E: EndpointChoices> fmt::Debug for Domain<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Domain")
            .field("closed", &self.is_closed())
            .field("registrations", &self.router.index().registration_count())
            .finish_non_exhaustive()
    }
}

/// A binding driver hands each datagram to the domain's router.
impl<E: EndpointChoices> RouteDatagram<LinkOf<E>> for Arc<Domain<E>> {
    fn route(&self, datagram: ReceivedDatagram<&[u8], LinkOf<E>>) {
        self.router
            .route_with(datagram, |reason, input| self.inlet.direct(reason, input));
    }
}

/// A binding driver ends once the endpoint has been closed and no
/// registration is left in its domain.
impl<E: EndpointChoices> StopSignal for Arc<Domain<E>> {
    fn poll_stop(&self, wait: &StopWait, cx: &mut Context<'_>) -> Poll<()> {
        wait.register(cx.waker());
        match self.poll_closed(wait) {
            Poll::Ready(()) => wait.poll_empty(self.router.index()),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// What the receivers of an endpoint's route entries account for what
/// arrives for them.
pub(crate) struct ReceiveAccounts {
    /// The shared byte quota for registered attempts before ordinary I/O.
    /// It covers the initial datagrams and later ones queued in their receivers.
    incoming: Arc<ByteQuota>,
    /// The quota of the copies routing makes of the datagrams that may start
    /// a connection, from when it delivers them until a connection claims
    /// them or the host has dealt with them.
    unclaimed: Arc<ByteQuota>,
    /// How many datagrams a receive area could not hold.
    receive_area_full: AtomicU64,
}

impl ReceiveAccounts {
    pub(crate) fn new(incoming_byte_capacity: usize, unclaimed_byte_capacity: usize) -> Self {
        Self {
            incoming: ByteQuota::new(incoming_byte_capacity),
            unclaimed: ByteQuota::new(unclaimed_byte_capacity),
            receive_area_full: AtomicU64::new(0),
        }
    }

    pub(crate) fn incoming(&self) -> &Arc<ByteQuota> {
        &self.incoming
    }

    pub(crate) fn unclaimed(&self) -> &Arc<ByteQuota> {
        &self.unclaimed
    }

    pub(crate) fn count_receive_area_full(&self) {
        self.receive_area_full.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn receive_area_full(&self) -> u64 {
        self.receive_area_full.load(Ordering::Relaxed)
    }
}

/// An explicit deployment takes precedence even over a binding's own offer.
enum ServerVersions {
    FromOffer(FullyDeployedVersions),
    Explicit {
        offered: Vec<Version>,
        deployed: FullyDeployedVersions,
    },
}

/// The binding snapshot retained by an incoming attempt.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RegisteredBinding {
    pub(crate) transport_validated: bool,
    offered_versions: Option<Vec<Version>>,
    fully_deployed: FullyDeployedVersions,
}

/// The receiver factory inputs shared across a routing domain.
#[doc(hidden)]
pub struct Births<E: EndpointChoices> {
    /// The same stop flag checked when publishing and when admitting links.
    closed: Arc<AtomicBool>,
    /// The byte capacity of a new receiver's receive area.
    receive_queue_byte_capacity: usize,
    /// What every receiver of the domain accounts what arrives for it in.
    accounts: Arc<ReceiveAccounts>,
    versions: ServerVersions,
    /// Shared domain state containing per-binding declarations.
    shared: SharedStateOf<E, DomainState<E>>,
}

mod publication {
    use super::*;

    /// A receiver with its registration and the datagram that created it.
    pub struct Born<E: EndpointChoices> {
        pub(crate) receiver: ConnectionDatagramReceiver<E>,
        pub(crate) datagram: DatagramOf<E>,
        pub(crate) initial: RecognizedInitial<LocalOf<E>>,
        pub(crate) declarations: Option<Arc<RegisteredBinding>>,
    }
}

pub(crate) use publication::Born;

impl<E: EndpointChoices> Births<E> {
    pub(crate) fn new(
        receive_queue_byte_capacity: usize,
        incoming_byte_capacity: usize,
        unclaimed_byte_capacity: usize,
        offered_versions: Vec<Version>,
        fully_deployed_versions: Option<Vec<Version>>,
    ) -> Result<Self, FullyDeployedVersionsError> {
        let versions = match fully_deployed_versions {
            Some(deployed) => ServerVersions::Explicit {
                offered: offered_versions,
                deployed: FullyDeployedVersions::new(deployed)?,
            },
            None => ServerVersions::FromOffer(FullyDeployedVersions::new(offered_versions)?),
        };
        Ok(Self {
            closed: Arc::new(AtomicBool::new(false)),
            receive_queue_byte_capacity,
            accounts: Arc::new(ReceiveAccounts::new(
                incoming_byte_capacity,
                unclaimed_byte_capacity,
            )),
            versions,
            shared: SynchronizationOf::<E>::share(DomainState {
                close_waiters: Vec::new(),
                incoming_waiters: Vec::new(),
                next_declaration_generation: BindingGeneration::default(),
                declarations: HashMap::with_hasher(HashBuilderOf::<E>::default()),
            }),
        })
    }

    /// Resolve the deployment once while registering the binding.
    pub(crate) fn binding_declarations(
        &self,
        declarations: BindingDeclarations,
    ) -> Result<RegisteredBinding, FullyDeployedVersionsError> {
        let fully_deployed = match declarations.fully_deployed_versions {
            Some(versions) => FullyDeployedVersions::new(versions)?,
            None => match (&self.versions, &declarations.offered_versions) {
                (ServerVersions::FromOffer(_), Some(offer)) => {
                    FullyDeployedVersions::new(offer.clone())?
                }
                _ => self.fully_deployed_versions(None).clone(),
            },
        };
        Ok(RegisteredBinding {
            transport_validated: declarations.transport_validated,
            offered_versions: declarations.offered_versions,
            fully_deployed,
        })
    }

    fn shared(&self) -> &SharedStateOf<E, DomainState<E>> {
        &self.shared
    }

    /// Snapshot exactly this live generation before preparing a receiver
    /// or queuing a reply. Never hold the domain borrow across either.
    pub(crate) fn declarations(&self, id: &BindingRegistration) -> Option<Arc<RegisteredBinding>> {
        self.shared
            .with(|state| state.declarations.get(id).cloned())
    }

    pub(crate) fn offered_versions<'a>(
        &'a self,
        binding: Option<&'a RegisteredBinding>,
    ) -> &'a [Version] {
        binding
            .and_then(|d| d.offered_versions.as_deref())
            .unwrap_or(match &self.versions {
                ServerVersions::FromOffer(offer) => offer.as_slice(),
                ServerVersions::Explicit { offered, .. } => offered,
            })
    }

    pub(crate) fn fully_deployed_versions<'a>(
        &'a self,
        binding: Option<&'a RegisteredBinding>,
    ) -> &'a FullyDeployedVersions {
        match binding {
            Some(binding) => &binding.fully_deployed,
            None => match &self.versions {
                ServerVersions::FromOffer(deployed) | ServerVersions::Explicit { deployed, .. } => {
                    deployed
                }
            },
        }
    }

    pub(crate) fn initial_route_versions(
        &self,
        binding: Option<&RegisteredBinding>,
        initial_version: Version,
    ) -> SmallVec<[Version; 2]> {
        let recognizer = E::VersionRecognizer::default();
        let mut versions = SmallVec::<[Version; 2]>::new();
        versions.push(initial_version);
        let mut push_recognized = |version: Version| {
            if recognizer.recognize(version).is_some() && !versions.contains(&version) {
                versions.push(version);
            }
        };
        for &version in self
            .offered_versions(binding)
            .iter()
            .chain(self.fully_deployed_versions(binding).as_slice())
        {
            push_recognized(version);
        }
        versions
    }

    pub(crate) fn accounts(&self) -> &Arc<ReceiveAccounts> {
        &self.accounts
    }
}

impl<E: EndpointChoices> fmt::Debug for Births<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Births")
            .field("closed", &self.closed.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

/// Prepares the receivers of new connections for routing.
#[doc(hidden)]
pub struct BirthFactory<E: EndpointChoices> {
    births: Arc<Births<E>>,
}

impl<E: EndpointChoices> BirthFactory<E> {
    pub(crate) fn new(births: Arc<Births<E>>) -> Self {
        Self { births }
    }
}

impl<E: EndpointChoices> fmt::Debug for BirthFactory<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BirthFactory").finish_non_exhaustive()
    }
}

impl<E: EndpointChoices> InitialReceiverFactory<CopiedPayload, LinkOf<E>, RouteIndexOf<E>>
    for BirthFactory<E>
{
    type Receiver = PreparedBirth<E>;

    /// The host handles admission checks after routing.
    fn admits(
        &self,
        _: &RecognizedInitial<LocalOf<E>>,
        _: &ReceivedDatagram<&[u8], LinkOf<E>>,
    ) -> bool {
        !self.births.closed.load(Ordering::Acquire)
    }

    fn prepare(
        &self,
        _: &RecognizedInitial<LocalOf<E>>,
    ) -> Option<PreparedReceiver<EndpointDeliverer<E>, PreparedBirth<E>>> {
        // Without the arrival link there is no binding generation to check.
        None
    }

    fn prepare_for_datagram(
        &self,
        initial: &RecognizedInitial<LocalOf<E>>,
        datagram: &ReceivedDatagram<CopiedPayload, LinkOf<E>>,
    ) -> Option<PreparedReceiver<EndpointDeliverer<E>, PreparedBirth<E>>> {
        let link = datagram.link();
        let declarations = self.births.declarations(&link.registration())?;
        let versions = self
            .births
            .initial_route_versions(Some(&declarations), initial.version());
        let mut receiver =
            ConnectionDatagramReceiver::<E>::new(self.births.receive_queue_byte_capacity).ok()?;
        // Charge queued datagrams to the shared quota until ordinary I/O
        // starts or the host takes the receiver for forwarding.
        receiver
            .lock()
            .charge_to(Arc::clone(self.births.accounts.incoming()))
            .expect("a newly created delivery queue is empty");
        let deliverer = Arc::new(EndpointDeliverer::for_attempt(
            &mut receiver,
            link,
            initial,
            Arc::clone(&self.births.accounts),
        ));
        let mut prepared = PreparedReceiver::new(
            deliverer,
            PreparedBirth {
                receiver,
                declarations,
            },
        )
        .with_versions(versions);
        for stop in link.publication_stops() {
            prepared = prepared.with_publication_stop(Arc::clone(stop));
        }
        Some(prepared)
    }
}

/// The receiver of a new connection before routing published its entry.
#[doc(hidden)]
pub struct PreparedBirth<E: EndpointChoices> {
    receiver: ConnectionDatagramReceiver<E>,
    declarations: Arc<RegisteredBinding>,
}

impl<E: EndpointChoices> InitialDatagramReceiver<CopiedPayload, LinkOf<E>, RouteIndexOf<E>>
    for PreparedBirth<E>
{
    type Output = Born<E>;

    fn receive_first(
        self,
        registration: RegistrationOf<E>,
        datagram: DatagramOf<E>,
        initial: RecognizedInitial<LocalOf<E>>,
    ) -> Self::Output {
        Born {
            receiver: self.receiver.with_initial(registration),
            declarations: Some(self.declarations),
            datagram,
            initial,
        }
    }
}

#[cfg(test)]
mod tests;
