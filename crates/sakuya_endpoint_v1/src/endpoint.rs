//! One routing domain and its link bindings.

use alloc::sync::Arc;
use core::fmt;

use nitori_hetero::sum::Alternative;
use sakuya_connection_version_negotiation::FullyDeployedVersionsError;
use sakuya_datagram_routing_v1::claim::queue::MAX_QUEUE_BYTE_CAPACITY;
#[cfg(feature = "passthrough_experiment")]
use sakuya_datagram_routing_v1::route::index::RouteIndex as _;
use sakuya_link::{AcceptingLinkBinding, ConnectingLinkBinding, Link, LinkBinding};
use snafu::{ResultExt as _, Snafu};

use crate::{
    binding::{Accepting, BindingDriver, ConnectOnly, driving::AcceptMode, shared::BindingShared},
    choices::{EndpointChoices, LinkOf, LocalOf},
    config::{
        BindingDeclarations, EndpointConfig, FullyDeployedVersionsSnafu,
        InvalidEndpointConfigError, OfferedVersionsError, OfferedVersionsSnafu,
        check_offered_versions,
    },
    domain::{Births, Domain},
    dropped_input::DroppedInputCounts,
    outgoing::OutgoingLink,
    unmatched::RoutingConfig,
};

/// The shared state of a binding `B` of an endpoint of the choices `E`.
type BindingSharedOf<B, E> =
    BindingShared<B, <E as EndpointChoices>::Links, <E as EndpointChoices>::Synchronization>;

/// The owner of one routing domain. The host supplies a receiver for
/// unmatched input and runs a [driver](BindingDriver) per binding.
/// Dropping the endpoint leaves those drivers and connections running.
pub struct Endpoint<E: EndpointChoices> {
    domain: Arc<Domain<E>>,
}

/// The binding driver of a binding `B` of an endpoint of the choices `E`,
/// which runs the binding's accept loop when `A` is [`Accepting`].
pub type EndpointBindingDriver<E, B, A> = BindingDriver<
    B,
    <E as EndpointChoices>::Links,
    Arc<Domain<E>>,
    Arc<Domain<E>>,
    A,
    <E as EndpointChoices>::Synchronization,
>;

impl<E: EndpointChoices> Endpoint<E> {
    /// Create a routing domain and give each miss to `receiver`. Bindings
    /// added with [`add_accepting_binding`](Self::add_accepting_binding)
    /// may start receiving as soon as their driver runs. No connection
    /// composition or handshake configuration is needed here.
    ///
    /// Use [`queued`](crate::unmatched::queue::queued) for independent
    /// queues of new attempts and Version Negotiation replies.
    ///
    /// # Errors
    ///
    /// An invalid set of offered or fully deployed versions.
    pub fn new(
        config: EndpointConfig<E>,
        settings: RoutingConfig,
        receiver: E::Unmatched,
    ) -> Result<Self, InvalidEndpointConfigError> {
        let recognizer = E::VersionRecognizer::default();
        check_offered_versions(&recognizer, &settings.offered_versions)
            .context(OfferedVersionsSnafu)?;
        let births = Arc::new(
            Births::<E>::new(
                receive_area_capacity(settings.receive_queue_byte_capacity),
                settings.incoming_byte_capacity,
                settings.unclaimed_byte_capacity,
                settings.offered_versions,
                settings.fully_deployed_versions,
            )
            .context(FullyDeployedVersionsSnafu)?,
        );
        Ok(Self {
            domain: Domain::new(config, births, recognizer, receiver),
        })
    }

    /// Closes the endpoint; it does nothing more when called again.
    ///
    /// Closes the unmatched receiver and interrupts pending Initial and
    /// ClientHello waits. No new binding or connection can start.
    /// Existing connections continue until they end. Binding drivers then
    /// finish when the final registration is released.
    pub fn close(&self) {
        self.domain.close();
    }

    /// Counts refusals at the routing domain's byte limits. The host's
    /// queues and reply tasks have their own counters.
    pub fn dropped_input_counts(&self) -> DroppedInputCounts {
        let accounts = self.domain.births.accounts();
        DroppedInputCounts {
            incoming_queue_bytes_full: accounts.incoming().refused(),
            unclaimed_bytes_full: accounts.unclaimed().refused(),
            connection_receive_area_full: accounts.receive_area_full(),
        }
    }

    /// Bytes currently reserved in the endpoint's unclaimed and incoming quotas,
    /// for tests to verify that counters return to zero.
    #[cfg(any(test, feature = "test-util"))]
    #[doc(hidden)]
    pub fn quota_used_bytes(&self) -> QuotaUsedBytes {
        let accounts = self.domain.births.accounts();
        QuotaUsedBytes {
            unclaimed: accounts.unclaimed().used(),
            incoming: accounts.incoming().used(),
        }
    }

    /// How many registrations the endpoint's routing holds now: the
    /// connection IDs of its connections, and of the incoming connections
    /// and those handed off for passthrough forwarding.
    ///
    /// It is an observation, for the experiment of passthrough forwarding:
    /// registrations can be made or revoked right after it is read.
    #[cfg(feature = "passthrough_experiment")]
    pub fn registration_count(&self) -> usize {
        self.domain.router.index().registration_count()
    }

    #[cfg(test)]
    pub(crate) fn domain(&self) -> &Arc<Domain<E>> {
        &self.domain
    }

    /// Adds `binding`, whose new links the endpoint takes, with what the
    /// host declares about it; gives its handle, and its driver, which the
    /// host spawns. The binding's link type must be a member of
    /// [`EndpointChoices::Links`].
    ///
    /// # Errors
    ///
    /// [`AddBindingError`] for invalid offered or fully deployed versions,
    /// or once the endpoint has been closed.
    #[expect(clippy::type_complexity, reason = "the driver's type names its parts")]
    pub fn add_accepting_binding<B, I>(
        &self,
        binding: B,
        declarations: BindingDeclarations,
    ) -> Result<(BindingHandle<B, E>, EndpointBindingDriver<E, B, Accepting>), AddBindingError>
    where
        B: AcceptingLinkBinding,
        E::Links: Alternative<B::Link, I>,
        LocalOf<E>: Alternative<<B::Link as Link>::Local, I>,
    {
        self.add_binding::<B, I, _>(binding, declarations)
    }

    /// Adds `binding`, on which the endpoint only connects: its driver takes
    /// no new links from peers, though a peer can still start a connection
    /// on a link the endpoint connected. The binding's link type must be a
    /// member of [`EndpointChoices::Links`].
    ///
    /// # Errors
    ///
    /// [`AddBindingError`] for invalid offered or fully deployed versions,
    /// or once the endpoint has been closed.
    #[expect(clippy::type_complexity, reason = "the driver's type names its parts")]
    pub fn add_connect_only_binding<B, I>(
        &self,
        binding: B,
        declarations: BindingDeclarations,
    ) -> Result<
        (
            BindingHandle<B, E>,
            EndpointBindingDriver<E, B, ConnectOnly>,
        ),
        AddBindingError,
    >
    where
        B: ConnectingLinkBinding,
        E::Links: Alternative<B::Link, I>,
        LocalOf<E>: Alternative<<B::Link as Link>::Local, I>,
    {
        self.add_binding::<B, I, _>(binding, declarations)
    }

    #[expect(clippy::type_complexity, reason = "the driver's type names its parts")]
    fn add_binding<B, I, A>(
        &self,
        binding: B,
        declarations: BindingDeclarations,
    ) -> Result<(BindingHandle<B, E>, EndpointBindingDriver<E, B, A>), AddBindingError>
    where
        A: AcceptMode<B, E::Links, Arc<Domain<E>>, E::Synchronization>,
        B: LinkBinding,
        E::Links: Alternative<B::Link, I>,
        LocalOf<E>: Alternative<<B::Link as Link>::Local, I>,
    {
        if self.domain.is_closed() {
            return Err(EndpointClosedError).context(AddBindingClosedSnafu);
        }
        if let Some(offered) = &declarations.offered_versions {
            check_offered_versions(&E::VersionRecognizer::default(), offered)
                .context(BindingOfferedVersionsSnafu)?;
        }
        let accepts_clear = declarations.accepts_clear_quic_bit;
        let declarations = self
            .domain
            .births
            .binding_declarations(declarations)
            .context(BindingFullyDeployedVersionsSnafu)?;
        let registration = self.domain.next_registration(binding.id().clone());
        let shared = Arc::new(BindingShared::registered::<I>(
            binding,
            registration,
            self.domain.closed_flag(),
            accepts_clear,
        ));
        let driver = BindingDriver::new(
            Arc::clone(&shared),
            Arc::clone(&self.domain),
            Arc::clone(&self.domain),
        )
        .registered(|domain, registration| domain.release_binding(registration));
        self.domain
            .declare(shared.registration.clone(), declarations);
        let handle = BindingHandle {
            shared,
            domain: Arc::clone(&self.domain),
        };
        Ok((handle, driver))
    }
}

#[cfg(test)]
impl<B: LinkBinding, E: EndpointChoices> BindingHandle<B, E> {
    pub(crate) fn shared(&self) -> &BindingSharedOf<B, E> {
        &self.shared
    }
}

impl<E: EndpointChoices> fmt::Debug for Endpoint<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Endpoint")
            .field("domain", &self.domain)
            .finish_non_exhaustive()
    }
}

/// The byte capacity of a receive area the endpoint makes, within what a
/// receive area can have.
pub(crate) fn receive_area_capacity(bytes: usize) -> usize {
    bytes.min(MAX_QUEUE_BYTE_CAPACITY)
}

/// What the endpoint gives for each binding the host adds: where
/// connections on the binding are started.
#[must_use = "keep the handle to initiate connections on this binding"]
pub struct BindingHandle<B: LinkBinding, E: EndpointChoices> {
    shared: Arc<BindingSharedOf<B, E>>,
    domain: Arc<Domain<E>>,
}

impl<B: LinkBinding, E: EndpointChoices> BindingHandle<B, E> {
    /// Takes a link to `remote` without choosing a connection configuration
    /// or server name. The binding's driver receives on the link. Dropping
    /// this future cancels the request. On success, use
    /// [`OutgoingLink::configure`] to choose the client role and configuration.
    ///
    /// # Errors
    ///
    /// Before setup, endpoint closure takes precedence over a stopped
    /// driver. A setup error is returned as [`BindingHandleConnectError::Binding`].
    /// If the driver stops before the link is admitted, the link is released
    /// and the same precedence applies. If only the endpoint closes during
    /// setup, [`Outgoing::start`](crate::outgoing::Outgoing::start) reports it.
    pub async fn connect_link(
        &self,
        remote: B::Remote,
    ) -> Result<OutgoingLink<E>, BindingHandleConnectError<B::ConnectError>>
    where
        B: ConnectingLinkBinding,
    {
        let refusal = || {
            if self.domain.is_closed() {
                BindingHandleConnectError::EndpointClosed(EndpointClosedError)
            } else {
                BindingHandleConnectError::BindingStopped
            }
        };
        if self.domain.is_closed() || self.shared.driver_ended() {
            return Err(refusal());
        }
        let member = self
            .shared
            .binding()
            .connect(remote)
            .await
            .map_err(BindingHandleConnectError::Binding)?;
        let link = self.shared.admit_connected(member).map_err(|_| refusal())?;
        Ok(OutgoingLink::new(Arc::clone(&self.domain), link))
    }

    /// Takes another use of a link this binding already dispatches,
    /// without asking the transport to connect or choosing a client role.
    ///
    /// # Errors
    ///
    /// [`LinkNotDispatchedError`] if this binding has no such link now.
    pub fn dispatched_link(
        &self,
        id: &sakuya_link::LinkId<LocalOf<E>, crate::choices::PeerOf<E>>,
    ) -> Result<OutgoingLink<E>, LinkNotDispatchedError> {
        let link: LinkOf<E> = self
            .shared
            .dispatched_link(id)
            .ok_or(LinkNotDispatchedError)?;
        Ok(OutgoingLink::new(Arc::clone(&self.domain), link))
    }

    /// Ends the binding ([`LinkBinding::end`]): every link it gave ends,
    /// and the binding's driver ends with the binding as its output says
    /// ([`BindingStopReason::BindingEnded`](crate::binding::BindingStopReason::BindingEnded)).
    ///
    /// Dropping the binding's driver does not end the binding: the endpoint
    /// only uses it no more, and the links it gave end when the transport
    /// finds they can go on no longer.
    pub fn end(&self) {
        self.shared.binding().end();
    }
}

impl<B: LinkBinding, E: EndpointChoices> fmt::Debug for BindingHandle<B, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BindingHandle")
            .field("binding", &self.shared)
            .finish_non_exhaustive()
    }
}

/// Bytes currently held in each of an endpoint's unclaimed and incoming quotas.
#[cfg(any(test, feature = "test-util"))]
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuotaUsedBytes {
    /// Bytes reserved in the unclaimed datagram quota.
    pub unclaimed: usize,
    /// Bytes reserved in the incoming connection quota.
    pub incoming: usize,
}

/// The endpoint has been closed: it makes no new connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("the endpoint is closed"))]
pub struct EndpointClosedError;

/// The receive driver of the original binding has stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("the original binding driver stopped"))]
pub struct BindingStoppedError;

/// A binding could not be added.
#[derive(Debug, Snafu)]
pub enum AddBindingError {
    /// The binding's declarations offer versions they should not.
    #[snafu(
        display("versions the binding offers"),
        context(name(BindingOfferedVersionsSnafu))
    )]
    OfferedVersions {
        /// Which version does not belong.
        source: OfferedVersionsError,
    },
    /// The binding's declarations contain invalid fully deployed versions.
    #[snafu(
        display("binding fully deployed versions"),
        context(name(BindingFullyDeployedVersionsSnafu))
    )]
    FullyDeployedVersions {
        /// Which version does not belong.
        source: FullyDeployedVersionsError,
    },
    /// The endpoint has been closed.
    #[snafu(display("adding a binding"), context(name(AddBindingClosedSnafu)))]
    EndpointClosed {
        /// The endpoint is closed.
        source: EndpointClosedError,
    },
}

/// A binding handle could not obtain an outgoing link.
#[derive(Debug)]
pub enum BindingHandleConnectError<B> {
    /// The endpoint has been closed.
    EndpointClosed(EndpointClosedError),
    /// The binding's driver has ended or been dropped while the endpoint
    /// is still open.
    BindingStopped,
    /// The binding could not set up the link, for its own reason.
    Binding(B),
}

impl<B> fmt::Display for BindingHandleConnectError<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EndpointClosed(_) => f.write_str("connecting on a closed endpoint"),
            Self::BindingStopped => f.write_str("connecting after the binding driver stopped"),
            Self::Binding(_) => f.write_str("the binding did not set up the link"),
        }
    }
}

impl<B: core::error::Error + 'static> core::error::Error for BindingHandleConnectError<B> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::EndpointClosed(source) => Some(source),
            Self::BindingStopped => None,
            Self::Binding(source) => Some(source),
        }
    }
}

/// The link to connect on is not one the binding receives on now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("the link is not dispatched by the binding"))]
pub struct LinkNotDispatchedError;
