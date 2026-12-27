//! An endpoint's single entry for datagrams with no recipient.

use alloc::sync::{Arc, Weak};
use core::fmt;
use nitori_crypto::{Random, RandomError};
use sakuya_wire::version::Version;
use snafu::Snafu;

pub mod admission;
pub mod queue;
pub mod serving;

use sakuya_datagram_routing_v1::route::{
    acceptance::{BorrowedInitial, ReflowCopyRefusedError, ReflowProvider},
    interpretation::RecognizedInitial,
    router::Unmatched,
};
use sakuya_link::{
    ArrivalFacts, CopiedPayload, ReceivedDatagram,
    byte_quota::{ByteCharge, ByteQuota},
};

use crate::{
    choices::{DatagramOf, EndpointChoices, LinkOf, LocalOf, ReflowPosterOf, WorkOf},
    domain::Domain,
    stateless_check::StatelessResponse,
    version_negotiation::{PendingVersionNegotiation, encode_version_negotiation},
};

/// Limits and version defaults for a routing domain. A connection's
/// composition and handshake can be chosen after inspecting input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutingConfig {
    /// Initial byte capacity of a receiver registered for an incoming
    /// attempt. The host can increase it before startup or through the
    /// handshake. Outgoing links use the client configuration instead.
    ///
    /// It counts the memory of the queued datagrams: 16 KiB for each block
    /// they are copied into, and a small fixed amount for each datagram. A
    /// receiver with room for less than one block and one such amount
    /// therefore takes none.
    pub receive_queue_byte_capacity: usize,
    /// Total bytes of retained datagrams awaiting a decision.
    pub unclaimed_byte_capacity: usize,
    /// Total bytes held for attempts until normal sending starts or the
    /// host hands off or releases the input. Each record counts its payload
    /// and fixed costs until removed. The receiver's block capacity applies
    /// separately ([`receive_queue_byte_capacity`](Self::receive_queue_byte_capacity)).
    pub incoming_byte_capacity: usize,
    /// Versions to offer when a binding has no offer of its own.
    pub offered_versions: Vec<Version>,
    /// Default server Available Versions (RFC 9368 §3). A binding's deployment
    /// overrides this list. If both are absent, advertise only v1,
    /// independently of the endpoint and binding offers.
    /// An explicit empty list advertises no available versions.
    pub fully_deployed_versions: Option<Vec<Version>>,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        let quotas = crate::quota::ServerQuotas::default();
        Self {
            receive_queue_byte_capacity: crate::config::DEFAULT_RECEIVE_QUEUE_BYTE_CAPACITY,
            unclaimed_byte_capacity: quotas.unclaimed_byte_capacity,
            incoming_byte_capacity: quotas.incoming_queue_byte_capacity,
            offered_versions: vec![sakuya_wire_v1::header::VERSION],
            fully_deployed_versions: None,
        }
    }
}

/// Receives one datagram synchronously. Do not wait, reenter a connection
/// or resume routing on this stack. A later task can process retained input.
pub trait ReceiveUnmatched<E: EndpointChoices> {
    /// Inspect, keep or release one input.
    fn receive(&self, input: UnmatchedDatagram<'_, E>);

    /// Stop admitting input and release pending waiters on endpoint close.
    /// An already running invocation of `receive` can overlap this call.
    fn close(&self) {}
}

impl<E: EndpointChoices> ReceiveUnmatched<E> for () {
    fn receive(&self, _: UnmatchedDatagram<'_, E>) {}
}

pub(crate) type Loan<'a, E> = BorrowedInitial<'a, CopiedPayload, LinkOf<E>, ReflowPosterOf<E>>;

enum Input<'a, E: EndpointChoices> {
    Initial(Loan<'a, E>),
    Returned(Returned<'a, E>),
    Direct {
        datagram: ReceivedDatagram<&'a [u8], LinkOf<E>>,
        reason: Unmatched,
    },
}

// Keep the already charged copy in the handoff's stack frame until the
// receiver actually takes it. The only way to empty this slot consumes
// the loan, so every inspection can still borrow the original work.
struct Returned<'a, E: EndpointChoices>(&'a mut Option<WorkOf<E>>);

impl<E: EndpointChoices> Returned<'_, E> {
    fn get(&self) -> &WorkOf<E> {
        self.0.as_ref().expect("the loan has not been consumed")
    }

    fn take(self) -> WorkOf<E> {
        self.0.take().expect("each loan is consumed at most once")
    }
}

/// Routing's reason for handing the datagram to the endpoint's receiver.
pub enum UnmatchedReason<'a, Local> {
    /// An Initial or 0-RTT datagram which might start a connection.
    Initial(&'a RecognizedInitial<Local>),
    /// A direct miss which cannot start a connection.
    Other(Unmatched),
}

/// A complete datagram seen in the receiver's synchronous invocation.
pub struct UnmatchedDatagram<'a, E: EndpointChoices> {
    origin: &'a Arc<Domain<E>>,
    input: Input<'a, E>,
}

/// A complete datagram that the host can move to another task.
pub enum RetainedDatagram<E: EndpointChoices> {
    /// The routing history and charge stay with the datagram.
    Initial(UnclaimedInitial<E>),
    /// The entire unsupported-version datagram and its original offer.
    UnsupportedVersion {
        /// Payload, arrival information and the link.
        datagram: DatagramOf<E>,
        /// The peer's unsupported version.
        version: Version,
        /// Versions offered on the original binding.
        offered: Vec<Version>,
    },
    /// A different long or short header with no receiver.
    Other {
        /// A copy of the original datagram, with its arrival facts.
        datagram: DatagramOf<E>,
        /// Why routing could not deliver it.
        reason: Unmatched,
    },
}

/// One retained datagram that might start a new connection.
pub struct UnclaimedInitial<E: EndpointChoices> {
    origin: Weak<Domain<E>>,
    work: WorkOf<E>,
}

impl<E: EndpointChoices> UnmatchedDatagram<'_, E> {
    /// The complete original bytes, including any coalesced packets.
    pub fn bytes(&self) -> &[u8] {
        match &self.input {
            Input::Initial(loan) => loan.datagram().as_ref(),
            Input::Returned(work) => work.get().datagram().as_ref(),
            Input::Direct { datagram, .. } => datagram.as_ref(),
        }
    }

    /// The arrival time, ECN marking and link of this datagram.
    pub fn arrival(&self) -> &ArrivalFacts<LinkOf<E>> {
        match &self.input {
            Input::Initial(loan) => loan.datagram().arrival(),
            Input::Returned(work) => work.get().datagram().arrival(),
            Input::Direct { datagram, .. } => datagram.arrival(),
        }
    }

    /// The reason for this call.
    pub fn reason(&self) -> UnmatchedReason<'_, LocalOf<E>> {
        match &self.input {
            Input::Initial(loan) => UnmatchedReason::Initial(loan.initial()),
            Input::Returned(work) => UnmatchedReason::Initial(work.get().initial()),
            Input::Direct { reason, .. } => UnmatchedReason::Other(*reason),
        }
    }

    /// Keep only what is needed for an independent Version Negotiation
    /// response. Too-short and inapplicable datagrams give no response.
    pub fn version_response(&self) -> Option<VersionResponse<E>> {
        let Input::Direct {
            datagram,
            reason: Unmatched::UnsupportedVersion(version),
        } = &self.input
        else {
            return None;
        };
        let births = &self.origin.births;
        let declaration = births.declarations(&datagram.link().registration())?;
        VersionResponse::for_datagram(
            datagram,
            *version,
            births.offered_versions(Some(&declaration)),
        )
    }

    /// Retain the whole input for later use. Transfers an existing copy.
    /// The host accounts for the bytes of direct misses it retains.
    ///
    /// # Errors
    ///
    /// Fails only when a new Initial copy would exceed the provider's budget.
    pub fn try_keep(self) -> Result<RetainedDatagram<E>, ReflowCopyRefusedError> {
        let work = match self.input {
            Input::Initial(loan) => loan.try_keep()?,
            Input::Returned(work) => work.take(),
            Input::Direct { datagram, reason } => {
                let (payload, arrival) = datagram.into_parts();
                let datagram = ReceivedDatagram::new(CopiedPayload::from(payload), arrival);
                if let Unmatched::UnsupportedVersion(version) = reason {
                    let births = &self.origin.births;
                    let Some(declaration) = births.declarations(&datagram.link().registration())
                    else {
                        return Ok(RetainedDatagram::Other { datagram, reason });
                    };
                    let offered = births.offered_versions(Some(&declaration)).to_vec();
                    return Ok(RetainedDatagram::UnsupportedVersion {
                        datagram,
                        version,
                        offered,
                    });
                }
                return Ok(RetainedDatagram::Other { datagram, reason });
            }
        };
        Ok(RetainedDatagram::Initial(UnclaimedInitial {
            origin: Arc::downgrade(self.origin),
            work,
        }))
    }
}

impl<E: EndpointChoices> UnclaimedInitial<E> {
    #[cfg(test)]
    pub(crate) fn into_work(self) -> WorkOf<E> {
        self.work
    }

    /// The retained datagram.
    pub fn datagram(&self) -> &DatagramOf<E> {
        self.work.datagram()
    }

    /// The first packet's routing interpretation.
    pub fn initial(&self) -> &RecognizedInitial<LocalOf<E>> {
        self.work.initial()
    }

    /// Offer this input to receivers added since it was last routed.
    /// This includes receivers created for earlier datagrams in the same
    /// batch. The original endpoint is used even in a queue shared by
    /// several endpoints. A receiver that declined it is not offered it
    /// again. On `Ok(None)`, a new receiver got the opportunity to claim
    /// it. If they all decline, the input returns through the callback.
    ///
    /// # Errors
    ///
    /// Returns the input if its original endpoint no longer exists.
    #[allow(
        clippy::result_large_err,
        reason = "the caller regains the intact datagram"
    )]
    pub fn recheck(self) -> Result<Option<Self>, EndpointGoneError<E>> {
        let Some(domain) = self.origin.upgrade() else {
            return Err(EndpointGoneError { input: self });
        };
        Ok(self.offer(&domain))
    }

    fn offer(self, domain: &Domain<E>) -> Option<Self> {
        domain
            .router
            .offer_to_existing_entries(self.work)
            .map(|work| Self {
                origin: self.origin,
                work,
            })
    }
}

/// The routing domain has been released. Keeping a datagram does not keep
/// the endpoint or its binding drivers alive.
#[derive(Snafu)]
#[snafu(display("the originating endpoint was released"))]
pub struct EndpointGoneError<E: EndpointChoices> {
    /// The original datagram and its accounting ticket.
    pub input: UnclaimedInitial<E>,
}

impl<E: EndpointChoices> fmt::Debug for EndpointGoneError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointGoneError").finish_non_exhaustive()
    }
}

impl<E: EndpointChoices> fmt::Debug for UnclaimedInitial<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnclaimedInitial")
            .field("version", &self.initial().version())
            .field("bytes", &self.datagram().as_ref().len())
            .finish_non_exhaustive()
    }
}

/// The part of an unsupported-version datagram needed for an independent
/// response. The binding's version offer is captured while it is still live.
pub struct VersionResponse<E: EndpointChoices> {
    request: PendingVersionNegotiation<LinkOf<E>>,
    offered: Vec<Version>,
}

impl<E: EndpointChoices> VersionResponse<E> {
    fn for_datagram<P: AsRef<[u8]>>(
        datagram: &ReceivedDatagram<P, LinkOf<E>>,
        version: Version,
        offered: &[Version],
    ) -> Option<Self> {
        let request =
            PendingVersionNegotiation::from_datagram(version, datagram, LinkOf::<E>::clone)?;
        Some(Self {
            request,
            offered: offered.to_vec(),
        })
    }

    /// The two connection IDs, peer's version and return link.
    pub fn request(&self) -> &PendingVersionNegotiation<LinkOf<E>> {
        &self.request
    }

    /// The supported versions of the binding that received this input.
    pub fn offered_versions(&self) -> &[Version] {
        &self.offered
    }

    /// Make a complete response which can be sent by another task.
    ///
    /// # Errors
    ///
    /// Returns the random source's error if the reserved version or
    /// unused header bits could not be drawn.
    pub fn encode(
        &self,
        random: &impl Random,
    ) -> Result<StatelessResponse<LinkOf<E>>, RandomError> {
        let payload = encode_version_negotiation(
            &self.request.client_dcid,
            &self.request.client_scid,
            self.request.client_version,
            &self.offered,
            random,
        )?;
        Ok(StatelessResponse {
            link: self.request.link.clone(),
            payload,
        })
    }
}

/// Routes an unclaimed input to the receiver of the original domain.
#[doc(hidden)]
pub struct UnclaimedWorkPoster<E: EndpointChoices> {
    quota: Arc<ByteQuota>,
    origin: Weak<Domain<E>>,
    receiver: E::Unmatched,
}

impl<E: EndpointChoices> UnclaimedWorkPoster<E> {
    pub(crate) fn new(
        origin: Weak<Domain<E>>,
        receiver: E::Unmatched,
        quota: Arc<ByteQuota>,
    ) -> Self {
        Self {
            origin,
            receiver,
            quota,
        }
    }

    pub(crate) fn close(&self) {
        self.receiver.close();
    }

    fn receive(&self, input: Input<'_, E>) {
        let Some(domain) = self.origin.upgrade() else {
            return;
        };
        if !domain.is_closed() {
            self.receiver.receive(UnmatchedDatagram {
                origin: &domain,
                input,
            });
        }
    }

    pub(crate) fn direct(&self, reason: Unmatched, datagram: ReceivedDatagram<&[u8], LinkOf<E>>) {
        self.receive(Input::Direct { reason, datagram });
    }
}

impl<E: EndpointChoices> ReflowProvider<CopiedPayload, LinkOf<E>> for UnclaimedWorkPoster<E> {
    type Ticket = ByteCharge;

    fn admit_copy(&self, len: usize) -> Option<ByteCharge> {
        self.quota.charge(len)
    }

    fn borrow_initial(&self, input: Loan<'_, E>) {
        self.receive(Input::Initial(input));
    }

    fn hand_off(&self, work: WorkOf<E>) {
        self.receive(Input::Returned(Returned(&mut Some(work))));
    }

    fn copy_refused(&self) {
        self.quota.count_refused();
    }
}

impl<E: EndpointChoices> fmt::Debug for UnclaimedWorkPoster<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnclaimedWorkPoster")
            .field("used", &self.quota.used())
            .finish_non_exhaustive()
    }
}

impl<E: EndpointChoices> RetainedDatagram<E> {
    /// Generate the same reply material whether the datagram was classified
    /// on receipt or left in a host queue first.
    pub fn version_response(&self) -> Option<VersionResponse<E>> {
        match self {
            Self::UnsupportedVersion {
                datagram,
                version,
                offered,
            } => VersionResponse::for_datagram(datagram, *version, offered),
            Self::Initial(_) | Self::Other { .. } => None,
        }
    }
}
