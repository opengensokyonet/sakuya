//! The datagram router: first-round classification, lookup and delivery

use alloc::sync::Arc;
use core::fmt;
use core::marker::PhantomData;

use sakuya_link::ReceivedDatagram;
use sakuya_wire::version::Version;
use sakuya_wire_v1::connection_id::StatelessResetToken;
use sakuya_wire_v1::header::{V1, VersionRecognizer};

mod classify;
mod publication;
pub use publication::InitialPublication;
pub(super) mod sealed;

use super::acceptance::{
    InitialAcceptance, InitialDatagramReceiver, InitialReceiverFactory, ReflowHandoff,
    ReflowProvider, ResumeOutcome, UnclaimedWork,
};
use super::association::MatchAssociation;
use super::index::{
    FrozenEntries, OfferedRouteHistory, RouteIndex, collect, fresh_initial_entries,
};
use super::interpretation::RecognizedInitial;
use super::recognizer::ConnectionIdRecognizer;
use super::reset::{StatelessResetDetector, StatelessResetTarget};
use crate::claim::erased::ErasedDatagramDeliverer;
use crate::claim::finish::{ReleaseUnclaimed, UnclaimedHandoff};
use crate::claim::group::dispatch_claim;
use crate::claim::route_match::DatagramRouteMatchInfo;
use crate::claim::shared::DatagramFinishPolicy;
use classify::{Classification, Queries, classify};

/// Why [`DatagramRouter::route_with`] handed the caller a datagram.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unmatched {
    /// An unsupported non-zero version. No lookup was attempted.
    /// [`DatagramRouter::route`] sends it to the [`VersionService`].
    UnsupportedVersion(Version),
    /// No entry applied to any readable short header interpretation.
    Short {
        /// At least one readable interpretation had a non-empty destination
        /// connection ID. Only then does [`DatagramRouter::route`] call the
        /// [`StatelessResetService`]. A response still requires the checks
        /// of RFC 9000 §10.3.
        nonempty_dcid: bool,
        /// A clear bit may indicate unrelated traffic. Never send a reset for it.
        fixed_bit: bool,
    },
    /// A supported long header or Version Negotiation packet found no
    /// entry and did not enter the new connection path.
    /// [`DatagramRouter::route`] releases this input.
    Long,
}

/// Handles datagrams of a version this side does not support.
///
/// Only the version-independent fields of such a datagram can be read, so it
/// is never routed by version 1 rules. A version service may, for example,
/// answer with Version Negotiation where the role and the protocol allow it.
/// Version Negotiation packets themselves (version 0) are not unsupported
/// versions; they go to the existing client entries.
pub trait VersionService<Payload, Link: sakuya_link::Link> {
    /// Takes over a datagram whose first packet has the non-zero `version`.
    fn unsupported_version(&self, version: Version, datagram: ReceivedDatagram<Payload, Link>);
}

/// No version service: datagrams of unsupported versions are released.
impl<Payload, Link: sakuya_link::Link> VersionService<Payload, Link> for () {
    fn unsupported_version(&self, _version: Version, _datagram: ReceivedDatagram<Payload, Link>) {}
}

/// Takes over short header datagrams that no route entry applies to.
///
/// It is the entry point for sending a stateless reset ([RFC 9000 §10.3]),
/// unrelated to detecting one this side receives
/// ([`StatelessResetDetector`]). [`DatagramRouter::route`] calls it synchronously, with
/// ownership of the datagram, when the first packet has a short header with
/// the QUIC Bit set, at
/// least one interpretation the recognizer yields reads a non-empty
/// destination connection ID, and the lookups found no entry at all. Short
/// headers read only with a zero-length destination connection ID, and those
/// whose candidates all exit, are released instead.
///
/// [RFC 9000 §10.3]: https://www.rfc-editor.org/rfc/rfc9000.html#section-10.3
pub trait StatelessResetService<Payload, Link: sakuya_link::Link> {
    /// Takes over a short header datagram no route entry applies to.
    fn unclaimed_short_header(&self, datagram: ReceivedDatagram<Payload, Link>);
}

/// No stateless reset service: unclaimed short header datagrams are released.
impl<Payload, Link: sakuya_link::Link> StatelessResetService<Payload, Link> for () {
    fn unclaimed_short_header(&self, _datagram: ReceivedDatagram<Payload, Link>) {}
}

/// Whether and how a router accepts new Initial receivers.
///
/// It is implemented by `()`, which never creates a receiver and releases
/// every unclaimed datagram, and by [`InitialAcceptance`]. The mode decides
/// the [handoff](crate::claim::deliverer::DatagramDeliverer::Handoff) that the
/// deliverers of the routing domain name:
///
/// | Mode | Handoff |
/// | --- | --- |
/// | `()` | [`ReleaseUnclaimed`] |
/// | `InitialAcceptance<Factory, Provider>` | [`ReflowHandoff<Provider, Local>`](ReflowHandoff) |
///
/// Neither mode requires `Send`: a routing domain used on one thread accepts
/// new Initials with local deliverers, datagrams and providers, and a domain
/// shared between threads is `Send` because its parts are.
pub trait InitialAcceptanceMode<Payload, Link: sakuya_link::Link, Index: RouteIndex<Link::Local>>:
    sealed::AcceptanceMode<Payload, Link, Index>
{
}

impl<Payload, Link: sakuya_link::Link, Index: RouteIndex<Link::Local>, Mode>
    InitialAcceptanceMode<Payload, Link, Index> for Mode
where
    Mode: sealed::AcceptanceMode<Payload, Link, Index>,
{
}

/// No acceptance: every Initial is offered to the existing entries only.
impl<Payload, Link: sakuya_link::Link, Index: RouteIndex<Link::Local>>
    sealed::AcceptanceMode<Payload, Link, Index> for ()
{
    type Handoff = ReleaseUnclaimed;
    type Ticket = ();
    type Output = !;

    fn first_round(
        &self,
        _initial: &RecognizedInitial<Link::Local>,
        _datagram: &ReceivedDatagram<&[u8], Link>,
        _frozen: &FrozenEntries<Index::Target, Link::Local>,
    ) -> Option<DatagramFinishPolicy<ReleaseUnclaimed>> {
        Some(DatagramFinishPolicy::LastTakes)
    }

    fn try_resume(
        &self,
        _index: &Index,
        work: UnclaimedWork<Payload, Link, ()>,
    ) -> ResumeOutcome<!, UnclaimedWork<Payload, Link, ()>> {
        ResumeOutcome::Unpublished(work)
    }

    fn offer_to_existing_entries(
        &self,
        _index: &Index,
        work: UnclaimedWork<Payload, Link, ()>,
    ) -> Option<UnclaimedWork<Payload, Link, ()>> {
        Some(work)
    }
}

/// An Initial that a local connection ID of an entry was found by goes to
/// the entries found, the last candidate taking what the others left, and
/// is never handed off: only the endpoint that issued the connection ID can
/// have given it to the peer, so the datagram belongs to one of those
/// connections and makes no new one. The others are handed off once every
/// candidate left them, unless the factory does not admit them.
impl<Payload, Link, Index, Factory, Provider> sealed::AcceptanceMode<Payload, Link, Index>
    for InitialAcceptance<Factory, Provider>
where
    Payload: AsRef<[u8]> + for<'b> From<&'b [u8]>,
    Link: sakuya_link::Link,
    Index: RouteIndex<Link::Local>,
    Index::Target: ErasedDatagramDeliverer<
            ReceivedDatagram<Payload, Link>,
            Link,
            ReflowHandoff<Provider, Link::Local, Provider::Ticket>,
        >,
    Factory: InitialReceiverFactory<Payload, Link, Index>,
    Provider: ReflowProvider<Payload, Link>,
{
    type Handoff = ReflowHandoff<Provider, Link::Local, Provider::Ticket>;
    type Ticket = Provider::Ticket;
    type Output = <Factory::Receiver as InitialDatagramReceiver<Payload, Link, Index>>::Output;

    fn first_round(
        &self,
        initial: &RecognizedInitial<Link::Local>,
        datagram: &ReceivedDatagram<&[u8], Link>,
        frozen: &FrozenEntries<Index::Target, Link::Local>,
    ) -> Option<DatagramFinishPolicy<Self::Handoff>> {
        let local = frozen
            .iter()
            .any(|(_, association, _)| matches!(association, MatchAssociation::LocalCid(_)));
        if local || !self.factory().admits(initial, datagram) {
            return Some(DatagramFinishPolicy::LastTakes);
        }
        if frozen.is_empty() {
            self.borrow_initial::<Payload, Link>(datagram, initial);
            return None;
        }
        let mut offered = OfferedRouteHistory::new();
        for (entry, _, interpretation) in frozen {
            offered.record(entry, *interpretation);
        }
        Some(DatagramFinishPolicy::OnUnclaimed(ReflowHandoff::new(
            self.provider(),
            offered,
            initial.clone(),
            None,
        )))
    }

    fn try_resume(
        &self,
        index: &Index,
        work: UnclaimedWork<Payload, Link, Provider::Ticket>,
    ) -> ResumeOutcome<Self::Output, UnclaimedWork<Payload, Link, Provider::Ticket>> {
        publication::resume_with(self, index, work, |publication| {
            publication.try_publish();
        })
    }

    fn offer_to_existing_entries(
        &self,
        index: &Index,
        work: UnclaimedWork<Payload, Link, Provider::Ticket>,
    ) -> Option<UnclaimedWork<Payload, Link, Provider::Ticket>> {
        let (datagram, mut offered, initial, ticket) = work.into_parts();
        let fresh = fresh_initial_entries(index, &initial, &mut offered);
        if fresh.is_empty() {
            return Some(UnclaimedWork::from_parts(
                datagram, offered, initial, ticket,
            ));
        }
        let handoff = ReflowHandoff::new(self.provider(), offered, initial, ticket);
        dispatch(
            &lent(&datagram),
            DatagramFinishPolicy::OnUnclaimed(handoff),
            fresh,
        );
        None
    }
}

/// Routes received datagrams of one routing domain to its route entries.
///
/// A router combines the [`RouteIndex`] of the domain, `Index`, with the
/// components the domain is configured with: the short header
/// [`ConnectionIdRecognizer`], a [`StatelessResetDetector`], a
/// [`VersionService`], the [acceptance](InitialAcceptanceMode) of new Initial
/// receivers and a [`StatelessResetService`]. The last four default to `()`,
/// which means "not provided". The index names the erased deliverer type of
/// the domain ([`RouteIndex::Target`]), whose handoff the acceptance mode
/// decides. `Payload` is the owned payload of the copies routing makes of a
/// datagram: the reflow copy of a datagram that may be handed off, and the
/// copy handed to the version service or the stateless reset service.
/// The router has no runtime, task spawner or polling loop of its own:
/// [`route`](Self::route) and [`resume`](Self::resume) do their work on the
/// caller's stack and return. `R` is the long-header [`VersionRecognizer`]
/// (defaulting to [`V1`]).
pub struct DatagramRouter<
    Payload,
    Link: sakuya_link::Link,
    Index,
    Recognizer,
    Reset = (),
    Versions = (),
    Acceptance = (),
    ResetService = (),
    R = V1,
> {
    index: Index,
    recognizer: Recognizer,
    reset: Reset,
    versions: Versions,
    acceptance: Acceptance,
    reset_service: ResetService,
    version_recognizer: R,
    datagram: PhantomData<fn(ReceivedDatagram<Payload, Link>)>,
}

impl<Payload, Link: sakuya_link::Link, Index, Recognizer>
    DatagramRouter<Payload, Link, Index, Recognizer>
{
    /// Routes into `index`, reading short headers with `recognizer`, without
    /// stateless reset detection, version service or Initial acceptance.
    pub fn new(index: Index, recognizer: Recognizer) -> Self {
        Self::with_recognizer(index, recognizer, V1)
    }
}

impl<Payload, Link: sakuya_link::Link, Index, Recognizer, R>
    DatagramRouter<Payload, Link, Index, Recognizer, (), (), (), (), R>
{
    /// Routes into `index`, reading short headers with `recognizer` and long
    /// headers with `version_recognizer`.
    pub fn with_recognizer(index: Index, recognizer: Recognizer, version_recognizer: R) -> Self {
        Self {
            index,
            recognizer,
            reset: (),
            versions: (),
            acceptance: (),
            reset_service: (),
            version_recognizer,
            datagram: PhantomData,
        }
    }
}

impl<
    Payload,
    Link: sakuya_link::Link,
    Index,
    Recognizer,
    Reset,
    Versions,
    Acceptance,
    ResetService,
    R,
> DatagramRouter<Payload, Link, Index, Recognizer, Reset, Versions, Acceptance, ResetService, R>
{
    /// Checks datagrams with `reset` before ordinary routing, except those
    /// with a short header that an entry applies to, which their receivers
    /// check ([`route`](DatagramRouter::route)).
    #[must_use = "use the returned value to apply the configuration"]
    pub fn with_stateless_reset<Detector>(
        self,
        reset: Detector,
    ) -> DatagramRouter<
        Payload,
        Link,
        Index,
        Recognizer,
        Detector,
        Versions,
        Acceptance,
        ResetService,
        R,
    > {
        DatagramRouter {
            index: self.index,
            recognizer: self.recognizer,
            reset,
            versions: self.versions,
            acceptance: self.acceptance,
            reset_service: self.reset_service,
            version_recognizer: self.version_recognizer,
            datagram: PhantomData,
        }
    }

    /// Sets the [`VersionService`] for [`route`](Self::route).
    /// [`route_with`](Self::route_with) bypasses it.
    #[must_use = "use the returned value to apply the configuration"]
    pub fn with_version_service<Service>(
        self,
        versions: Service,
    ) -> DatagramRouter<Payload, Link, Index, Recognizer, Reset, Service, Acceptance, ResetService, R>
    {
        DatagramRouter {
            index: self.index,
            recognizer: self.recognizer,
            reset: self.reset,
            versions,
            acceptance: self.acceptance,
            reset_service: self.reset_service,
            version_recognizer: self.version_recognizer,
            datagram: PhantomData,
        }
    }

    /// Accepts new Initial receivers with `acceptance`.
    #[must_use = "use the returned value to apply the configuration"]
    pub fn with_initial_acceptance<Factory, Provider>(
        self,
        acceptance: InitialAcceptance<Factory, Provider>,
    ) -> DatagramRouter<
        Payload,
        Link,
        Index,
        Recognizer,
        Reset,
        Versions,
        InitialAcceptance<Factory, Provider>,
        ResetService,
        R,
    > {
        DatagramRouter {
            index: self.index,
            recognizer: self.recognizer,
            reset: self.reset,
            versions: self.versions,
            acceptance,
            reset_service: self.reset_service,
            version_recognizer: self.version_recognizer,
            datagram: PhantomData,
        }
    }

    /// Sets the [`StatelessResetService`] for [`route`](Self::route).
    /// [`route_with`](Self::route_with) bypasses it.
    #[must_use = "use the returned value to apply the configuration"]
    pub fn with_stateless_reset_service<Service>(
        self,
        service: Service,
    ) -> DatagramRouter<Payload, Link, Index, Recognizer, Reset, Versions, Acceptance, Service, R>
    {
        DatagramRouter {
            index: self.index,
            recognizer: self.recognizer,
            reset: self.reset,
            versions: self.versions,
            acceptance: self.acceptance,
            reset_service: service,
            version_recognizer: self.version_recognizer,
            datagram: PhantomData,
        }
    }

    /// The index of the routing domain, for registering route entries.
    pub fn index(&self) -> &Index {
        &self.index
    }
}

impl<Payload, Link, Index, Recognizer, Reset, Versions, Acceptance, ResetService, R>
    DatagramRouter<Payload, Link, Index, Recognizer, Reset, Versions, Acceptance, ResetService, R>
where
    Payload: AsRef<[u8]> + for<'b> From<&'b [u8]>,
    Link: sakuya_link::Link,
    Index: RouteIndex<Link::Local>,
    Index::Target:
        ErasedDatagramDeliverer<ReceivedDatagram<Payload, Link>, Link, Acceptance::Handoff>,
    Recognizer: ConnectionIdRecognizer<Link::Local, Link::Peer>,
    Reset: StatelessResetDetector<Link::Local, Link::Peer>,
    Versions: VersionService<Payload, Link>,
    Acceptance: InitialAcceptanceMode<Payload, Link, Index>,
    ResetService: StatelessResetService<Payload, Link>,
    R: VersionRecognizer,
{
    /// Routes one datagram as it arrived from its link, its bytes still lent
    /// by the link.
    ///
    /// Its first packet is classified. Unless it is a short header that some
    /// entry applies to, the datagram is then checked for a received stateless
    /// reset; a hit releases it and runs the target. Otherwise every lookup
    /// completes, the complete set of candidates is frozen, and only then is
    /// each deliverer given the datagram, to copy, with its candidate.
    /// Everything is done before this returns, so the link's buffer is not
    /// kept.
    ///
    /// **A deliverer given a short header is given it unchecked.** Its receiver
    /// must compare the datagram's last bytes with the tokens of the arrival
    /// link's peer when the first packet cannot be opened ([RFC 9000
    /// §10.3.1]), and so must a deliverer whose receiver opens no packets or
    /// did not take the datagram; a reset is missed otherwise. The router's
    /// detector finds the target
    /// ([`StatelessResetTokens::detect_from`](super::reset::StatelessResetTokens::detect_from)).
    ///
    /// [RFC 9000 §10.3.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-10.3.1
    ///
    /// | First packet | Looked up | When no candidate is left |
    /// | --- | --- | --- |
    /// | Fields needed for lookup not readable | nothing | released; later bytes are not searched for another packet |
    /// | Recognized long header or short header with clear QUIC Bit | only entries accepting both values | new attempts require a compatible link, unmatched short headers never trigger replies |
    /// | Supported Initial or 0-RTT the domain may accept | local and Initial associations, or the zero-length one of this side's end of the arrival link; on-unclaimed | reflow, then a recheck that may publish a new receiver |
    /// | Supported Initial or 0-RTT otherwise | the same entries; last takes | released |
    /// | Supported Handshake or Retry | the local association, or the zero-length one; last takes | released |
    /// | Short header | every interpretation the recognizer yields; last takes | released; handed to the stateless reset service instead when the bit is set, nothing was found and an interpretation reads a non-empty destination connection ID |
    /// | Version Negotiation | the local association of its destination connection ID, or the zero-length one; last takes | released |
    /// | Unsupported non-zero version | nothing | handed to the version service |
    ///
    /// For direct access to misses, see [`route_with`](Self::route_with).
    ///
    /// The services and the handoff take copies, made of the datagram as
    /// they are needed. Entries registered after the set was frozen do not
    /// join this round. The call returns once every candidate was
    /// delivered; it does not wait for any receiver to decide.
    pub fn route(&self, datagram: ReceivedDatagram<&[u8], Link>) {
        self.route_with(datagram, |reason, datagram| match reason {
            Unmatched::UnsupportedVersion(version) => {
                self.versions.unsupported_version(version, owned(&datagram));
            }
            Unmatched::Short {
                nonempty_dcid: true,
                fixed_bit: true,
            } => {
                self.reset_service.unclaimed_short_header(owned(&datagram));
            }
            Unmatched::Short { .. } | Unmatched::Long => {}
        });
    }

    /// Routes as [`route`](Self::route) does, giving direct misses to
    /// `unmatched` instead. Neither the configured [`VersionService`] nor
    /// the [`StatelessResetService`] runs for this call, even if the
    /// callback drops the datagram.
    ///
    /// The callback runs synchronously at most once, outside the index.
    /// It takes the [reason](Unmatched) and the original datagram by value,
    /// including its arrival facts and all coalesced packets. The bytes
    /// retain their input lifetime `'a`, so the loan can outlive the callback.
    /// Routing makes no copy for it.
    ///
    /// A received stateless reset is detected as [`route`](Self::route) says:
    /// before anything else is done with the datagram, except that a short
    /// header an entry applies to is delivered **unchecked**, and its receiver
    /// must check it when the first packet does not open. A hit runs the
    /// target and ends routing without a callback. An unreadable first packet,
    /// a packet discarded during classification, or a short header without a
    /// readable interpretation also produces none.
    ///
    /// For a supported Initial or 0-RTT without candidates, if the
    /// configured factory admits it, [`ReflowProvider::borrow_initial`]
    /// gets it even if the provider decides against keeping it. Otherwise
    /// such a miss is [`Unmatched::Long`]. Once a candidate is found, even
    /// if every candidate declines, the round follows its usual delivery
    /// and reflow rules and never calls `unmatched`.
    pub fn route_with<'a>(
        &self,
        datagram: ReceivedDatagram<&'a [u8], Link>,
        unmatched: impl FnOnce(Unmatched, ReceivedDatagram<&'a [u8], Link>),
    ) {
        let bytes = *datagram.payload();
        let link = datagram.link().id();
        let classified = classify(
            bytes,
            link,
            &self.recognizer,
            &self.version_recognizer,
            self.index.may_accept_clear_quic_bit(),
            datagram.arrival().allows_any_first_byte(),
        );
        // A short header an entry applies to goes to its deliverers without
        // the check: they make it when its first packet does not open.
        if let Classification::RouteShort { queries, .. } = &classified {
            let frozen = self.freeze(queries);
            if !frozen.is_empty() {
                dispatch(&datagram, DatagramFinishPolicy::LastTakes, frozen);
                return;
            }
        }
        let reset = bytes
            .last_chunk::<{ StatelessResetToken::LEN }>()
            .and_then(|tail| self.reset.detect(&StatelessResetToken::new(*tail), link));
        if let Some(target) = reset {
            drop(datagram);
            target.stateless_reset_received();
            return;
        }
        match classified {
            Classification::Release => {}
            Classification::Unsupported(version) => {
                unmatched(Unmatched::UnsupportedVersion(version), datagram);
            }
            Classification::Route(queries) => {
                let frozen = self.freeze(&queries);
                if frozen.is_empty() {
                    unmatched(Unmatched::Long, datagram);
                } else {
                    dispatch(&datagram, DatagramFinishPolicy::LastTakes, frozen);
                }
            }
            Classification::RouteShort {
                queries,
                fixed_bit,
                nonempty_dcid,
            } => {
                // No readable interpretation is not a lookup miss.
                if !queries.is_empty() {
                    unmatched(
                        Unmatched::Short {
                            nonempty_dcid,
                            fixed_bit,
                        },
                        datagram,
                    );
                }
            }
            Classification::RouteInitial { queries, initial } => {
                let frozen = self.freeze(&queries);
                if !initial.fixed_bit() && !datagram.arrival().allows_any_first_byte() {
                    if !frozen.is_empty() {
                        dispatch(&datagram, DatagramFinishPolicy::LastTakes, frozen);
                    }
                    return;
                }
                let Some(finish) = self.acceptance.first_round(&initial, &datagram, &frozen) else {
                    return;
                };
                if frozen.is_empty() && matches!(finish, DatagramFinishPolicy::LastTakes) {
                    unmatched(Unmatched::Long, datagram);
                } else {
                    dispatch(&datagram, finish, frozen);
                }
            }
        }
    }

    /// Runs [`try_resume`](Self::try_resume) after the handoff returns,
    /// releasing any unpublished work. Only publication returns a value.
    pub fn resume(
        &self,
        work: UnclaimedWork<Payload, Link, Acceptance::Ticket>,
    ) -> Option<Acceptance::Output> {
        match self.try_resume(work) {
            ResumeOutcome::Published(output) => Some(output),
            ResumeOutcome::Offered | ResumeOutcome::Unpublished(_) => None,
        }
    }

    /// Runs one reflow round, returning the work if it could neither be
    /// offered nor published. A router without acceptance returns it directly.
    ///
    /// Call only after [`ReflowProvider::hand_off`] has returned. Preparation
    /// runs outside the index. Within one access to the Initial's key, fresh
    /// candidates take priority even if preparation failed or publication
    /// stopped. Delivery and cleanup run outside the index.
    pub fn try_resume(
        &self,
        work: UnclaimedWork<Payload, Link, Acceptance::Ticket>,
    ) -> ResumeOutcome<Acceptance::Output, UnclaimedWork<Payload, Link, Acceptance::Ticket>> {
        self.acceptance.try_resume(&self.index, work)
    }

    /// Offers work a reflow provider took over to the existing entries only:
    /// those under the Initial's key that apply and had no chance at the
    /// datagram yet, entries published since the last round among them.
    ///
    /// They are read within one entry access and delivered outside the
    /// index as [`resume`](Self::resume) delivers them, so the work comes
    /// back to the provider if they all leave it. When there are none,
    /// nothing is prepared or published and the work is given back as it
    /// was, for the caller to check before it resumes the work. This keeps
    /// a check that is meant for a datagram no entry takes, such as a
    /// stateless Retry, from running on a datagram an entry published after
    /// the work was handed off would take. Call it, like `resume`, after the
    /// call that handed the work off has returned. A router without
    /// acceptance gives the work back.
    #[must_use = "dropping the work given back releases the datagram"]
    pub fn offer_to_existing_entries(
        &self,
        work: UnclaimedWork<Payload, Link, Acceptance::Ticket>,
    ) -> Option<UnclaimedWork<Payload, Link, Acceptance::Ticket>> {
        self.acceptance.offer_to_existing_entries(&self.index, work)
    }

    /// Completes every lookup of one round.
    fn freeze(&self, queries: &Queries<Link::Local>) -> FrozenEntries<Index::Target, Link::Local> {
        let mut frozen = FrozenEntries::new();
        for (lookup, interpretation) in queries {
            collect(&self.index, lookup, *interpretation, &mut frozen);
        }
        frozen
    }
}

impl<
    Payload,
    Link: sakuya_link::Link,
    Index: fmt::Debug,
    Recognizer,
    Reset,
    Versions,
    Acceptance,
    ResetService,
    R,
> fmt::Debug
    for DatagramRouter<
        Payload,
        Link,
        Index,
        Recognizer,
        Reset,
        Versions,
        Acceptance,
        ResetService,
        R,
    >
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatagramRouter")
            .field("index", &self.index)
            .finish_non_exhaustive()
    }
}

/// Delivers `datagram` to the entries of one round, each with its candidate;
/// the reflow copy is made only when `finish` may hand it off.
fn dispatch<Payload, Link, Handoff, Target>(
    datagram: &ReceivedDatagram<&[u8], Link>,
    finish: DatagramFinishPolicy<Handoff>,
    frozen: FrozenEntries<Target, Link::Local>,
) where
    Payload: for<'b> From<&'b [u8]>,
    Link: sakuya_link::Link,
    Handoff: UnclaimedHandoff<ReceivedDatagram<Payload, Link>>,
    Target: ?Sized + ErasedDatagramDeliverer<ReceivedDatagram<Payload, Link>, Link, Handoff>,
{
    let entries = frozen
        .into_iter()
        .map(|(entry, association, interpretation)| {
            (
                Arc::clone(entry.deliverer()),
                DatagramRouteMatchInfo::new(association, interpretation),
            )
        });
    dispatch_claim(datagram, finish, || owned(datagram), entries);
}

/// A copy of `datagram` that owns its bytes, in an allocation of their
/// size as `Payload` makes it.
pub(super) fn owned<Payload, Link>(
    datagram: &ReceivedDatagram<&[u8], Link>,
) -> ReceivedDatagram<Payload, Link>
where
    Payload: for<'b> From<&'b [u8]>,
    Link: sakuya_link::Link,
{
    ReceivedDatagram::new(
        Payload::from(datagram.payload()),
        datagram.arrival().clone(),
    )
}

/// `datagram` lent, as routing delivers it.
fn lent<Payload, Link>(datagram: &ReceivedDatagram<Payload, Link>) -> ReceivedDatagram<&[u8], Link>
where
    Payload: AsRef<[u8]>,
    Link: sakuya_link::Link,
{
    ReceivedDatagram::new(datagram.payload().as_ref(), datagram.arrival().clone())
}
