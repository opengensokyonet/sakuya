//! The datagram router: first-round classification, lookup and delivery

use alloc::sync::Arc;
use core::fmt;
use core::marker::PhantomData;

use sakuya_link::{LinkId, ReceivedDatagram};
use sakuya_wire::header::{
    HeaderForm,
    codec::{read_long_header, read_short_header, read_version_negotiation},
};
use sakuya_wire::version::Version;
use sakuya_wire_v1::connection_id::{ConnectionId, NonEmptyCid, StatelessResetToken};
use sakuya_wire_v1::header::LongPacketType;
use sakuya_wire_v1::header::codec::read_long_packet;
use sakuya_wire_v1::header::{FIXED_BIT, VERSION};
use smallvec::SmallVec;

use super::acceptance::{
    InitialAcceptance, InitialDatagramReceiver, InitialReceiverFactory, ReflowHandoff,
    ReflowProvider, UnclaimedWork,
};
use super::association::MatchAssociation;
use super::index::{
    FrozenEntries, Lookup, OfferedRouteHistory, Recheck, RouteIndex, collect,
    fresh_initial_entries, recheck_initial,
};
use super::interpretation::{FirstPacketInterpretation, RecognizedInitial};
use super::recognizer::ConnectionIdRecognizer;
use super::reset::{StatelessResetDetector, StatelessResetTarget};
use crate::claim::erased::ErasedDatagramDeliverer;
use crate::claim::finish::{ReleaseUnclaimed, UnclaimedHandoff};
use crate::claim::group::prepare_claim;
use crate::claim::route_match::DatagramRouteMatchInfo;
use crate::claim::shared::DatagramFinishPolicy;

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
/// ([`StatelessResetDetector`]). Routing calls it on the caller's stack, with
/// ownership of the datagram, when the first packet has a short header, at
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

pub(super) mod sealed {
    use super::super::acceptance::UnclaimedWork;
    use super::super::index::{FrozenEntries, RouteIndex};
    use super::super::interpretation::RecognizedInitial;
    use crate::claim::finish::UnclaimedHandoff;
    use crate::claim::shared::DatagramFinishPolicy;
    use sakuya_link::ReceivedDatagram;

    /// The routing decisions that depend on Initial acceptance.
    pub trait AcceptanceMode<Payload, Link: sakuya_link::Link, Index: RouteIndex<Link::Local>> {
        /// What takes over an acceptable Initial that every candidate left.
        type Handoff: UnclaimedHandoff<ReceivedDatagram<Payload, Link>>;

        /// What the reflow copy of a datagram carries until it is released.
        type Ticket;

        /// The finish policy of a first-round supported Initial.
        fn first_round(
            &self,
            initial: &RecognizedInitial<Link::Local>,
            datagram: &ReceivedDatagram<&[u8], Link>,
            frozen: &FrozenEntries<Index::Target, Link::Local>,
        ) -> DatagramFinishPolicy<Self::Handoff>;

        /// Runs one reflow round.
        fn resume(&self, index: &Index, work: UnclaimedWork<Payload, Link, Self::Ticket>);

        /// Offers the work to the existing entries that had no chance at it
        /// yet, or gives it back.
        fn offer_to_existing_entries(
            &self,
            index: &Index,
            work: UnclaimedWork<Payload, Link, Self::Ticket>,
        ) -> Option<UnclaimedWork<Payload, Link, Self::Ticket>>;
    }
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

    fn first_round(
        &self,
        _initial: &RecognizedInitial<Link::Local>,
        _datagram: &ReceivedDatagram<&[u8], Link>,
        _frozen: &FrozenEntries<Index::Target, Link::Local>,
    ) -> DatagramFinishPolicy<ReleaseUnclaimed> {
        DatagramFinishPolicy::LastTakes
    }

    fn resume(&self, _index: &Index, work: UnclaimedWork<Payload, Link, ()>) {
        drop(work);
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

    fn first_round(
        &self,
        initial: &RecognizedInitial<Link::Local>,
        datagram: &ReceivedDatagram<&[u8], Link>,
        frozen: &FrozenEntries<Index::Target, Link::Local>,
    ) -> DatagramFinishPolicy<ReflowHandoff<Provider, Link::Local, Provider::Ticket>> {
        let local = frozen
            .iter()
            .any(|(_, association, _)| matches!(association, MatchAssociation::LocalCid(_)));
        if local || !self.factory().admits(initial, datagram) {
            return DatagramFinishPolicy::LastTakes;
        }
        let mut offered = OfferedRouteHistory::new();
        for (entry, _, interpretation) in frozen {
            offered.record(entry, *interpretation);
        }
        DatagramFinishPolicy::OnUnclaimed(ReflowHandoff::new(
            self.provider(),
            offered,
            initial.clone(),
            None,
        ))
    }

    fn resume(&self, index: &Index, work: UnclaimedWork<Payload, Link, Provider::Ticket>) {
        let (datagram, mut offered, initial, ticket) = work.into_parts();
        // Prepared outside the index; the recheck only moves it in.
        let prepared = self.factory().prepare(&initial);
        match recheck_initial(index, &initial, &mut offered, prepared) {
            Recheck::Offer { fresh, unused } => {
                drop(unused);
                // The copy this round makes takes the place of the one in
                // hand, which is dropped when this returns, and keeps its
                // ticket.
                let handoff = ReflowHandoff::new(self.provider(), offered, initial, ticket);
                dispatch(
                    &lent(&datagram),
                    DatagramFinishPolicy::OnUnclaimed(handoff),
                    fresh,
                );
            }
            Recheck::Published {
                registration,
                receiver,
            } => {
                // The ticket goes with the work: what receives the
                // datagram accounts for it itself.
                drop(ticket);
                receiver.receive_first(registration, datagram, initial);
            }
            Recheck::Release => drop(datagram),
        }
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
/// caller's stack and return.
pub struct DatagramRouter<
    Payload,
    Link: sakuya_link::Link,
    Index,
    Recognizer,
    Reset = (),
    Versions = (),
    Acceptance = (),
    ResetService = (),
> {
    index: Index,
    recognizer: Recognizer,
    reset: Reset,
    versions: Versions,
    acceptance: Acceptance,
    reset_service: ResetService,
    datagram: PhantomData<fn(ReceivedDatagram<Payload, Link>)>,
}

impl<Payload, Link: sakuya_link::Link, Index, Recognizer>
    DatagramRouter<Payload, Link, Index, Recognizer>
{
    /// Routes into `index`, reading short headers with `recognizer`, without
    /// stateless reset detection, version service or Initial acceptance.
    pub fn new(index: Index, recognizer: Recognizer) -> Self {
        Self {
            index,
            recognizer,
            reset: (),
            versions: (),
            acceptance: (),
            reset_service: (),
            datagram: PhantomData,
        }
    }
}

impl<Payload, Link: sakuya_link::Link, Index, Recognizer, Reset, Versions, Acceptance, ResetService>
    DatagramRouter<Payload, Link, Index, Recognizer, Reset, Versions, Acceptance, ResetService>
{
    /// Checks every datagram with `reset` before ordinary routing.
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
    > {
        DatagramRouter {
            index: self.index,
            recognizer: self.recognizer,
            reset,
            versions: self.versions,
            acceptance: self.acceptance,
            reset_service: self.reset_service,
            datagram: PhantomData,
        }
    }

    /// Hands datagrams of unsupported versions to `versions`.
    pub fn with_version_service<Service>(
        self,
        versions: Service,
    ) -> DatagramRouter<Payload, Link, Index, Recognizer, Reset, Service, Acceptance, ResetService>
    {
        DatagramRouter {
            index: self.index,
            recognizer: self.recognizer,
            reset: self.reset,
            versions,
            acceptance: self.acceptance,
            reset_service: self.reset_service,
            datagram: PhantomData,
        }
    }

    /// Accepts new Initial receivers with `acceptance`.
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
    > {
        DatagramRouter {
            index: self.index,
            recognizer: self.recognizer,
            reset: self.reset,
            versions: self.versions,
            acceptance,
            reset_service: self.reset_service,
            datagram: PhantomData,
        }
    }

    /// Hands short header datagrams that no route entry applies to to
    /// `service`.
    pub fn with_stateless_reset_service<Service>(
        self,
        service: Service,
    ) -> DatagramRouter<Payload, Link, Index, Recognizer, Reset, Versions, Acceptance, Service>
    {
        DatagramRouter {
            index: self.index,
            recognizer: self.recognizer,
            reset: self.reset,
            versions: self.versions,
            acceptance: self.acceptance,
            reset_service: service,
            datagram: PhantomData,
        }
    }

    /// The index of the routing domain, for registering route entries.
    pub fn index(&self) -> &Index {
        &self.index
    }
}

impl<Payload, Link, Index, Recognizer, Reset, Versions, Acceptance, ResetService>
    DatagramRouter<Payload, Link, Index, Recognizer, Reset, Versions, Acceptance, ResetService>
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
{
    /// Routes one datagram as it arrived from its link, its bytes still lent
    /// by the link.
    ///
    /// The datagram is first checked for a received stateless reset; a hit
    /// releases it and runs the target. Otherwise its first packet is
    /// classified, every lookup completes, the complete set of candidates is
    /// frozen, and only then is each deliverer given the datagram, to copy,
    /// with its candidate. Everything is done before this returns, so the
    /// link's buffer is not kept:
    ///
    /// | First packet | Looked up | When no candidate is left |
    /// | --- | --- | --- |
    /// | Fields needed for lookup not readable | nothing | released; later bytes are not searched for another packet |
    /// | Short header, or version 1 long header, whose Fixed Bit is 0 | nothing | released, as RFC 9000 §17.2 and §17.3.1 say to discard it |
    /// | Supported Initial or 0-RTT the domain may accept | local and Initial associations, or the zero-length one of this side's end of the arrival link; on-unclaimed | reflow, then a recheck that may publish a new receiver |
    /// | Supported Initial or 0-RTT otherwise | the same entries; last takes | released |
    /// | Supported Handshake or Retry | the local association, or the zero-length one; last takes | released |
    /// | Short header | every interpretation the recognizer yields; last takes | released; handed to the stateless reset service instead when nothing was found and an interpretation reads a non-empty destination connection ID |
    /// | Version Negotiation | the local association of its destination connection ID, or the zero-length one; last takes | released |
    /// | Unsupported non-zero version | nothing | handed to the version service |
    ///
    /// The services and the handoff take copies, made of the datagram as
    /// they are needed. Entries registered after the set was frozen do not
    /// join this round. The call returns once every candidate was
    /// delivered; it does not wait for any receiver to decide.
    pub fn route(&self, datagram: ReceivedDatagram<&[u8], Link>) {
        let bytes = *datagram.payload();
        let link = datagram.link().id();
        let reset = bytes
            .last_chunk::<{ StatelessResetToken::LEN }>()
            .and_then(|tail| self.reset.detect(&StatelessResetToken::new(*tail), link));
        if let Some(target) = reset {
            drop(datagram);
            target.stateless_reset_received();
            return;
        }
        match classify(bytes, link, &self.recognizer) {
            Classification::Release => {}
            Classification::Unsupported(version) => {
                self.versions.unsupported_version(version, owned(&datagram));
            }
            Classification::Route(queries) => {
                let frozen = self.freeze(&queries);
                dispatch(&datagram, DatagramFinishPolicy::LastTakes, frozen);
            }
            Classification::RouteShort {
                queries,
                nonempty_dcid,
            } => {
                let frozen = self.freeze(&queries);
                if frozen.is_empty() && nonempty_dcid {
                    self.reset_service.unclaimed_short_header(owned(&datagram));
                } else {
                    dispatch(&datagram, DatagramFinishPolicy::LastTakes, frozen);
                }
            }
            Classification::RouteInitial { queries, initial } => {
                let frozen = self.freeze(&queries);
                let finish = self.acceptance.first_round(&initial, &datagram, &frozen);
                dispatch(&datagram, finish, frozen);
            }
        }
    }

    /// Runs the next round for work a reflow provider took over.
    ///
    /// Call it after the call that handed the work off has returned, never
    /// from inside [`ReflowProvider::hand_off`]. It prepares a new receiver
    /// first, then rechecks the Initial's key within one entry access, as
    /// described in the [`acceptance`](super#accepting-new-initials) section,
    /// and delivers outside the index. A router without acceptance releases
    /// the work.
    pub fn resume(&self, work: UnclaimedWork<Payload, Link, Acceptance::Ticket>) {
        self.acceptance.resume(&self.index, work);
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
> fmt::Debug
    for DatagramRouter<Payload, Link, Index, Recognizer, Reset, Versions, Acceptance, ResetService>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatagramRouter")
            .field("index", &self.index)
            .finish_non_exhaustive()
    }
}

/// Builds the candidate set of one round and delivers `datagram` with it;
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
    prepare_claim(
        finish,
        datagram.payload().len(),
        || owned(datagram),
        entries,
    )
    .dispatch(datagram);
}

/// A copy of `datagram` that owns its bytes, in an allocation of their
/// size as `Payload` makes it.
fn owned<Payload, Link>(datagram: &ReceivedDatagram<&[u8], Link>) -> ReceivedDatagram<Payload, Link>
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

/// The lookups a first packet calls for.
type Queries<Local> = SmallVec<[(Lookup<Local>, FirstPacketInterpretation); 4]>;

enum Classification<Local> {
    /// The fields needed for lookup cannot be read safely, or the first
    /// packet is not a valid packet of the version it reads as.
    Release,
    /// A long header of an unsupported, non-zero version.
    Unsupported(Version),
    /// Look these up.
    Route(Queries<Local>),
    /// A short header: look these up; `nonempty_dcid` when an interpretation
    /// reads a non-empty destination connection ID.
    RouteShort {
        queries: Queries<Local>,
        nonempty_dcid: bool,
    },
    /// A supported Initial or 0-RTT first packet: look these up, and keep
    /// what was recognized.
    RouteInitial {
        queries: Queries<Local>,
        initial: RecognizedInitial<Local>,
    },
}

fn classify<Local: Clone, Peer>(
    bytes: &[u8],
    link: &LinkId<Local, Peer>,
    recognizer: &impl ConnectionIdRecognizer<Local, Peer>,
) -> Classification<Local> {
    let Some(&first) = bytes.first() else {
        return Classification::Release;
    };
    let local = &link.local;
    let by_dcid = |dcid: ConnectionId, interpretation, with_initial: bool| {
        let mut queries = Queries::new();
        let lookup = match NonEmptyCid::new(dcid) {
            Ok(cid) if with_initial => Lookup::LocalAndInitial(cid),
            Ok(cid) => Lookup::Local(cid),
            Err(_) => Lookup::Zero(local.clone()),
        };
        queries.push((lookup, interpretation));
        queries
    };
    // RFC 9000 §17.2, §17.3.1: a packet whose Fixed Bit is 0 is not a
    // version 1 packet, and is discarded; a Version Negotiation packet may
    // carry any value there.
    let fixed_bit_clear = first & FIXED_BIT == 0;
    match HeaderForm::of(first) {
        HeaderForm::Short if fixed_bit_clear => Classification::Release,
        HeaderForm::Short => {
            let mut queries = Queries::new();
            let mut nonempty_dcid = false;
            for dcid_len in recognizer.short_dcid_lengths(bytes, link) {
                let mut input = bytes;
                let Ok(short) = read_short_header(&mut input, u8::from(dcid_len)) else {
                    continue;
                };
                let Ok(dcid) = ConnectionId::try_from(*short.dcid()) else {
                    continue;
                };
                let interpretation = FirstPacketInterpretation::Short { dcid_len };
                if queries.iter().any(|(_, seen)| *seen == interpretation) {
                    continue;
                }
                nonempty_dcid |= !dcid_len.is_zero();
                queries.extend(by_dcid(dcid, interpretation, false));
            }
            Classification::RouteShort {
                queries,
                nonempty_dcid,
            }
        }
        HeaderForm::Long => {
            let mut input = bytes;
            let Ok(long) = read_long_header(&mut input) else {
                return Classification::Release;
            };
            let version = long.version();
            if version == Version::NEGOTIATION {
                let Ok(packet) = read_version_negotiation(&mut input, long) else {
                    return Classification::Release;
                };
                let Ok(dcid) = ConnectionId::try_from(*packet.dcid()) else {
                    return Classification::Release;
                };
                return Classification::Route(by_dcid(
                    dcid,
                    FirstPacketInterpretation::VersionNegotiation,
                    false,
                ));
            }
            if version != VERSION {
                return Classification::Unsupported(version);
            }
            if fixed_bit_clear {
                return Classification::Release;
            }
            let Ok(packet) = read_long_packet(&mut input, long) else {
                return Classification::Release;
            };
            let packet_type = packet.packet_type();
            let interpretation = FirstPacketInterpretation::Long {
                version,
                packet_type,
            };
            let dcid = *packet.dcid();
            match packet_type {
                LongPacketType::Initial | LongPacketType::ZeroRtt => Classification::RouteInitial {
                    queries: by_dcid(dcid, interpretation, true),
                    initial: RecognizedInitial::new(
                        version,
                        packet_type,
                        dcid,
                        *packet.scid(),
                        local.clone(),
                    ),
                },
                LongPacketType::Handshake | LongPacketType::Retry => {
                    Classification::Route(by_dcid(dcid, interpretation, false))
                }
            }
        }
    }
}
