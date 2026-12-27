//! A destination connection ID strategy that keeps the peer's connection
//! IDs in a map keyed by sequence number and binds each to the link paths
//! it was used on.

use sakuya_wire_v1::frame::write::{DelimitedFrame, InFlightClass};
use std::collections::{BTreeMap, btree_map};

use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::connection_id::{ConnectionId, StatelessResetToken};
use sakuya_wire_v1::frame::retire_connection_id::RetireConnectionIdFrame;
use sakuya_wire_v1::transport_parameters::integer::ActiveConnectionIdLimit;

use crate::{
    feedback::InjectSummary,
    frame_source::FrameSource,
    v1::send::{RetireConnectionIdIntent, RetireConnectionIdSummary},
    write::{OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};

use super::{
    DestinationConnectionIdStrategy, NewConnectionId, OfferedConnectionId, ResetTokenRegistrar,
    violation::{
        ActiveConnectionIdLimitExceededError, ConnectionIdResequencedError,
        NewConnectionIdViolationError, ResetTokenChangedError, ResetTokenReusedError,
        RetirementLimitExceededError, SequenceNumberReusedError, ZeroLengthConnectionIdInUseError,
    },
};

/// Keeps the peer's active connection IDs by sequence number, binds each to
/// the link paths it is sent on, and retires what is no longer used.
///
/// - **Offer.** For a link path, the connection IDs already bound to it come
///   first, then those never used on any link path, each group by
///   ascending sequence number. A connection ID bound to another link path
///   alone is never offered ([RFC 9000 §9.5]). A new link path therefore
///   needs a connection ID never used before, unless the peer's address
///   alone changed.
/// - **Change of the peer's address alone.** The new link path is bound to
///   the connection ID in use at the address the peer had, as §9.5 allows,
///   unless one is bound to it already. A link path the connection reverts to
///   takes that of the one that failed the same way. A peer behind a NAT
///   that gives it one address after another does not use up its connection
///   IDs that way: it would issue others only for RETIRE_CONNECTION_ID
///   frames, which could not be sent to it any more.
/// - **Use.** The first datagram on a link path with a connection ID binds
///   them and registers the connection ID's reset token through the
///   registrar lent for that link path ([RFC 9000 §10.3.1]); a handshake
///   connection ID the peer gave no token for is not registered. A
///   client learns the token of the handshake connection ID from the
///   server's transport parameters, often after it was used: the next
///   datagram with it on each link path it is bound to registers it then.
///   Every link path registers on its own, even towards the same peer,
///   because ending one link path drops its registrations only.
/// - **Retirement.** A connection ID leaves the map, and with it its
///   registrations, when Retire Prior To passes it or when the last link
///   path it is bound to ends ([RFC 9000 §5.1.2]). Its RETIRE_CONNECTION_ID
///   frame waits to be sent then, unless its retirement already waits for
///   acknowledgment; writing it takes it out of waiting, it waits again
///   when its frame is declared lost and the retirement still waits
///   ([RFC 9000 §13.3]), and the retirement stops waiting once one of its
///   frames is acknowledged. A
///   NEW_CONNECTION_ID that arrives again for a connection ID retired this
///   way does not bring it back.
/// - **Checks.** Every violation of [`NewConnectionIdViolationError`] is
///   reported, the optional ones included. Duplicate values are compared
///   with the active connection IDs only, not with retired ones. The issuer
///   must never reuse a stateless reset token for different connection IDs
///   (RFC 9000 §10.3.2). An issuing adapter that deduplicates only IDs
///   cannot enforce that obligation for its generator.
/// - **History.** Disclosed sequences outside the active map stay retired,
///   even after acknowledgement. Beyond a contiguous prefix this strategy
///   reserves up to 64 disjoint runs or two per permitted active ID, whichever
///   is larger. Exhaustion closes with CONNECTION_ID_LIMIT_ERROR.
/// - **Time.** It neither rotates connection IDs nor waits for anything,
///   so it never has a deadline.
///
/// When the peer's handshake connection ID is zero-length, it is the only
/// connection ID: it is offered on every link path, never retired, and any
/// NEW_CONNECTION_ID frame is a violation ([RFC 9000 §19.15]).
///
/// [RFC 9000 §5.1.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-5.1.2
/// [RFC 9000 §9.5]: https://www.rfc-editor.org/rfc/rfc9000.html#section-9.5
/// [RFC 9000 §10.3.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-10.3.1
/// [RFC 9000 §13.3]: https://www.rfc-editor.org/rfc/rfc9000.html#section-13.3
/// [RFC 9000 §19.15]: https://www.rfc-editor.org/rfc/rfc9000.html#section-19.15
pub struct SequenceMapDestinationConnectionIdStrategy<Id, R: ResetTokenRegistrar> {
    active: BTreeMap<u64, PeerConnectionId<Id, R::Registration>>,
    issuance: Issuance,
    active_limit: ActiveConnectionIdLimit,
    retirement_limit: usize,
}

/// How the peer issues connection IDs.
#[derive(Debug)]
enum Issuance {
    /// The peer's handshake connection ID is zero-length: there are no
    /// others, and none is retired.
    ZeroLength,
    /// The peer issues numbered connection IDs; the retired ones are
    /// tracked.
    Sequenced(Retirements),
}

/// The connection IDs retired, and the retirements whose
/// RETIRE_CONNECTION_ID frame is not acknowledged yet.
#[derive(Debug)]
struct Retirements {
    /// The largest Retire Prior To received: every sequence number below
    /// it is retired.
    retire_prior_to: u64,
    /// Track actual disclosures independently of the retirement watermark.
    /// The active map holds the exceptions to this retirement history.
    disclosed: Disclosures,
    /// The retirements not yet acknowledged, and whether each has a frame
    /// in flight or waits to be sent.
    unacknowledged: BTreeMap<u64, RetirementFrame>,
    /// How many unacknowledged retirements are tracked before a
    /// NEW_CONNECTION_ID frame is a violation.
    limit: usize,
}

/// Where the frame of a retirement not yet acknowledged stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetirementFrame {
    /// It waits to be sent.
    Waiting,
    /// It was written into a packet whose fate is not known yet.
    InFlight,
}

/// One active connection ID of the peer.
struct PeerConnectionId<Id, Reg> {
    id: ConnectionId,
    token: Option<StatelessResetToken>,
    bindings: Vec<LinkPathBinding<Id, Reg>>,
}

/// A link path a connection ID was used on, or may be as the peer's address
/// alone changed, with the registration of the connection ID's token made for
/// it once it was used; dropping the binding revokes the registration.
struct LinkPathBinding<Id, Reg> {
    link_path: Id,
    registration: Option<Reg>,
}

impl<Id: PartialEq, Reg> PeerConnectionId<Id, Reg> {
    fn is_bound_to(&self, link_path: &Id) -> bool {
        self.bindings
            .iter()
            .any(|binding| binding.link_path == *link_path)
    }

    /// Drops the binding to `link_path` and its registration; whether
    /// there was one.
    fn unbind(&mut self, link_path: &Id) -> bool {
        let before = self.bindings.len();
        self.bindings
            .retain(|binding| binding.link_path != *link_path);
        self.bindings.len() != before
    }
}

// Reserve history at disclosure so ending a link (which cannot fail)
// can retire its last ID without allocating another interval. Never fill
// a gap merely because Retire Prior To advanced across it.
#[derive(Debug, Default)]
struct Disclosures {
    // Exclusive end of the run starting at zero.
    prefix: u64,
    // Disjoint, nonadjacent inclusive runs above the prefix.
    runs: BTreeMap<u64, u64>,
}

#[derive(Debug, PartialEq, Eq, snafu::Snafu)]
#[snafu(display("connection ID sequence history is full"))]
struct HistoryFullError;

impl Disclosures {
    fn contains(&self, id: u64) -> bool {
        id < self.prefix
            || self
                .runs
                .range(..=id)
                .next_back()
                .is_some_and(|(_, end)| *end >= id)
    }

    fn extend_prefix(&mut self) {
        // QUIC sequence numbers fit in 62 bits, including the end of a run.
        self.prefix = self.runs.remove(&(self.prefix + 1)).unwrap_or(self.prefix) + 1;
    }

    fn record(&mut self, id: u64, limit: usize) -> Result<bool, HistoryFullError> {
        if self.contains(id) {
            return Ok(false);
        }
        // Sequence numbers are QUIC varints, strictly below u64::MAX.
        if id == self.prefix {
            self.extend_prefix();
            return Ok(true);
        }
        let right = self.runs.remove(&(id + 1));
        let end = right.unwrap_or(id);
        if let Some((_, left)) = self.runs.range_mut(..id).next_back()
            && *left + 1 == id
        {
            *left = end;
        } else {
            if right.is_none() && self.runs.len() >= limit {
                return Err(HistoryFullError);
            }
            self.runs.insert(id, end);
        }
        Ok(true)
    }
}

impl Retirements {
    fn retire(&mut self, sequence: u64) {
        self.unacknowledged
            .entry(sequence)
            .or_insert(RetirementFrame::Waiting);
    }
}

/// The configuration of a [`SequenceMapDestinationConnectionIdStrategy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SequenceMapDestinationConnectionIdStrategyConfig {
    retirement_limit: usize,
}

/// The default limit for incoming disclosures is eight retirements. RFC 9000 §5.1.2 recommends at least
/// twice the `active_connection_id_limit` this side sends, which is 2 by
/// default; eight is enough for a limit of up to four.
impl Default for SequenceMapDestinationConnectionIdStrategyConfig {
    fn default() -> Self {
        Self::new(8)
    }
}

impl SequenceMapDestinationConnectionIdStrategyConfig {
    /// `retirement_limit` is how many retirements may wait for their
    /// RETIRE_CONNECTION_ID frame to be acknowledged before a
    /// NEW_CONNECTION_ID frame adding another retirement is a violation.
    /// Ending a link always records its retirements, even above this limit.
    /// While over the limit, refuse fresh disclosures but tolerate duplicates
    /// that do not add retirement obligations.
    /// RFC 9000 §5.1.2 recommends at least twice the
    /// `active_connection_id_limit` this side sends.
    pub fn new(retirement_limit: usize) -> Self {
        Self { retirement_limit }
    }
}

impl Retirements {
    fn new(limit: usize) -> Self {
        Self {
            retire_prior_to: 0,
            disclosed: Disclosures::default(),
            unacknowledged: BTreeMap::new(),
            limit,
        }
    }
}

impl<Id, R: ResetTokenRegistrar> SequenceMapDestinationConnectionIdStrategy<Id, R> {
    /// Start an empty strategy with the limit advertised to the peer.
    pub fn new(
        config: &SequenceMapDestinationConnectionIdStrategyConfig,
        active_limit: ActiveConnectionIdLimit,
    ) -> Self {
        Self {
            active: BTreeMap::new(),
            issuance: Issuance::Sequenced(Retirements::new(config.retirement_limit)),
            active_limit,
            retirement_limit: config.retirement_limit,
        }
    }

    fn retirements(&mut self) -> Option<&mut Retirements> {
        match &mut self.issuance {
            Issuance::Sequenced(retirements) => Some(retirements),
            Issuance::ZeroLength => None,
        }
    }

    /// The frame of the retirement of `sequence`, if it is not yet
    /// acknowledged.
    fn retirement_frame(&mut self, sequence: u64) -> Option<&mut RetirementFrame> {
        self.retirements()?.unacknowledged.get_mut(&sequence)
    }

    /// Returns the pending retirement for `sequence` if it waits to be sent.
    pub fn peek_pending(&self, sequence: u64) -> Option<PendingRetireConnectionId> {
        let Issuance::Sequenced(retirements) = &self.issuance else {
            return None;
        };
        let seq = VarInt::try_from(sequence).ok()?;
        (retirements.unacknowledged.get(&sequence) == Some(&RetirementFrame::Waiting))
            .then_some(PendingRetireConnectionId::new(seq))
    }

    /// Marks the retirement of `sequence` as in flight when it was waiting.
    pub fn mark_written(&mut self, sequence: u64) -> bool {
        let Some(frame) = self
            .retirement_frame(sequence)
            .filter(|frame| **frame == RetirementFrame::Waiting)
        else {
            return false;
        };
        *frame = RetirementFrame::InFlight;
        true
    }

    /// Records that a retirement frame for `sequence` was delivered.
    pub fn on_delivered(&mut self, sequence: u64) {
        if let Some(retirements) = self.retirements() {
            retirements.unacknowledged.remove(&sequence);
        }
    }

    /// Records that a retirement frame for `sequence` was lost; if still
    /// unacknowledged, it waits to be sent again.
    pub fn on_lost(&mut self, sequence: u64) {
        if let Some(frame) = self.retirement_frame(sequence) {
            *frame = RetirementFrame::Waiting;
        }
    }
}

/// A pending peer connection ID retirement record, decoupled from any specific
/// wire frame format (`RETIRE_CONNECTION_ID` vs `PATH_RETIRE_CONNECTION_ID`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PendingRetireConnectionId {
    sequence: VarInt,
}

impl PendingRetireConnectionId {
    /// Creates a pending retirement record for `sequence`.
    pub const fn new(sequence: VarInt) -> Self {
        Self { sequence }
    }

    /// The sequence number of the peer connection ID to retire.
    pub const fn sequence(self) -> VarInt {
        self.sequence
    }

    /// Builds the RFC 9000 `RETIRE_CONNECTION_ID` frame for this retirement.
    pub fn retire_connection_id_frame(self) -> RetireConnectionIdFrame {
        RetireConnectionIdFrame::new(VarIntField::shortest(self.sequence))
    }
}

/// Domain retirement state and acknowledgment feedback for a destination
/// connection ID strategy, independent of any wire frame format.
pub trait PendingRetireConnectionIds {
    /// Returns the pending retirement for `sequence` if it is waiting to be
    /// written.
    fn peek_pending(&self, sequence: u64) -> Option<PendingRetireConnectionId>;

    /// Marks the retirement for `sequence` as in flight after its frame was
    /// written; returns `true` when it transitioned from waiting.
    fn mark_written(&mut self, sequence: u64) -> bool;

    /// Records that a retirement frame for `sequence` was delivered.
    fn on_delivered(&mut self, sequence: u64);

    /// Records that a retirement frame for `sequence` was lost; if still
    /// unacknowledged, it waits to be sent again.
    fn on_lost(&mut self, sequence: u64);
}

impl<Id, R: ResetTokenRegistrar> PendingRetireConnectionIds
    for SequenceMapDestinationConnectionIdStrategy<Id, R>
{
    fn peek_pending(&self, sequence: u64) -> Option<PendingRetireConnectionId> {
        Self::peek_pending(self, sequence)
    }

    fn mark_written(&mut self, sequence: u64) -> bool {
        Self::mark_written(self, sequence)
    }

    fn on_delivered(&mut self, sequence: u64) {
        Self::on_delivered(self, sequence);
    }

    fn on_lost(&mut self, sequence: u64) {
        Self::on_lost(self, sequence);
    }
}

/// Writes a retirement frame for `sequence` from `source` into `packet` using
/// `build` and `summarize`, marking the retirement in flight when written.
pub fn supply_retire_connection_id_with<D, F, S, W, P, Idx>(
    source: &mut D,
    sequence: u64,
    mut packet: OpenPacket<W, InFlightClass, P>,
    build: impl FnOnce(PendingRetireConnectionId) -> F,
    summarize: impl FnOnce(PendingRetireConnectionId) -> S,
) -> Supplied<W, InFlightClass, P>
where
    D: PendingRetireConnectionIds + ?Sized,
    F: DelimitedFrame<Class = InFlightClass>,
    W: PacketWriting,
    SummaryOf<W>: InjectSummary<S, Idx>,
    P: PacketPosition,
{
    let Some(pending) = source.peek_pending(sequence) else {
        return Supplied::Open(packet);
    };
    let frame = build(pending);
    let summary = summarize(pending);
    if packet
        .write_frame(frame, <SummaryOf<W>>::inject_summary(summary))
        .is_ok()
    {
        source.mark_written(sequence);
    }
    Supplied::Open(packet)
}

/// The strategy writes the RETIRE_CONNECTION_ID frames of version 1.
impl<Id, R: ResetTokenRegistrar> FrameSource for SequenceMapDestinationConnectionIdStrategy<Id, R> {
    type Summary = RetireConnectionIdSummary;
    type Class = InFlightClass;
    type Item<'a> = u64;

    /// The frame is written only while it waits to be sent; once written, it
    /// is in flight.
    fn supply<W, P, Idx>(
        &mut self,
        sequence: u64,
        packet: OpenPacket<W, InFlightClass, P>,
    ) -> Supplied<W, InFlightClass, P>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<RetireConnectionIdSummary, Idx>,
        P: PacketPosition,
    {
        supply_retire_connection_id_with(
            self,
            sequence,
            packet,
            PendingRetireConnectionId::retire_connection_id_frame,
            |pending| RetireConnectionIdSummary {
                sequence: pending.sequence().get(),
            },
        )
    }

    fn delivered(&mut self, _: PacketNumberSpaceKind, summary: RetireConnectionIdSummary) {
        PendingRetireConnectionIds::on_delivered(self, summary.sequence);
    }

    /// A frame lost while its retirement waits for acknowledgment waits to
    /// be sent again.
    fn lost(&mut self, _: PacketNumberSpaceKind, summary: &RetireConnectionIdSummary) {
        PendingRetireConnectionIds::on_lost(self, summary.sequence);
    }
}

/// Checks a NEW_CONNECTION_ID frame with `sequence`, `id` and `token`
/// against the `active` connection IDs; whether it repeats the one with its
/// sequence number.
fn check_against_active<Id, Reg>(
    active: &BTreeMap<u64, PeerConnectionId<Id, Reg>>,
    sequence: u64,
    id: ConnectionId,
    token: StatelessResetToken,
) -> Result<bool, NewConnectionIdViolationError> {
    let mut repeated = false;
    for (&known_sequence, known) in active {
        if known_sequence == sequence {
            SequenceNumberReusedError::check(sequence, known.id, id)?;
            ResetTokenChangedError::check(sequence, id, known.token, token)?;
            repeated = true;
            continue;
        }
        if known.id == id {
            ConnectionIdResequencedError::check(id, known_sequence, sequence)?;
        }
        if let Some(known_token) = known.token {
            ResetTokenReusedError::check(sequence, token, known_sequence, known_token)?;
        }
    }
    Ok(repeated)
}

impl<Id, I, R> DestinationConnectionIdStrategy<Id, I, R>
    for SequenceMapDestinationConnectionIdStrategy<Id, R>
where
    Id: Clone + PartialEq,
    R: ResetTokenRegistrar,
{
    type Offer<'a>
        = SequenceMapConnectionIdOffer<'a, Id, R::Registration>
    where
        Self: 'a;

    fn on_handshake_connection_id(&mut self, id: ConnectionId) -> bool {
        match (&self.issuance, id.is_empty()) {
            (Issuance::Sequenced(_), true) => self.issuance = Issuance::ZeroLength,
            (Issuance::ZeroLength, false) => {
                self.issuance = Issuance::Sequenced(Retirements::new(self.retirement_limit));
            }
            _ => {}
        }
        if let Issuance::Sequenced(retirements) = &mut self.issuance
            && retirements.disclosed.prefix == 0
        {
            // Sequence zero can only extend the prefix.
            retirements.disclosed.extend_prefix();
        }
        // dropping the one replaced drops its bindings and registrations
        self.active.insert(
            0,
            PeerConnectionId {
                id,
                token: None,
                bindings: Vec::new(),
            },
        );
        true
    }

    /// A zero-length handshake connection ID has no token: it is ignored
    /// then, as it is once the token is known. The token is in none of the
    /// queries, so this never reports a change.
    fn on_handshake_reset_token(&mut self, token: StatelessResetToken) -> bool {
        if let Some(entry) = self.active.get_mut(&0)
            && !entry.id.is_empty()
            && entry.token.is_none()
        {
            entry.token = Some(token);
        }
        false
    }

    fn offer(&self, link_path: &Id) -> Self::Offer<'_> {
        SequenceMapConnectionIdOffer {
            link_path: link_path.clone(),
            every_link_path: matches!(self.issuance, Issuance::ZeroLength),
            bound: self.active.iter(),
            unused: self.active.iter(),
        }
    }

    /// One pass over the active connection IDs, whose order does not matter
    /// here.
    fn shortest_offered_len(&self, link_path: &Id) -> Option<usize> {
        let every_link_path = matches!(self.issuance, Issuance::ZeroLength);
        self.active
            .values()
            .filter(|entry| {
                every_link_path || entry.bindings.is_empty() || entry.is_bound_to(link_path)
            })
            .map(|entry| entry.id.len())
            .min()
    }

    /// Only a new binding changes the offer; the registration of a binding
    /// made before the token was known does not.
    fn on_used(
        &mut self,
        registrar: &mut R,
        sequence: u64,
        link_path: &Id,
        _datagram_len: usize,
    ) -> bool {
        let Some(entry) = self.active.get_mut(&sequence) else {
            return false;
        };
        let token = entry.token;
        if let Some(binding) = entry
            .bindings
            .iter_mut()
            .find(|binding| binding.link_path == *link_path)
        {
            // bound before its token was known, the handshake connection ID
            // of a client, or before it was used here
            if binding.registration.is_none() {
                binding.registration = token.map(|token| registrar.register(token));
            }
            return false;
        }
        let registration = token.map(|token| registrar.register(token));
        entry.bindings.push(LinkPathBinding {
            link_path: link_path.clone(),
            registration,
        });
        true
    }

    fn on_new_connection_id(
        &mut self,
        issued: NewConnectionId,
    ) -> Result<bool, NewConnectionIdViolationError> {
        let sequence = issued.sequence();
        let retire_prior_to = issued.retire_prior_to();
        let id = issued.id().get();
        let token = issued.reset_token();
        let Issuance::Sequenced(retirements) = &mut self.issuance else {
            return Err(ZeroLengthConnectionIdInUseError::new(sequence).into());
        };
        let repeated = check_against_active(&self.active, sequence, id, token)?;

        // 64 sparse pairs cost 1 KiB before tree overhead. Allow more
        // for larger active sets so the active IDs alone cannot fill it.
        let limit = usize::try_from(self.active_limit.get().get() * 2)
            .unwrap_or(usize::MAX)
            .max(64);
        let fresh = retirements
            .disclosed
            .record(sequence, limit)
            .map_err(|HistoryFullError| {
                RetirementLimitExceededError::history(
                    limit,
                    retirements.unacknowledged.len(),
                    retirements.limit,
                )
            })?;

        // Retire first, then add (RFC 9000 §5.1.2).
        let pending_before = retirements.unacknowledged.len();
        let mut changed = false;
        if retire_prior_to > retirements.retire_prior_to {
            changed = true;
            let kept = self.active.split_off(&retire_prior_to);
            let passed = core::mem::replace(&mut self.active, kept);
            retirements.retire_prior_to = retire_prior_to;
            for &sequence in passed.keys() {
                retirements.retire(sequence);
            }
        }
        if fresh && sequence < retirements.retire_prior_to {
            // Retire a connection ID that arrives below Retire Prior To
            // (RFC 9000 §19.15).
            retirements.retire(sequence);
            changed = true;
        } else if fresh && !repeated {
            changed = true;
            self.active.insert(
                sequence,
                PeerConnectionId {
                    id,
                    token: Some(token),
                    bindings: Vec::new(),
                },
            );
        }

        ActiveConnectionIdLimitExceededError::check(self.active.len(), self.active_limit)?;
        // A link ending can take us over budget. A duplicate must not
        // inherit that excess, but even a known ID can raise Retire Prior To.
        let pending = retirements.unacknowledged.len();
        if fresh || pending > pending_before {
            RetirementLimitExceededError::check(pending, retirements.limit)?;
        }
        Ok(changed)
    }

    fn on_link_path_added(&mut self, _link_path: &Id, _peer_switched_local_id: bool) -> bool {
        false
    }

    /// The connection ID `other` sends with is bound to `link_path` as well,
    /// its token registered there once it is used.
    fn on_peer_address_changed(&mut self, link_path: &Id, other: &Id) -> bool {
        if matches!(self.issuance, Issuance::ZeroLength)
            || self
                .active
                .values()
                .any(|entry| entry.is_bound_to(link_path))
        {
            return false;
        }
        let Some(current) = self
            .active
            .values_mut()
            .find(|entry| entry.is_bound_to(other))
        else {
            return false;
        };
        current.bindings.push(LinkPathBinding {
            link_path: link_path.clone(),
            registration: None,
        });
        true
    }

    fn is_bound(&self, sequence: u64, link_path: &Id) -> bool {
        self.active
            .get(&sequence)
            .is_some_and(|entry| entry.is_bound_to(link_path))
    }

    /// With zero-length connection IDs the offer ignores the bindings, so
    /// nothing changes; otherwise a change is a binding dropped.
    fn on_link_path_ended(&mut self, link_path: &Id) -> bool {
        match &mut self.issuance {
            Issuance::ZeroLength => {
                for entry in self.active.values_mut() {
                    entry.unbind(link_path);
                }
                false
            }
            Issuance::Sequenced(retirements) => {
                // A connection ID no longer used on any link path is
                // retired (RFC 9000 §5.1.2, SHOULD).
                let mut changed = false;
                self.active.retain(|&sequence, entry| {
                    let unbound = entry.unbind(link_path);
                    changed |= unbound;
                    let unused = unbound && entry.bindings.is_empty();
                    if unused {
                        retirements.retire(sequence);
                    }
                    !unused
                });
                changed
            }
        }
    }

    fn waiting_retirements(&self) -> impl Iterator<Item = RetireConnectionIdIntent> + '_ {
        let unacknowledged = match &self.issuance {
            Issuance::Sequenced(retirements) => Some(&retirements.unacknowledged),
            Issuance::ZeroLength => None,
        };
        unacknowledged
            .into_iter()
            .flatten()
            .filter(|(_, frame)| **frame == RetirementFrame::Waiting)
            .map(|(&sequence, _)| RetireConnectionIdIntent::new(sequence))
    }
}

impl<Id, R: ResetTokenRegistrar> core::fmt::Debug
    for SequenceMapDestinationConnectionIdStrategy<Id, R>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SequenceMapDestinationConnectionIdStrategy")
            .field("active", &self.active.keys().collect::<Vec<_>>())
            .field("issuance", &self.issuance)
            .field("active_limit", &self.active_limit)
            .finish()
    }
}

/// The offer of a [`SequenceMapDestinationConnectionIdStrategy`] for one
/// link path: the connection IDs bound to it, then those never used, each
/// by ascending sequence number.
pub struct SequenceMapConnectionIdOffer<'a, Id, Reg> {
    link_path: Id,
    every_link_path: bool,
    bound: btree_map::Iter<'a, u64, PeerConnectionId<Id, Reg>>,
    unused: btree_map::Iter<'a, u64, PeerConnectionId<Id, Reg>>,
}

impl<Id: PartialEq, Reg> Iterator for SequenceMapConnectionIdOffer<'_, Id, Reg> {
    type Item = OfferedConnectionId;

    fn next(&mut self) -> Option<OfferedConnectionId> {
        let offered =
            |(&sequence, entry): (&u64, &PeerConnectionId<Id, Reg>)| OfferedConnectionId {
                sequence,
                id: entry.id,
            };
        if let Some(bound) = self
            .bound
            .by_ref()
            .find(|(_, entry)| self.every_link_path || entry.is_bound_to(&self.link_path))
        {
            return Some(offered(bound));
        }
        if self.every_link_path {
            return None;
        }
        self.unused
            .by_ref()
            .find(|(_, entry)| entry.bindings.is_empty())
            .map(offered)
    }
}

impl<Id, Reg> core::fmt::Debug for SequenceMapConnectionIdOffer<'_, Id, Reg> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SequenceMapConnectionIdOffer")
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
/// A strategy told the peer's handshake
/// connection ID `first`; `first_token` is the token a client learns for
/// it from the server's transport parameters.
pub(crate) fn started<Id: Clone + PartialEq, R: ResetTokenRegistrar>(
    first: ConnectionId,
    first_token: Option<StatelessResetToken>,
    active_limit: ActiveConnectionIdLimit,
    retirement_limit: usize,
) -> SequenceMapDestinationConnectionIdStrategy<Id, R> {
    let config = SequenceMapDestinationConnectionIdStrategyConfig::new(retirement_limit);
    let mut strategy =
        SequenceMapDestinationConnectionIdStrategy::<Id, R>::new(&config, active_limit);
    DestinationConnectionIdStrategy::<Id, u64, R>::on_handshake_connection_id(&mut strategy, first);
    strategy
        .active
        .get_mut(&0)
        .expect("the handshake connection ID was just given")
        .token = first_token;
    strategy
}

#[cfg(test)]
mod tests;
