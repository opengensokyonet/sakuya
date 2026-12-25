//! Path validation of a link path (RFC 9000 §8.2): the PATH_CHALLENGE
//! frames this side sends, and what their PATH_RESPONSE frames, or the lack
//! of them, conclude.
//!
//! Each link path keeps its own ([`PathValidation`]) in a
//! [`kind::PathValidation`](crate::kind::PathValidation) child node while
//! path validation is under way or has an unapplied conclusion. A validation
//! starts when a challenge becomes due: a candidate's at once when it is
//! built (RFC 9000 §9.6.3), and both link paths of a switch to an address not
//! validated yet, the new active one and the one it took over from (§9.3,
//! §9.3.3). The sending call gathers a due challenge as a
//! [`PathChallengeIntent`], which ranks right after acknowledgments and
//! holds its place, so that the first datagram of a new path carries it; writing it
//! gives it data no one can predict, from the connection's cryptographic
//! backend (§8.2.1, MUST), and the datagram that carries it is expanded to
//! 1200 bytes unless the anti-amplification limit holds it (§8.2.1). A
//! packet carries one challenge at most.
//!
//! The link path keeps the last four challenges it wrote, awaiting their
//! responses; a fifth forgets the oldest. Once one is written, the
//! migration policy's [`challenge_timing`](super::migration::MigrationPolicy::challenge_timing)
//! says when the next is due and, at the first of a validation, when it
//! gives up; the fixed part keeps the time to the next at least the link
//! path's probe timeout, or the one of a new path without a recovery layer
//! (§9.4, MUST NOT be more aggressive; §8.2.1). The time to the next counts
//! from when the link accepts the challenge's datagram, too. A challenge
//! whose data the backend fails to give is timed as if it was written and
//! lost.
//!
//! A PATH_RESPONSE that echoes the data of a challenge, whichever link
//! path it arrives on, validates the link path the challenge was sent on
//! (§8.2.2, §8.2.3); one that echoes none is ignored (§19.18, MAY). A
//! challenge acknowledged in an ACK frame validates nothing (§8.2.3). The
//! address is validated by any of them, and the path's ability to carry
//! 1200 bytes only by one whose datagram was expanded: after one that was
//! not, a second validation starts at once, which the lifted
//! anti-amplification limit lets expand (§8.2.1, §8.2.3). The time from a
//! challenge's datagram accepted to its response is the new path's RTT, when
//! the response came back over the link path that sent it (RFC 9002
//! §6.2.2). A validation that reaches the instant it gives up at fails;
//! the second one failing says the path cannot carry 1200 bytes, and is
//! unusable (§8.2.4, §14). The second one goes on for as long again instead
//! when a packet of at least 1200 bytes sent on the link path was
//! acknowledged since it began or last went on: datagrams of that size have
//! been arriving, so it may be only the challenges or their responses that
//! were lost. The next challenge is then due at once, but no sooner than
//! the probe timeout after the one before. The acknowledgment validates
//! nothing: the path is validated by a response alone.
//!
//! The conclusions wait in the link path, in order, for the logical path's
//! receiving call to apply the [migration rules](super::migration::rules);
//! each is told as it is reached, with what it concluded, at the point
//! [`ValidationOutcomeReached`], for other parts to follow a path's
//! validation.

pub(super) mod driver;

#[doc(hidden)]
#[nitori_driver::reexport_declarations(Reaction)]
pub use driver::StartPathValidation;
#[doc(hidden)]
#[nitori_driver::reexport_declarations(Reaction)]
pub use driver::UpdateValidationTiming;
#[doc(hidden)]
pub use driver::ValidationTimingChanged;
pub use driver::{AdditionalPathValidationFailed, ValidationOutcomeReached};

use alloc::collections::VecDeque;
use core::time::Duration;
use sakuya_wire_v1::frame::write::InFlightClass;

use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind, pto::probe_timeout, rtt::RttEstimate,
};

use sakuya_wire_v1::frame::{PATH_DATA_LEN, path_challenge::PathChallengeFrame};

use super::component_events::PathChallengePendingChanged;
use crate::{
    clock::InstantOf,
    component_event::Happened,
    feedback::InjectSummary,
    frame_source::{FrameSource, FrameSourceKind},
    send_strategy::{
        MinimumLengths, PathValidationFrame, SendIntent,
        ranked::{RankedIntent, SendPriority, SendRank},
    },
    write::{OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};

/// The smallest datagram that validates a path's ability to carry it, and
/// that a datagram with a PATH_CHALLENGE is expanded to (RFC 9000 §8.2.1).
const EXPANDED: usize = sakuya_link::MIN_DATAGRAM_SIZE;

/// How many challenges a link path keeps awaiting their responses.
const KEPT_CHALLENGES: usize = 4;

/// A PATH_CHALLENGE frame is to be sent on the link path whose content it
/// is; its data is chosen when it is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PathChallengeIntent;

impl PathChallengeIntent {
    /// The length of the frame.
    const LEN: usize = 1 + PATH_DATA_LEN;
}

impl SendIntent for PathChallengeIntent {
    type SourceKey = ();
    type Class = InFlightClass;

    fn source_key(&self) {}

    fn min_lengths(&self) -> MinimumLengths {
        MinimumLengths {
            with_length: Self::LEN,
            as_last: Self::LEN,
        }
    }

    fn path_validation(&self) -> Option<PathValidationFrame> {
        Some(PathValidationFrame::Challenge)
    }
}

/// A challenge ranks right after acknowledgments and holds its place: the
/// first datagram of a new path carries it.
impl RankedIntent for PathChallengeIntent {
    fn rank(&self) -> SendRank {
        SendRank {
            priority: SendPriority::PathValidation,
            holds_place: true,
        }
    }
}

/// What a PATH_CHALLENGE frame written into a packet is remembered by:
/// nothing, as an acknowledgment of it validates nothing (RFC 9000 §8.2.3)
/// and a lost one is followed by the next challenge when it is due.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct PathChallengeSummary;

/// Where a challenge's datagram is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChallengeDatagram<I> {
    /// Being filled.
    Filling,
    /// Sealed, `expanded` to 1200 bytes or not; the link has not accepted
    /// it yet.
    Sealed { expanded: bool },
    /// Accepted by the link at `at`.
    Sent { expanded: bool, at: I },
}

/// A PATH_CHALLENGE written and awaiting its response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Challenge<I> {
    data: [u8; PATH_DATA_LEN],
    datagram: ChallengeDatagram<I>,
}

impl<I> Challenge<I> {
    fn expanded(&self) -> bool {
        match self.datagram {
            ChallengeDatagram::Filling => false,
            ChallengeDatagram::Sealed { expanded } | ChallengeDatagram::Sent { expanded, .. } => {
                expanded
            }
        }
    }
}

/// What the validation under way has established of the path so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Progress {
    /// Nothing.
    Nothing,
    /// The address, by a response to a challenge whose datagram was not
    /// expanded: the path's ability to carry 1200 bytes is validated next.
    Address,
}

/// What a link path's path validation concluded, for the rules of
/// connection migration to act on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathValidationConclusion {
    /// The address is validated; `initial_rtt` is the time from the
    /// challenge's datagram accepted to the response, when the response
    /// came back over the link path, and `supports_minimum` whether the
    /// challenge's datagram was expanded to 1200 bytes as well, leaving
    /// nothing to validate next.
    Validated {
        /// The time from the challenge to its response.
        initial_rtt: Option<Duration>,
        /// Whether the path's ability to carry 1200 bytes is validated
        /// with the address.
        supports_minimum: bool,
    },
    /// The path's ability to carry 1200 bytes is validated, after its
    /// address.
    MinimumSupported,
    /// The validation of the address gave up.
    Failed,
    /// The validation of the path's ability to carry 1200 bytes, after its
    /// address, gave up: the path is unusable (RFC 9000 §8.2.4, §14).
    MinimumUnsupported,
}

/// What a link path's path validation concluded (`PathValidationOutcome`),
/// as the point [`ValidationOutcomeReached`] tells it: each conclusion once,
/// as it is reached, before the rules of connection migration act on it.
///
/// A path is usable once both its address and its ability to carry 1200
/// bytes are validated (RFC 9000 §8.2.4, §14): by one response to a
/// challenge whose datagram was expanded
/// ([`Validated`](Self::Validated)), or by a response to an unexpanded
/// one ([`AddressValidated`](Self::AddressValidated)) followed by a second
/// validation ([`Validated`](Self::Validated) again, or
/// [`MinimumUnsupported`](Self::MinimumUnsupported)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PathValidationOutcome {
    /// The address is validated; the path's ability to carry 1200 bytes is
    /// validated next.
    AddressValidated,
    /// Both the address and the path's ability to carry 1200 bytes are
    /// validated.
    Validated,
    /// The validation of the address gave up.
    AddressFailed,
    /// The validation of the path's ability to carry 1200 bytes, after its
    /// address, gave up: the path is unusable (RFC 9000 §8.2.4, §14).
    MinimumUnsupported,
}

impl From<PathValidationConclusion> for PathValidationOutcome {
    fn from(conclusion: PathValidationConclusion) -> Self {
        match conclusion {
            PathValidationConclusion::Validated {
                supports_minimum: false,
                ..
            } => Self::AddressValidated,
            PathValidationConclusion::Validated {
                supports_minimum: true,
                ..
            }
            | PathValidationConclusion::MinimumSupported => Self::Validated,
            PathValidationConclusion::Failed => Self::AddressFailed,
            PathValidationConclusion::MinimumUnsupported => Self::MinimumUnsupported,
        }
    }
}

/// The path validation of a link path (`PathValidation`), in the link
/// path's [`kind::PathValidation`](crate::kind::PathValidation) child node:
/// whether a PATH_CHALLENGE is due, the challenges awaiting their
/// responses, when the next is due and when the validation gives up, what it
/// established so far, and its conclusion until the rules of connection
/// migration act on it. `I` is an instant of the connection's clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathValidation<I> {
    due: bool,
    challenges: VecDeque<Challenge<I>>,
    /// The challenges of the validation under way, written or without data to
    /// write, since it began or last went on.
    attempts: u8,
    /// Whether `attempts` grew since the timing was last taken.
    untimed: bool,
    /// The time to the next challenge last taken.
    resend_after: Duration,
    resend_at: Option<I>,
    abandon_at: Option<I>,
    /// How long a validation goes on before it gives up, as taken at its
    /// first challenge.
    abandon_after: Duration,
    /// When the last challenge timed was sent, or not drawn: the time to the
    /// next counts from it.
    timed_from: Option<I>,
    /// The probe timeout the last challenge was timed with, which the next
    /// one is never due before.
    least_resend_after: Duration,
    /// Whether a packet of at least 1200 bytes sent on the link path was
    /// acknowledged since the validation of its ability to carry them began
    /// or last went on.
    minimum_acknowledged: bool,
    armed: Option<I>,
    progress: Progress,
    /// What it concluded, oldest first, until the rules of connection
    /// migration act on it.
    conclusions: VecDeque<PathValidationConclusion>,
}

/// The path validation of a link path of the choices `T`.
pub type PathValidationOf<T> = PathValidation<InstantOf<T>>;

impl<I> Default for PathValidation<I> {
    fn default() -> Self {
        Self {
            due: false,
            challenges: VecDeque::new(),
            attempts: 0,
            untimed: false,
            resend_after: Duration::ZERO,
            resend_at: None,
            abandon_at: None,
            abandon_after: Duration::ZERO,
            timed_from: None,
            least_resend_after: Duration::ZERO,
            minimum_acknowledged: false,
            armed: None,
            progress: Progress::Nothing,
            conclusions: VecDeque::new(),
        }
    }
}

impl<I: Copy + Ord + core::ops::Sub<Output = Duration>> PathValidation<I> {
    /// Whether a PATH_CHALLENGE is to be written.
    pub fn is_due(&self) -> bool {
        self.due
    }

    /// Whether a validation is under way: a challenge is due, awaits its
    /// response, or had no data to be written with.
    pub fn is_validating(&self) -> bool {
        self.due || self.attempts > 0 || self.abandon_at.is_some()
    }

    /// Whether the validation under way is still validating the path's
    /// address rather than 1200-byte support after the address succeeded.
    pub(crate) fn is_validating_address(&self) -> bool {
        self.is_validating() && matches!(self.progress, Progress::Nothing)
    }

    /// The instant the validation under way gives up at, once its first
    /// challenge was written, or had no data to be written with. The
    /// validation of the path's ability to carry 1200 bytes may go on then
    /// for as long again.
    pub fn abandon_at(&self) -> Option<I> {
        self.abandon_at
    }

    /// When the next challenge is due, unless a response comes first.
    pub fn resend_at(&self) -> Option<I> {
        self.resend_at
    }

    /// Its earliest deadline: the next challenge due, or the validation
    /// giving up.
    pub fn deadline(&self) -> Option<I> {
        match (self.resend_at, self.abandon_at) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// A challenge is due: the validation under way sends another, and a
    /// new one starts when none is. What happened.
    pub(crate) fn challenge_due(&mut self) -> Happened<PathChallengePendingChanged> {
        if !self.is_validating() {
            self.start();
        }
        self.due = true;
        Happened::new()
    }

    /// A new validation, from nothing established.
    fn start(&mut self) {
        self.attempts = 0;
        self.abandon_at = None;
        self.resend_at = None;
        self.progress = Progress::Nothing;
    }

    /// The validation under way is over: nothing is due or awaited.
    fn finish(&mut self) {
        self.due = false;
        self.challenges.clear();
        self.attempts = 0;
        self.untimed = false;
        self.resend_at = None;
        self.abandon_at = None;
        self.minimum_acknowledged = false;
        self.progress = Progress::Nothing;
    }

    /// A challenge with `data` was written into the datagram being filled.
    fn written(&mut self, data: [u8; PATH_DATA_LEN]) {
        if self.challenges.len() == KEPT_CHALLENGES {
            self.challenges.pop_front();
        }
        self.challenges.push_back(Challenge {
            data,
            datagram: ChallengeDatagram::Filling,
        });
        self.due = false;
        self.attempts = self.attempts.saturating_add(1);
        self.untimed = true;
    }

    /// No data could be drawn for the challenge that was due. It counts as
    /// one that was lost: the next is due in its time, and the validation
    /// gives up in the end when none can be sent.
    fn undrawn(&mut self) {
        self.due = false;
        self.attempts = self.attempts.saturating_add(1);
        self.untimed = true;
    }

    /// The datagram being filled was sealed with `len` bytes.
    pub(crate) fn datagram_sealed(&mut self, len: usize) {
        for challenge in &mut self.challenges {
            if challenge.datagram == ChallengeDatagram::Filling {
                challenge.datagram = ChallengeDatagram::Sealed {
                    expanded: len >= EXPANDED,
                };
            }
        }
    }

    /// The link accepted datagrams of the link path at `at`: the
    /// challenges sealed and not accepted yet count as sent then, and the
    /// next is due no sooner than the time to it after the last of them.
    pub(crate) fn accepted(&mut self, at: I, checked_add: impl Fn(I, Duration) -> Option<I>) {
        let mut sent = false;
        for challenge in &mut self.challenges {
            if let ChallengeDatagram::Sealed { expanded } = challenge.datagram {
                challenge.datagram = ChallengeDatagram::Sent { expanded, at };
                sent = true;
            }
        }
        if sent {
            self.timed_from = self.timed_from.max(Some(at));
        }
        if sent && let Some(resend_at) = self.resend_at {
            // a time past what the instant type represents keeps the one
            // there is
            let later = checked_add(at, self.resend_after).unwrap_or(resend_at);
            self.resend_at = Some(resend_at.max(later));
        }
    }

    /// The challenge written, or not drawn, since the timing was last taken,
    /// if there is one: which of the validation under way it is, 1 for the
    /// first.
    pub(crate) fn untimed_attempt(&self) -> Option<u8> {
        self.untimed.then_some(self.attempts)
    }

    fn timed_with(
        &mut self,
        now: I,
        resend_after: Duration,
        abandon_after: Duration,
        least_resend_after: Duration,
        checked_add: impl Fn(I, Duration) -> Option<I>,
    ) {
        // from when the link accepted the challenge, when that is later
        let from = match self.challenges.back().map(|challenge| &challenge.datagram) {
            Some(&ChallengeDatagram::Sent { at, .. }) if at > now => at,
            _ => now,
        };
        self.untimed = false;
        self.resend_after = resend_after;
        self.resend_at = checked_add(from, resend_after);
        self.timed_from = Some(from);
        self.least_resend_after = least_resend_after;
        if self.abandon_at.is_none() {
            self.abandon_at = checked_add(from, abandon_after);
            self.abandon_after = abandon_after;
        }
    }

    /// The peer acknowledged a packet of `len` bytes sent on the link path.
    /// It validates nothing (RFC 9000 §8.2.3), but one of at least 1200 bytes
    /// keeps the validation of the path's ability to carry them, when that is
    /// under way, from giving up the next time it would.
    pub(crate) fn packet_acknowledged(&mut self, len: usize) {
        self.minimum_acknowledged |= self.progress == Progress::Address && len >= EXPANDED;
    }

    /// A PATH_RESPONSE with `data` arrived at `at`, over this link path
    /// when `here`: what it concludes, when it echoes a challenge of the
    /// validation under way and validates the address, or, after the
    /// address, the path's ability to carry 1200 bytes.
    pub(crate) fn responded(
        &mut self,
        data: [u8; PATH_DATA_LEN],
        here: bool,
        at: I,
    ) -> Option<PathValidationConclusion> {
        let index = self
            .challenges
            .iter()
            .position(|challenge| challenge.data == data)?;
        let challenge = self.challenges.remove(index)?;
        let expanded = challenge.expanded();
        match self.progress {
            Progress::Nothing => {
                let initial_rtt = match challenge.datagram {
                    ChallengeDatagram::Sent { at: sent, .. } if here && at >= sent => {
                        Some(at - sent)
                    }
                    _ => None,
                };
                if expanded {
                    self.finish();
                } else {
                    // the ability to carry 1200 bytes is validated next, in
                    // a validation of its own; the challenges of this one
                    // may still answer it
                    self.attempts = 0;
                    self.untimed = false;
                    self.resend_at = None;
                    self.abandon_at = None;
                    self.progress = Progress::Address;
                    self.due = true;
                }
                let conclusion = PathValidationConclusion::Validated {
                    initial_rtt,
                    supports_minimum: expanded,
                };
                self.conclusions.push_back(conclusion);
                Some(conclusion)
            }
            Progress::Address => {
                if !expanded {
                    return None;
                }
                self.finish();
                let conclusion = PathValidationConclusion::MinimumSupported;
                self.conclusions.push_back(conclusion);
                Some(conclusion)
            }
        }
    }

    /// The deadline came at `now`: the validation under way gives up or
    /// goes on for as long again, or the next challenge is due. Whether it
    /// gave up.
    fn expired(&mut self, now: I, checked_add: impl Fn(I, Duration) -> Option<I>) -> bool {
        if self.abandon_at.is_some_and(|at| at <= now) {
            // a time past what the instant type represents gives up now
            if core::mem::take(&mut self.minimum_acknowledged)
                && let Some(abandon_at) = checked_add(now, self.abandon_after)
            {
                // the challenges written before may still be answered
                self.attempts = 0;
                self.untimed = false;
                self.abandon_at = Some(abandon_at);
                self.resend_after = self.least_resend_after;
                // no sooner than the probe timeout after the last challenge
                // (RFC 9000 §9.4), which is yet to be sent when the link
                // has not accepted its datagram
                let unsent = self.challenges.iter().any(|challenge| {
                    matches!(challenge.datagram, ChallengeDatagram::Sealed { .. })
                });
                let from = if unsent { Some(now) } else { self.timed_from };
                self.resend_at = from
                    .and_then(|from| checked_add(from, self.least_resend_after))
                    .filter(|at| !self.due && *at > now);
                self.due = self.resend_at.is_none();
                return false;
            }
            let conclusion = match self.progress {
                Progress::Nothing => PathValidationConclusion::Failed,
                Progress::Address => PathValidationConclusion::MinimumUnsupported,
            };
            self.finish();
            self.conclusions.push_back(conclusion);
            return true;
        }
        if self.resend_at.is_some_and(|at| at <= now) {
            self.resend_at = None;
            self.due = true;
        }
        false
    }

    /// The validation under way stops, concluding nothing: the link path
    /// closes.
    fn dropped(&mut self) {
        self.finish();
    }

    /// The active link path is back on this one, whose address was validated
    /// before: the challenge of its address is not needed, and neither is
    /// the failure of one the rules of connection migration have not acted
    /// on. The validation of its ability to carry 1200 bytes goes on.
    /// Whether something was dropped and nothing is left.
    pub(crate) fn drop_address_validation(&mut self) -> bool {
        let before = self.conclusions.len();
        self.conclusions
            .retain(|conclusion| *conclusion != PathValidationConclusion::Failed);
        let mut dropped = self.conclusions.len() != before;
        if self.is_validating_address() {
            self.finish();
            dropped = true;
        }
        dropped && !self.is_validating() && !self.has_conclusion()
    }

    /// What the latest conclusion still waiting for the rules of connection
    /// migration is: the one just reached, as its point is fired.
    pub(crate) fn latest_outcome(&self) -> Option<PathValidationOutcome> {
        self.conclusions.back().copied().map(Into::into)
    }

    /// Whether any validation conclusion is waiting to be applied.
    pub(crate) fn has_conclusion(&self) -> bool {
        !self.conclusions.is_empty()
    }

    /// The oldest conclusion the rules of connection migration have not
    /// acted on, taken.
    pub(crate) fn take_conclusion(&mut self) -> Option<PathValidationConclusion> {
        self.conclusions.pop_front()
    }

    /// A staging value with `due = true` for writing a single PATH_CHALLENGE
    /// inside a fill loan without borrowing the `PathValidation` node.
    pub(crate) fn for_challenge_write() -> Self {
        let mut validation = Self::default();
        let _ = validation.challenge_due();
        validation
    }

    /// Take what became of the staged challenge during a fill loan: written,
    /// if its datagram was sealed as expanded or unexpanded, or not drawn; an
    /// unsealed (`Filling`) entry is discarded and returns `None`, and so
    /// does a challenge that is still due.
    pub(crate) fn take_staged_challenge(&mut self) -> Option<StagedChallenge> {
        let Some(challenge) = self.challenges.pop_front() else {
            return (!self.due).then_some(StagedChallenge::Undrawn);
        };
        match challenge.datagram {
            ChallengeDatagram::Sealed { expanded } => Some(StagedChallenge::Sealed {
                data: challenge.data,
                expanded,
            }),
            ChallengeDatagram::Filling | ChallengeDatagram::Sent { .. } => None,
        }
    }

    /// Commit what became of the challenge of a staged `PathValidation` into
    /// the node's live `PathValidation`.
    pub(crate) fn commit_staged_challenge(&mut self, staged: StagedChallenge) {
        match staged {
            StagedChallenge::Sealed { data, expanded } => {
                self.written(data);
                if let Some(challenge) = self.challenges.back_mut() {
                    challenge.datagram = ChallengeDatagram::Sealed { expanded };
                }
            }
            StagedChallenge::Undrawn => self.undrawn(),
        }
    }
}

/// What became of the challenge a fill loan was to write.
pub(crate) enum StagedChallenge {
    /// It was written, into a datagram sealed with 1200 bytes or not.
    Sealed {
        data: [u8; PATH_DATA_LEN],
        expanded: bool,
    },
    /// No data could be drawn for it.
    Undrawn,
}

/// A PATH_CHALLENGE frame is written when one is due and its data could be
/// drawn: the item is the intent's, which has no data of its own. Without
/// data, the challenge is not due any more until the time of the next.
#[derive(Debug)]
pub struct PathChallengeSource<'l, I> {
    validation: &'l mut PathValidation<I>,
    /// The data drawn for the challenge, taken when it is written; `None`
    /// when the backend gave none.
    data: Option<[u8; PATH_DATA_LEN]>,
}

impl<'l, I> PathChallengeSource<'l, I> {
    pub(super) fn new(
        validation: &'l mut PathValidation<I>,
        data: Option<[u8; PATH_DATA_LEN]>,
    ) -> Self {
        Self { validation, data }
    }
}

impl<I> FrameSource for PathChallengeSource<'_, I>
where
    I: Copy + Ord + core::ops::Sub<Output = Duration>,
{
    type Summary = PathChallengeSummary;
    type Class = InFlightClass;
    type Item<'a> = ();

    fn supply<W, P, Idx>(
        &mut self,
        (): (),
        mut packet: OpenPacket<W, InFlightClass, P>,
    ) -> Supplied<W, InFlightClass, P>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<PathChallengeSummary, Idx>,
        P: PacketPosition,
    {
        if !self.validation.is_due() {
            return Supplied::Open(packet);
        }
        let Some(data) = self.data else {
            self.validation.undrawn();
            return Supplied::Open(packet);
        };
        if packet
            .write_frame(
                PathChallengeFrame::new(data),
                <SummaryOf<W>>::inject_summary(PathChallengeSummary),
            )
            .is_ok()
        {
            // one challenge in a packet (RFC 9000 §8.2.1, SHOULD NOT more)
            self.data = None;
            self.validation.written(data);
        }
        Supplied::Open(packet)
    }

    fn delivered(&mut self, _: PacketNumberSpaceKind, _: PathChallengeSummary) {}

    fn lost(&mut self, _: PacketNumberSpaceKind, _: &PathChallengeSummary) {}
}

/// The PATH_CHALLENGE frames, as a kind of frame source.
#[derive(Debug)]
pub enum PathChallengeFrames {}

impl FrameSourceKind for PathChallengeFrames {
    type Item<'a> = ();
    type Summary<I> = PathChallengeSummary;
}

/// The probe timeout of a path from `rtt`, in the Application Data space,
/// with the peer's `max_ack_delay`.
fn pto_of(rtt: &RttEstimate, granularity: Duration, max_ack_delay: Duration) -> Duration {
    probe_timeout(
        rtt,
        granularity,
        PacketNumberSpaceKind::ApplicationData,
        max_ack_delay,
        0,
    )
}

#[cfg(test)]
mod tests;
