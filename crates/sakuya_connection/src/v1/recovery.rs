//! The recovery layer of a link path: what the recovery factory makes for
//! it, the fixed state beside them, and how its congestion access is lent.
//!
//! The recovery factory ([`RecoveryFactory`]) is a component of the
//! connection node, made from its configuration when the connection is
//! made. When a link path's recovery layer is built, the factory makes the
//! layer's RTT estimate, the part of its congestion control it stores and
//! its datagram size probing policy, as one unit. The layer also holds the
//! fixed state the protocol defines around them
//! ([`LinkPathCongestionState`]).
//!
//! The types the choices give are not named here: their components are
//! implemented for any type of the trait, told apart by a marker in the
//! position the driver infers.
//!
//! Every use of a link path's congestion state goes through the factory's
//! [`LendCongestion`]: the fixed code takes the factory and this link
//! path's part, gives the other link paths read only as
//! [`OtherCongestionParts`], and uses what is lent.
pub(super) mod congestion_driver;
pub(super) mod driver;
#[doc(hidden)]
pub use driver::BuildRecovery;
pub(super) mod feedback_driver;
pub use feedback_driver::LostPacketContents;
#[doc(hidden)]
pub use feedback_driver::PacketLossLoans;
pub(super) mod held_charges;
pub(super) mod held_charges_driver;
pub(super) mod pacing_driver;
pub(super) mod pmtu_driver;
pub(super) mod retirement_driver;
#[doc(hidden)]
pub mod retry_driver;
pub(super) mod timeout_driver;
#[cfg(feature = "test-util")]
#[doc(hidden)]
pub use timeout_driver::RecoveryPeerLimits;

use crate::send_strategy::DatagramLimits;
use crate::share::LogicalPathKeys;
use crate::v1::common_choices::V1Choices;
use crate::v1::state_choices::StateHostChoices;
use core::fmt;

use nitori_driver::{
    component as driver_component,
    id::Numbered,
    need::{Pos, View},
};

use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_recovery_v1::{
    congestion::{CongestionContext, CongestionController},
    factory::{LendCongestion, RecoveryFactory},
    loss_detection::InFlightCharge,
    pacing::{Pacer, PacingInput},
    pto::ProbeCount,
    rtt::RttEstimate,
};
use sakuya_wire::parts::Lookup;
use sakuya_wire_v1::parameters::ParametersOf;
use sakuya_wire_v1::transport_parameters::{
    TransportParameterSlots, TransportParameterSpace, integer::MaxUdpPayloadSize,
};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    kind,
    layer::NodeKey,
    share::{LinkPathIdentifierOf, PathKey},
};

use super::parameters::PeerTransportParameters;

/// The recovery factory of the choices `T` for the list of parts `L`.
pub type RecoveryFactoryOf<T, L> =
    <<T as V1Choices>::Host as StateHostChoices<T>>::Recovery<LinkPathIdentifierOf<T, L>>;
/// The configuration the recovery factory is made from.
pub type RecoveryConfigOf<T, L> =
    <RecoveryFactoryOf<T, L> as RecoveryFactory<<T as ConnectionChoices>::Link>>::Config;
/// The RTT estimate of a link path.
pub type RttOf<T, L> =
    <RecoveryFactoryOf<T, L> as RecoveryFactory<<T as ConnectionChoices>::Link>>::Rtt;
/// The part of a link path's congestion control that its recovery layer
/// stores.
pub type CongestionPartOf<T, L> =
    <RecoveryFactoryOf<T, L> as RecoveryFactory<<T as ConnectionChoices>::Link>>::CongestionPart;
/// The datagram size probing policy of a link path.
pub type PmtuOf<T, L> =
    <RecoveryFactoryOf<T, L> as RecoveryFactory<<T as ConnectionChoices>::Link>>::Pmtu;
/// The other link paths as the recovery factory sees them when it lends.
pub type OthersOf<'s, T, L> =
    OtherCongestionParts<'s, PathKey<L>, LinkIdOf<T>, CongestionPartOf<T, L>>;
/// What the congestion controller lent for a link path keeps for each
/// packet in flight; the same for every lend.
pub type SentStateOf<T, L> =
    <RecoveryFactoryOf<T, L> as LendCongestion<InstantOf<T>, OthersOf<'static, T, L>>>::SentState;
/// What the congestion controller lent for a link path keeps for each batch
/// of losses; the same for every lend.
pub type LossStateOf<T, L> =
    <RecoveryFactoryOf<T, L> as LendCongestion<InstantOf<T>, OthersOf<'static, T, L>>>::LossState;

mod number {
    use super::Numbered;

    #[derive(Numbered)]
    pub struct LinkPathCongestionState;
}

impl<I> Numbered for LinkPathCongestionState<I> {
    type Number = <number::LinkPathCongestionState as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<O, L, T, Parts> driver_component::Build<O, L, kind::Recovery<T, Parts>>
    for LinkPathCongestionState<InstantOf<T>>
where
    O: driver_component::Part<L>,
    L: driver_component::PartList<L>,
    T: ConnectionChoices,
    Parts: LogicalPathKeys + 'static,
{
    fn build<P: Pos>(
        _: &mut kind::RecoveryBuildStart<T::Link>,
        _: &O::Args,
        _: &driver_component::ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        Self::new()
    }
}

#[nitori_driver::export_needs(export)]
impl<O, L, T, Parts> driver_component::Component<O, L, kind::Recovery<T, Parts>>
    for LinkPathCongestionState<InstantOf<T>>
where
    O: driver_component::Part<L>,
    L: driver_component::PartList<L>,
    T: ConnectionChoices,
    Parts: LogicalPathKeys + 'static,
{
}

// ---- lending ----

/// The other link paths' recovery layers, read only, as a recovery factory
/// sees them when it lends one link path's congestion access: for each, its
/// key, the part of its congestion control and its RTT estimate.
///
/// The link path whose access is lent is not among them, nor is a link path
/// without a recovery layer.
///
/// `K` is the key of a logical path, `Id` the identity of a link
/// ([`LinkIdOf`]), `P` the part.
pub struct OtherCongestionParts<'s, K, Id, P> {
    each: &'s dyn EachCongestionPart<K, Id, P>,
}

impl<K, Id, P> OtherCongestionParts<'_, K, Id, P> {
    /// Each of the other link paths with a recovery layer: the key of the
    /// layer, its part, its RTT estimate.
    pub fn each(&self, mut each: impl FnMut(&NodeKey<K, Id>, &P, RttEstimate)) {
        self.each.each(&mut each);
    }
}

impl<K, Id, P> fmt::Debug for OtherCongestionParts<'_, K, Id, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtherCongestionParts")
            .finish_non_exhaustive()
    }
}

/// What is called for each of the other recovery layers.
pub(crate) type EachPart<'f, K, Id, P> = dyn FnMut(&NodeKey<K, Id>, &P, RttEstimate) + 'f;

/// Going over the other recovery layers, whatever the calls of the tree
/// are.
pub(crate) trait EachCongestionPart<K, Id, P> {
    fn each(&self, each: &mut EachPart<'_, K, Id, P>);
}

// ---- the fixed state ----

/// What the protocol defines for a link path's congestion control, beside
/// the controller: the bytes in flight, and how many of them came along when
/// the state moved to the link path, the permits to send datagrams past the
/// window, whether sending is limited by the application, when the first RTT
/// sample arrived, when the peer was known to have 1-RTT keys, the maximum
/// datagram size the controller was last told of, and the size of the
/// datagram size probe sent that awaits its result.
///
/// The controller is not in it; the methods take what the factory lends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkPathCongestionState<I> {
    bytes_in_flight: usize,
    /// How many of the bytes in flight came along when the state moved to
    /// its link path, without the PATH_CHALLENGEs that went past the window:
    /// with those, at most `bytes_in_flight`.
    moved_in_flight: usize,
    /// How many of the bytes in flight are of datagrams with a
    /// PATH_CHALLENGE that went past the window, over whichever link path.
    challenges_past_window: usize,
    probe_permits: u8,
    app_limited: bool,
    first_rtt_sample_at: Option<I>,
    /// Handshake confirmation, or this layer's start if it was created later.
    peer_has_keys_since: Option<I>,
    /// `None` until the link path's first datagram.
    max_datagram_size_told: Option<usize>,
    pmtu_probe_awaited: Option<usize>,
}

impl<I> Default for LinkPathCongestionState<I> {
    fn default() -> Self {
        Self {
            bytes_in_flight: 0,
            moved_in_flight: 0,
            challenges_past_window: 0,
            probe_permits: 0,
            app_limited: false,
            first_rtt_sample_at: None,
            peer_has_keys_since: None,
            max_datagram_size_told: None,
            pmtu_probe_awaited: None,
        }
    }
}

/// The most bytes that datagrams with a PATH_CHALLENGE may have in flight past
/// the window, over all link paths: two datagrams, as many as a probe timeout
/// may send past it (RFC 9002 §6.2.4).
const MAX_CHALLENGES_PAST_WINDOW: usize = 2 * MIN_DATAGRAM_SIZE;

impl<I: Copy> LinkPathCongestionState<I> {
    /// Nothing in flight, no permits, not limited by the application, no
    /// sample yet, no maximum datagram size told, no probe awaiting its
    /// result.
    pub fn new() -> Self {
        Self::default()
    }

    /// A datagram starts with `size` as the maximum datagram size in use:
    /// the controller hears of it when it is not the size the controller
    /// was last told of, at the link path's first datagram too (RFC 9002
    /// §7.2), with whether the handshake is confirmed and `context`.
    /// Whether the controller heard of it.
    pub fn on_max_datagram_size<C: CongestionController<I>>(
        &mut self,
        controller: &mut C,
        size: usize,
        handshake_confirmed: bool,
        context: &CongestionContext<I>,
    ) -> bool {
        if self.max_datagram_size_told == Some(size) {
            return false;
        }
        self.max_datagram_size_told = Some(size);
        controller.on_max_datagram_size_changed(size, handshake_confirmed, context);
        true
    }

    /// The size of the datagram size probe sent on the link path that
    /// awaits its result, if one does.
    pub fn pmtu_probe_awaited(&self) -> Option<usize> {
        self.pmtu_probe_awaited
    }

    /// A datagram size probe of `size` bytes was sealed: it awaits its
    /// result, and no probe of that size is sent until it has one.
    pub fn on_pmtu_probe_sealed(&mut self, size: usize) {
        self.pmtu_probe_awaited = Some(size);
    }

    /// Clear the wait for a datagram size probe regardless of its size.
    pub fn on_pmtu_probe_settled(&mut self) {
        self.pmtu_probe_awaited = None;
    }

    /// A result for an earlier size leaves the current probe outstanding.
    pub(in crate::v1) fn pmtu_probe_settled(&mut self, size: usize) {
        if self.pmtu_probe_awaited == Some(size) {
            self.pmtu_probe_awaited = None;
        }
    }

    /// The bytes in flight.
    pub fn bytes_in_flight(&self) -> usize {
        self.bytes_in_flight
    }

    /// `bytes` more are in flight. Probes count too (RFC 9002 §7.5), so the
    /// bytes in flight can go past the window.
    pub fn add_in_flight(&mut self, bytes: usize) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_add(bytes);
    }

    /// `bytes` left the bytes in flight: acknowledged, declared lost, or
    /// removed without a signal. They count first as bytes that came along
    /// when the state moved, whichever left: at worst, more of the bytes in
    /// flight are then taken for sent over the link path since than were.
    pub fn remove_in_flight(&mut self, bytes: usize) {
        debug_assert!(
            bytes <= self.bytes_in_flight,
            "only bytes that are in flight leave"
        );
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(bytes);
        self.moved_in_flight = self.moved_in_flight.saturating_sub(bytes);
    }

    /// A packet that counted with `charge` left the bytes in flight, as
    /// [`remove_in_flight`](Self::remove_in_flight) says. One that carried a
    /// PATH_CHALLENGE past the window gives that room back, and leaves what
    /// came along as it is.
    pub(in crate::v1) fn remove_charge<S>(&mut self, charge: &InFlightCharge<S>) {
        if charge.path_challenge_past_window {
            debug_assert!(
                charge.bytes <= self.challenges_past_window,
                "only a challenge that is in flight leaves"
            );
            self.challenges_past_window = self.challenges_past_window.saturating_sub(charge.bytes);
            self.bytes_in_flight = self.bytes_in_flight.saturating_sub(charge.bytes);
        } else {
            self.remove_in_flight(charge.bytes);
        }
    }

    /// The state moves to another link path: what is in flight now counts as
    /// come along, except the PATH_CHALLENGEs that went past the window. When
    /// the state was on that link path before, that includes what went over it
    /// then, so that a PATH_CHALLENGE may go although those bytes fill the
    /// window.
    pub fn on_link_path_changed(&mut self) {
        self.moved_in_flight = self
            .bytes_in_flight
            .saturating_sub(self.challenges_past_window);
    }

    /// How many datagrams may still be sent past the window.
    pub fn probe_permits(&self) -> u8 {
        self.probe_permits
    }

    /// Each timeout replaces the pending probes. Keep enough permits for
    /// this set without accumulating unused permits across expiries.
    pub(in crate::v1) fn ensure_probe_permits(&mut self, count: ProbeCount) {
        let count = u8::try_from(count.get()).unwrap_or(u8::MAX);
        self.probe_permits = self.probe_permits.max(count);
    }

    /// Allow `count` more datagrams past the window, as requested by the
    /// controller on entering recovery (RFC 9002 §7.3.2).
    pub fn grant_probe_permits(&mut self, count: ProbeCount) {
        let count = u8::try_from(count.get()).unwrap_or(u8::MAX);
        self.probe_permits = self.probe_permits.saturating_add(count);
    }

    /// Use one permit for a datagram sent past the window or completing a
    /// pending probe. Returns `false` when there is none.
    pub fn use_probe_permit(&mut self) -> bool {
        let Some(left) = self.probe_permits.checked_sub(1) else {
            return false;
        };
        self.probe_permits = left;
        true
    }

    /// No more datagrams past the window: an ACK newly acknowledged
    /// packets.
    pub fn clear_probe_permits(&mut self) {
        self.probe_permits = 0;
    }

    /// Whether sending is limited by the application (RFC 9002 §7.8).
    pub fn app_limited(&self) -> bool {
        self.app_limited
    }

    /// The size of one datagram for deciding whether sending is limited by
    /// the application: the maximum datagram size the controller was last
    /// told of, 1200 (RFC 9000 §14) before that.
    fn app_limited_datagram_size(&self) -> usize {
        self.max_datagram_size_told
            .unwrap_or(DatagramLimits::MINIMUM)
    }

    /// The planner returned `Pending` for a datagram measured as `limits`:
    /// sending is limited by the application (RFC 9002 §7.8) when the
    /// window left, what pacing allows and the anti-amplification credit
    /// (`None` once the peer's address is validated) each cover one
    /// datagram. When pacing, the window or the amplification limit holds
    /// sending back, it is not the application's doing, and the state is
    /// left as it is: this never clears it. See the recovery specification,
    /// "Shape of the components", sending limited by the application.
    pub(crate) fn enter_app_limited(&mut self, limits: &DatagramLimits) {
        let datagram = self.app_limited_datagram_size();
        let credit_covers = limits
            .anti_amplification_credit
            .is_none_or(|credit| credit >= datagram as u64);
        if limits.congestion_window_left >= datagram
            && limits.pacing_allowance >= datagram
            && credit_covers
        {
            self.app_limited = true;
        }
    }

    /// A datagram ended, its bytes in flight already added: sending is no
    /// longer limited by the application when the window left cannot cover
    /// another datagram (RFC 9002 §7.8); otherwise the state is left as it
    /// is.
    pub(crate) fn leave_app_limited<C: CongestionController<I>>(&mut self, controller: &C) {
        if self.window_left(controller) < self.app_limited_datagram_size() {
            self.app_limited = false;
        }
    }

    /// When the first RTT sample arrived, for persistent congestion.
    pub fn first_rtt_sample_at(&self) -> Option<I> {
        self.first_rtt_sample_at
    }

    /// The link path got an RTT sample from a datagram that arrived at
    /// `at`: the first one's arrival is kept.
    pub fn rtt_sampled(&mut self, at: I) {
        self.first_rtt_sample_at.get_or_insert(at);
    }

    /// From this instant the peer is known to have 1-RTT keys (RFC 9002 §7.4).
    pub(in crate::v1) fn handshake_confirmed(&mut self, at: I) {
        self.peer_has_keys_since.get_or_insert(at);
    }

    pub(in crate::v1) fn peer_has_keys_since(&self) -> Option<I> {
        self.peer_has_keys_since
    }

    /// What is left of the window: more is in flight than the window when
    /// probes went past it, and then nothing is left.
    pub fn window_left<C: CongestionController<I>>(&self, controller: &C) -> usize {
        controller.window().saturating_sub(self.bytes_in_flight)
    }

    /// What is left of the window for a PATH_CHALLENGE: the bytes in flight
    /// that came along when the state moved to its link path do not count,
    /// as they went over another path (RFC 9000 §9.4). They still count for
    /// all other content ([`window_left`](Self::window_left)). The datagrams
    /// that go past the window this way have at most 2400 bytes in flight at
    /// a time, however often the link path changes: they count here also once
    /// the state moved on from the link path they went over.
    pub fn path_challenge_window_left<C: CongestionController<I>>(&self, controller: &C) -> usize {
        let past_window = controller
            .window()
            .saturating_sub(self.bytes_in_flight - self.moved_in_flight)
            .min(MAX_CHALLENGES_PAST_WINDOW.saturating_sub(self.challenges_past_window));
        self.window_left(controller).max(past_window)
    }

    /// The datagram with a PATH_CHALLENGE that was just charged with
    /// `in_flight` bytes went past the window.
    pub(in crate::v1) fn on_challenge_past_window(&mut self, in_flight: usize) {
        self.challenges_past_window = self.challenges_past_window.saturating_add(in_flight);
    }

    /// The bytes pacing lets go at `now`, the instant of the poll: the
    /// pacer is refilled to `now` first.
    pub fn pacing_allowance<C: CongestionController<I> + Pacer<I>>(
        &self,
        controller: &mut C,
        now: I,
        rtt: &RttEstimate,
        max_datagram_size: usize,
    ) -> usize {
        // read in the tests only, where nothing is lent
        let _refilled = refill(controller, now, rtt, max_datagram_size);
        controller.allowance()
    }

    /// A datagram ended with `in_flight` bytes that count in flight, and
    /// went past the window on a permit if it is a `probe`: the bytes go in
    /// flight, the permit is used, and pacing is charged, for probes too
    /// (RFC 9002 §7.5, §7.7).
    pub fn on_datagram_sealed<C: Pacer<I>>(
        &mut self,
        controller: &mut C,
        in_flight: usize,
        probe: bool,
    ) {
        self.add_in_flight(in_flight);
        if probe {
            let used = self.use_probe_permit();
            debug_assert!(
                used,
                "a probe goes past the window on a permit it was given"
            );
        }
        controller.on_charged(in_flight);
    }
}

/// Refill the pacer of a lent access to `at`; whether pacing reports that
/// its allowance or its next release may have changed.
pub(super) fn refill<I, C: CongestionController<I> + Pacer<I>>(
    controller: &mut C,
    at: I,
    rtt: &RttEstimate,
    max_datagram_size: usize,
) -> bool {
    let input = PacingInput {
        window: controller.window(),
        smoothed_rtt: rtt.smoothed,
        max_datagram_size,
    };
    controller.refill(at, input)
}

/// The maximum datagram size a link path uses: what its
/// [`DatagramLimits`] give as
/// [`max_udp_payload`](crate::send_strategy::DatagramLimits::max_udp_payload)
/// from the same raw quantities. That is the smallest of what its probing
/// policy concluded, the peer's `max_udp_payload_size` (its default 65527
/// while the peer's transport parameters are not known) and the link's
/// limit raised to 1200 (RFC 9000 §14); a link whose limit cannot be told
/// leaves the first two.
pub fn max_datagram_size_in_use(
    conclusion: usize,
    peer_limit: Option<usize>,
    link_limit: Option<usize>,
) -> usize {
    datagram_size_limits(conclusion, peer_limit, link_limit).max_udp_payload()
}

/// The size limits for recovery, independent of the current send allowances.
pub(super) fn datagram_size_limits(
    conclusion: usize,
    peer_limit: Option<usize>,
    link_limit: Option<usize>,
) -> crate::send_strategy::DatagramLimits {
    let nothing_allowed = CongestionAllowance {
        window_left: 0,
        path_challenge_window_left: 0,
        nothing_in_flight: true,
        pacing_allowance: 0,
        pacing_release_pending: false,
        probe_permits: 0,
        probe_timeout_backoff: 0,
    };
    datagram_limits(
        link_limit,
        peer_limit,
        None,
        Some((conclusion, nothing_allowed)),
    )
}

/// The peer's `max_udp_payload_size`: its default 65527 when the peer left
/// it out (RFC 9000 §18.2), nothing while its transport parameters are not
/// known.
pub(super) fn peer_max_udp_payload_size<L, I>(
    peer: &PeerTransportParameters<TransportParameterSlots<L>>,
) -> Option<usize>
where
    L: ParametersOf<TransportParameterSpace>,
    TransportParameterSlots<L>: Lookup<Option<MaxUdpPayloadSize>, I>,
{
    const DEFAULT: u64 = 65527;
    let slots = peer.known()?;
    let value = slots
        .get()
        .as_ref()
        .map_or(DEFAULT, |size: &MaxUdpPayloadSize| u64::from(size.get()));
    Some(usize::try_from(value).unwrap_or(usize::MAX))
}

/// What a link path's recovery layer says about what it can send: what the
/// congestion window leaves, what pacing releases and how many datagrams
/// may go past both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CongestionAllowance {
    pub(super) window_left: usize,
    pub(super) path_challenge_window_left: usize,
    pub(super) nothing_in_flight: bool,
    pub(super) pacing_allowance: usize,
    pub(super) pacing_release_pending: bool,
    pub(super) probe_permits: u8,
    pub(super) probe_timeout_backoff: u32,
}

impl CongestionAllowance {
    /// What a link path's recovery layer allows now: the window `state`
    /// leaves of the controller's, for all content and for a
    /// PATH_CHALLENGE, whether nothing of `state` is in flight, what the
    /// pacer releases, whether it has a next release, and the probe permits
    /// of `state`; with `probe_timeout_backoff` the backoff of its probe
    /// timeout. The pacer is read as it is: refilling it is the caller's.
    pub(super) fn measured<I: Copy, C: CongestionController<I> + Pacer<I>>(
        state: &LinkPathCongestionState<I>,
        controller: &C,
        probe_timeout_backoff: u32,
    ) -> Self {
        Self {
            window_left: state.window_left(controller),
            path_challenge_window_left: state.path_challenge_window_left(controller),
            nothing_in_flight: state.bytes_in_flight() == 0,
            pacing_allowance: controller.allowance(),
            pacing_release_pending: controller.next_release().is_some(),
            probe_permits: state.probe_permits(),
            probe_timeout_backoff,
        }
    }

    /// What a candidate without a recovery layer is allowed: its probes
    /// count in no congestion control (RFC 9000 §9.4), the
    /// anti-amplification limit holds what it sends, and path validation
    /// times its challenges.
    pub(super) const UNCONTROLLED: Self = Self {
        window_left: usize::MAX,
        path_challenge_window_left: usize::MAX,
        nothing_in_flight: true,
        pacing_allowance: usize::MAX,
        pacing_release_pending: false,
        probe_permits: 0,
        probe_timeout_backoff: 0,
    };
}

/// The peer's `max_udp_payload_size` when it left it out (RFC 9000 §18.2),
/// taken too while its transport parameters are not known.
const DEFAULT_PEER_MAX_UDP_PAYLOAD: usize = DatagramLimits::MAXIMUM;

/// What a link path can send in its next new datagram, from the raw
/// quantities of its components: the link's ceiling (`None` when asking
/// failed), the peer's `max_udp_payload_size` (`None` while its transport
/// parameters are not known), what path MTU discovery concluded and what
/// congestion control allows (`None` without a recovery layer), and the
/// anti-amplification credit.
///
/// A link path without a recovery layer has no congestion window: it
/// sends nothing that counts in flight, and its datagrams are of the
/// least size every path supports (RFC 9000 §14); a candidate's caller
/// gives it [`CongestionAllowance::UNCONTROLLED`] instead.
pub(super) fn datagram_limits(
    link_ceiling: Option<usize>,
    peer_max_udp_payload: Option<usize>,
    anti_amplification_credit: Option<u64>,
    recovery: Option<(usize, CongestionAllowance)>,
) -> crate::send_strategy::DatagramLimits {
    let (pmtu_conclusion, congestion) = recovery.unwrap_or((
        DatagramLimits::MINIMUM,
        CongestionAllowance {
            window_left: 0,
            path_challenge_window_left: 0,
            nothing_in_flight: true,
            pacing_allowance: 0,
            pacing_release_pending: false,
            probe_permits: 0,
            probe_timeout_backoff: 0,
        },
    ));
    DatagramLimits {
        link_ceiling,
        peer_max_udp_payload: peer_max_udp_payload.unwrap_or(DEFAULT_PEER_MAX_UDP_PAYLOAD),
        pmtu_conclusion,
        anti_amplification_credit,
        congestion_window_left: congestion.window_left,
        path_challenge_window_left: congestion.path_challenge_window_left,
        nothing_in_flight: congestion.nothing_in_flight,
        pacing_allowance: congestion.pacing_allowance,
        pacing_release_pending: congestion.pacing_release_pending,
        probe_permits: congestion.probe_permits,
        probe_timeout_backoff: congestion.probe_timeout_backoff,
    }
}

#[cfg(test)]
mod tests {
    use super::LinkPathCongestionState;
    use core::time::Duration;

    #[test]
    fn only_a_result_for_the_awaited_probe_size_ends_the_wait() {
        let mut state = LinkPathCongestionState::<Duration>::new();
        state.on_pmtu_probe_sealed(1389);
        state.pmtu_probe_settled(1326);
        assert_eq!(state.pmtu_probe_awaited(), Some(1389));
        state.pmtu_probe_settled(1389);
        assert_eq!(state.pmtu_probe_awaited(), None);
    }
}
