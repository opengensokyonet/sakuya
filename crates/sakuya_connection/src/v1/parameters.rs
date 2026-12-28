//! Transport parameters in a connection: the peer's, and each part's own,
//! the error of a failure of reading the peer's, and the checks of version
//! 1 on the connection IDs the peer's state (RFC 9000 §7.3, §18.2).
//!
//! A server that resumes a connection settles each part's own parameters
//! against those the ticket remembers
//! ([`ResumePartParameters`]): each part's policy
//! ([`ResumedParametersPolicy`]) picks one of the three ways RFC 9000
//! §7.4.1 allows, and the part holds to the rules of its parameters that
//! 0-RTT relies on.

pub(in crate::v1) mod driver;
mod local_driver;
mod parts;

mod resume_driver;
pub use driver::LocalTransportParametersArgs;
pub use local_driver::LocalParameterWriters;
#[doc(hidden)]
pub use local_driver::{
    BaseParametersPart, ParameterParts, ParameterWriterCoverage, WritingParameters,
};
#[nitori_driver::reexport_declarations(Contribute)]
pub use local_driver::{WriteBasePartParameters, WritePartParameters};
#[nitori_driver::reexport_declarations(Contribute)]
pub use resume_driver::ResumePartParameters;
pub use resume_driver::{LocalParameterResumers, RememberedParameterLimits, ResumingParameters};

use core::{fmt, marker::PhantomData};

use bytes::Bytes;
use kasen_handshake::extension::alpn::ProtocolName;
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{FullList, List, List0, Lookup, PartsError, for_list_shapes};
use sakuya_wire_v1::transport_parameters::{
    TransportParameterSlots, TransportParameterSpace,
    codec::read_remembered_transport_parameters,
    connection_id::{
        InitialSourceConnectionId, OriginalDestinationConnectionId, RetrySourceConnectionId,
    },
    integer::{
        ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
        InitialMaxStreamDataBidiRemote, InitialMaxStreamDataUni, InitialMaxStreamsBidi,
        InitialMaxStreamsUni,
    },
    preferred_address::PreferredAddress,
};
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    parameters::{ParameterList, ParametersOf, ParametersPart},
    transport_error::TransportErrorCode,
};
use snafu::{Snafu, ensure};

use super::component_events::{LocalTransportParametersSent, PeerTransportParametersKnown};
use crate::protocol::StreamResetsOf;
use crate::{
    component_event::Happened,
    error::{ConnectionErrorOf, ConnectionErrorPart, ConnectionErrorsIn, ConnectionErrorsOf},
};

/// The peer's transport parameters: one component of the open node,
/// read by whoever uses them.
///
/// `S` is the slots of the transport parameter types of the parts of the
/// connection. Values are written only after every part has checked its
/// own, so whatever reads them reads checked parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerTransportParameters<S> {
    /// Not known yet.
    NotYet,
    /// A client that offers 0-RTT: the slots remembered from the earlier
    /// connection, only those whose parameters 0-RTT must remember (RFC
    /// 9000 §7.4.1); they govern 0-RTT packets only.
    Remembered(S),
    /// A client that offers 0-RTT read the server's parameters of this
    /// handshake, `received`; the `remembered` ones still govern until the
    /// handshake completes, as the server's new values apply to 1-RTT
    /// packets only (RFC 9000 §7.4.1, MUST).
    Received {
        /// The slots remembered from the earlier connection.
        remembered: S,
        /// The slots the server sent in this handshake.
        received: S,
    },
    /// The parameters the peer sent in this handshake.
    Known(S),
}

impl<S> PeerTransportParameters<S> {
    /// Parameters validated in this handshake, even while remembered
    /// limits still govern 0-RTT. A ticket alone supplies no permission.
    pub(crate) fn current(&self) -> Option<&S> {
        match self {
            Self::Received { received, .. } | Self::Known(received) => Some(received),
            Self::NotYet | Self::Remembered(_) => None,
        }
    }

    /// The slots that govern now, remembered or known, if there are any.
    pub fn slots(&self) -> Option<&S> {
        match self {
            Self::NotYet => None,
            Self::Remembered(slots)
            | Self::Received {
                remembered: slots, ..
            }
            | Self::Known(slots) => Some(slots),
        }
    }

    /// The slots the peer sent in this handshake, once they are known.
    pub fn known(&self) -> Option<&S> {
        match self {
            Self::Known(slots) => Some(slots),
            Self::NotYet | Self::Remembered(_) | Self::Received { .. } => None,
        }
    }

    /// Remember the slots of an earlier connection, as a client that offers
    /// 0-RTT does before the peer's parameters are known. What happened:
    /// whoever reads them reads them again.
    #[must_use = "what happened is to be published in the lend"]
    pub fn remember(&mut self, slots: S) -> Happened<PeerTransportParametersKnown> {
        debug_assert!(
            matches!(self, Self::NotYet),
            "remembering parameters over known ones"
        );
        *self = Self::Remembered(slots);
        Happened::new()
    }

    /// Take the parameters the peer sent in this handshake: they are known
    /// at once, unless remembered ones govern 0-RTT, which keep governing
    /// until [`settle_received`](Self::settle_received). What happened,
    /// when they are known.
    #[must_use = "what happened is to be published in the lend"]
    pub fn receive(&mut self, slots: S) -> Option<Happened<PeerTransportParametersKnown>> {
        match core::mem::replace(self, Self::NotYet) {
            Self::Remembered(remembered) => {
                *self = Self::Received {
                    remembered,
                    received: slots,
                };
                None
            }
            Self::NotYet => {
                *self = Self::Known(slots);
                Some(Happened::new())
            }
            was @ (Self::Received { .. } | Self::Known(_)) => {
                debug_assert!(false, "the peer's parameters are received twice");
                *self = was;
                None
            }
        }
    }

    /// The remembered and the received slots, while both are held.
    pub fn remembered_and_received(&self) -> Option<(&S, &S)> {
        match self {
            Self::Received {
                remembered,
                received,
            } => Some((remembered, received)),
            Self::NotYet | Self::Remembered(_) | Self::Known(_) => None,
        }
    }

    /// The handshake of a client that offered 0-RTT completed: the
    /// parameters received in it are known, and the remembered ones go.
    /// What happened, when they were received.
    #[must_use = "what happened is to be published in the lend"]
    pub fn settle_received(&mut self) -> Option<Happened<PeerTransportParametersKnown>> {
        match core::mem::replace(self, Self::NotYet) {
            Self::Received { received, .. } => {
                *self = Self::Known(received);
                Some(Happened::new())
            }
            was => {
                *self = was;
                None
            }
        }
    }
}

/// The transport parameters a part sends: one configuration component of
/// that part in the open node.
///
/// `P` is the part, which tells the parts' components apart; each variant
/// holds the slots of the part's transport parameters ([`PartSlots`]).
/// They are given when the connection is made and stay as they were sent
/// until the connection closes.
#[derive(nitori_driver::id::Numbered)]
pub enum LocalTransportParameters<P: ParametersPart<TransportParameterSpace>> {
    /// As configured; the handshake has not sent them yet, and a server
    /// may still settle them by the application protocol it selects and by
    /// whether it resumes.
    Configured(PartSlots<P>),
    /// As sent; they no longer change.
    Sent(PartSlots<P>),
}

impl<P> fmt::Debug for LocalTransportParameters<P>
where
    P: ParametersPart<TransportParameterSpace>,
    PartSlots<P>: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Configured(slots) => f.debug_tuple("Configured").field(slots).finish(),
            Self::Sent(slots) => f.debug_tuple("Sent").field(slots).finish(),
        }
    }
}

impl<P> Clone for LocalTransportParameters<P>
where
    P: ParametersPart<TransportParameterSpace>,
    PartSlots<P>: Clone,
{
    fn clone(&self) -> Self {
        match self {
            Self::Configured(slots) => Self::Configured(slots.clone()),
            Self::Sent(slots) => Self::Sent(slots.clone()),
        }
    }
}

impl<P> PartialEq for LocalTransportParameters<P>
where
    P: ParametersPart<TransportParameterSpace>,
    PartSlots<P>: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Configured(a), Self::Configured(b)) | (Self::Sent(a), Self::Sent(b)) => a == b,
            (Self::Configured(_), Self::Sent(_)) | (Self::Sent(_), Self::Configured(_)) => false,
        }
    }
}

impl<P> Eq for LocalTransportParameters<P>
where
    P: ParametersPart<TransportParameterSpace>,
    PartSlots<P>: Eq,
{
}

impl<P: ParametersPart<TransportParameterSpace>> LocalTransportParameters<P> {
    /// The parameters as sent, once they are.
    pub fn sent(&self) -> Option<&PartSlots<P>> {
        match self {
            Self::Sent(parameters) => Some(parameters),
            Self::Configured(_) => None,
        }
    }

    /// The parameters as configured, while they are not sent.
    pub fn configured(&self) -> Option<&PartSlots<P>> {
        match self {
            Self::Configured(parameters) => Some(parameters),
            Self::Sent(_) => None,
        }
    }

    /// The configured parameters become what `settle` makes of them, as a
    /// server that resumes settles them; they are not sent yet. Parameters
    /// already sent stay as they were.
    pub(crate) fn settle_configured(&mut self, settle: impl FnOnce(&PartSlots<P>) -> PartSlots<P>) {
        if let Self::Configured(configured) = self {
            *configured = settle(configured);
        }
    }

    /// The parameters are sent as `settle` makes them from the configured
    /// ones; they no longer change. What happened, when they were not sent
    /// before.
    #[must_use = "what happened is to be published in the lend"]
    pub fn send_with(
        &mut self,
        settle: impl FnOnce(&PartSlots<P>) -> PartSlots<P>,
    ) -> Option<Happened<LocalTransportParametersSent>> {
        match self {
            Self::Configured(configured) => {
                let sent = settle(configured);
                *self = Self::Sent(sent);
                Some(Happened::new())
            }
            Self::Sent(_) => {
                debug_assert!(false, "transport parameters are sent twice");
                None
            }
        }
    }
}

/// The place of the transport parameters of a part that defines none: there
/// is no component.
#[derive(Debug)]
pub enum NoParameters {}

/// The slots of the transport parameter types of the part `P` alone.
pub type PartSlots<P> =
    <<P as ParametersPart<TransportParameterSpace>>::Parameters as ParameterList<
        TransportParameterSpace,
    >>::Slots;

fn send_configured_parameters<P>(
    local: &mut LocalTransportParameters<P>,
) -> (PartSlots<P>, Option<Happened<LocalTransportParametersSent>>)
where
    P: ParametersPart<TransportParameterSpace>,
    PartSlots<P>: Clone,
{
    let sent = if local.sent().is_none() {
        local.send_with(Clone::clone)
    } else {
        None
    };
    let slots = local.sent().expect("the parameters are sent").clone();
    (slots, sent)
}

// ---- resumption ----

/// What a part's [`ResumedParametersPolicy`] picks for the parameters a
/// server sends on a connection it resumes: the three ways RFC 9000 §7.4.1
/// allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResumedParametersDecision {
    /// Reject 0-RTT; the part sends its parameters as configured.
    Reject,
    /// Accept 0-RTT and send the values remembered: each parameter the
    /// ticket remembers as remembered, the others as configured.
    UseRemembered,
    /// Accept 0-RTT and send the parameters as configured. When one of
    /// them is lower than the remembered value of a limit 0-RTT relies on,
    /// which RFC 9000 §7.4.1 forbids, the part rejects 0-RTT instead.
    UseConfigured,
}

/// What decides, for one part and a connection a server resumes, how the
/// part's own transport parameters `P` go: its slots
/// ([`PartSlots`]).
///
/// It only picks; the part holds to the rules of its parameters: a pick of
/// the configured values that lowers a limit 0-RTT relies on rejects 0-RTT,
/// so that a policy cannot break the protocol. When any part rejects, the
/// connection rejects 0-RTT. It is asked only when the client resumes with
/// a ticket.
///
/// Its type is the part's choice, and its value is in the connection node,
/// from what the connection was made with. It sees neither the other parts'
/// parameters nor the ticket's age, the peer's address or whether a Retry
/// came first: a type that implements the policies of several parts
/// coordinates them, and one that holds a handle to outside state sees the
/// load.
pub trait ResumedParametersPolicy<P> {
    /// Pick for `remembered`, the part's parameters as the ticket remembers
    /// them (only those 0-RTT remembers), `configured`, as they are
    /// configured now, and `application_protocol`, the one selected for
    /// this connection.
    fn decide(
        &mut self,
        remembered: &P,
        configured: &P,
        application_protocol: Option<&ProtocolName<Bytes>>,
    ) -> ResumedParametersDecision;
}

/// The policy that always sends the parameters as configured
/// ([`ResumedParametersDecision::UseConfigured`]): 0-RTT is accepted while
/// they lower no limit 0-RTT relies on.
#[derive(Clone, Copy, Debug, Default)]
pub struct UseConfiguredParameters;

impl<P> ResumedParametersPolicy<P> for UseConfiguredParameters {
    fn decide(
        &mut self,
        _: &P,
        _: &P,
        _: Option<&ProtocolName<Bytes>>,
    ) -> ResumedParametersDecision {
        ResumedParametersDecision::UseConfigured
    }
}

/// A part's [`ResumedParametersPolicy`] `Pol` in the handshake node: one
/// configuration component of each part that defines transport parameters,
/// made from the part's `Args`. `P` is the part, which tells the parts'
/// components apart.
pub struct PartResumedParametersPolicy<P, Pol> {
    policy: Pol,
    part: PhantomData<fn() -> P>,
}

impl<P, Pol> PartResumedParametersPolicy<P, Pol> {
    /// The component that holds `policy`.
    pub fn new(policy: Pol) -> Self {
        Self {
            policy,
            part: PhantomData,
        }
    }

    /// The policy.
    ///
    /// Only for tests: compiled with the feature `test-util`.
    #[cfg(any(test, feature = "test-util"))]
    pub fn policy(&self) -> &Pol {
        &self.policy
    }
}

impl<P, Pol: fmt::Debug> fmt::Debug for PartResumedParametersPolicy<P, Pol> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PartResumedParametersPolicy")
            .field(&self.policy)
            .finish()
    }
}

/// Slots that take, slot by slot, the parameter of other slots of the same
/// types where those hold one.
pub trait OverlaySlots {
    /// Each slot of `over` that holds a parameter replaces this one's.
    fn overlay(&mut self, over: &Self);
}

/// What the part `P` settles its configured parameters to on a resumption,
/// and whether it accepts 0-RTT, from `remembered`, its parameters as the
/// ticket remembers them (`None` when they do not read), `configured` and
/// what `policy` picks for `application_protocol`. `limits_kept` tells
/// whether parameters sent keep the rules of the part's parameters that
/// 0-RTT relies on against the remembered ones.
pub(crate) fn settle_resumed<S, Pol>(
    remembered: Option<&S>,
    configured: &S,
    policy: &mut Pol,
    application_protocol: Option<&ProtocolName<Bytes>>,
    limits_kept: impl FnOnce(&S, &S) -> bool,
) -> (S, bool)
where
    S: Clone + OverlaySlots,
    Pol: ResumedParametersPolicy<S>,
{
    let Some(remembered) = remembered else {
        return (configured.clone(), false);
    };
    match policy.decide(remembered, configured, application_protocol) {
        ResumedParametersDecision::Reject => (configured.clone(), false),
        ResumedParametersDecision::UseRemembered => {
            let mut sent = configured.clone();
            sent.overlay(remembered);
            (sent, true)
        }
        ResumedParametersDecision::UseConfigured => {
            let kept = limits_kept(remembered, configured);
            (configured.clone(), kept)
        }
    }
}

fn resumed_configuration<P, Pol>(
    configured: &PartSlots<P>,
    policy: &mut Pol,
    remembered: &Bytes,
    application_protocol: Option<&ProtocolName<Bytes>>,
    limits_kept: impl FnOnce(&PartSlots<P>, &PartSlots<P>) -> bool,
) -> (PartSlots<P>, bool)
where
    P: ParametersPart<TransportParameterSpace>,
    List![P]: ParametersOf<TransportParameterSpace, Parameters = P::Parameters>,
    PartSlots<P>: Clone + OverlaySlots,
    Pol: ResumedParametersPolicy<PartSlots<P>>,
{
    // Parameters of other parts are unknown to this list and discarded.
    let mut source = remembered.clone();
    let remembered =
        read_remembered_transport_parameters::<List![P], _>(&mut source, PhantomData).ok();
    settle_resumed(
        remembered.as_ref(),
        configured,
        policy,
        application_protocol,
        limits_kept,
    )
}

/// Whether version 1's parameters `sent` lower none of the seven limits
/// 0-RTT relies on below the `remembered` ones: `active_connection_id_limit`,
/// `initial_max_data`, the three `initial_max_stream_data_*` and the two
/// `initial_max_streams_*`, each its default when absent, 2 for the first
/// and 0 for the others (RFC 9000 §7.4.1, MUST NOT; §18.2).
pub(crate) fn v1_limits_kept(
    remembered: &TransportParameterSlots,
    sent: &TransportParameterSlots,
) -> bool {
    ZeroRttLimitSlots::lowered_limit(remembered, sent).is_none()
}

/// One of the seven limits of version 1 that 0-RTT relies on, which a
/// server that accepts 0-RTT must not set lower than the remembered value
/// (RFC 9000 §7.4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ZeroRttLimit {
    /// `active_connection_id_limit`.
    ActiveConnectionIdLimit,
    /// `initial_max_data`.
    InitialMaxData,
    /// `initial_max_stream_data_bidi_local`.
    InitialMaxStreamDataBidiLocal,
    /// `initial_max_stream_data_bidi_remote`.
    InitialMaxStreamDataBidiRemote,
    /// `initial_max_stream_data_uni`.
    InitialMaxStreamDataUni,
    /// `initial_max_streams_bidi`.
    InitialMaxStreamsBidi,
    /// `initial_max_streams_uni`.
    InitialMaxStreamsUni,
}

/// A limit 0-RTT relies on, set lower than the remembered value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LoweredLimit<K> {
    /// Which limit.
    pub limit: K,
    /// Its remembered value, its default when absent.
    pub remembered: VarInt,
    /// Its value now, its default when absent.
    pub sent: VarInt,
}

/// Transport parameter slots that hold the seven limits of version 1 that
/// 0-RTT relies on ([`ZeroRttLimit`]); `Is` is where each one is.
pub trait ZeroRttLimitSlots<Is> {
    /// The first of the seven limits whose value in `sent` is lower than
    /// in `remembered`, each its default when absent.
    fn lowered_limit(remembered: &Self, sent: &Self) -> Option<LoweredLimit<ZeroRttLimit>>;
}

impl<S, Ia, Id, Ibl, Ibr, Iu, Isb, Isu> ZeroRttLimitSlots<(Ia, Id, Ibl, Ibr, Iu, Isb, Isu)> for S
where
    S: Lookup<Option<ActiveConnectionIdLimit>, Ia>
        + Lookup<Option<InitialMaxData>, Id>
        + Lookup<Option<InitialMaxStreamDataBidiLocal>, Ibl>
        + Lookup<Option<InitialMaxStreamDataBidiRemote>, Ibr>
        + Lookup<Option<InitialMaxStreamDataUni>, Iu>
        + Lookup<Option<InitialMaxStreamsBidi>, Isb>
        + Lookup<Option<InitialMaxStreamsUni>, Isu>,
{
    fn lowered_limit(remembered: &Self, sent: &Self) -> Option<LoweredLimit<ZeroRttLimit>> {
        fn lowered<P, I, S>(
            limit: ZeroRttLimit,
            remembered: &S,
            sent: &S,
        ) -> Option<LoweredLimit<ZeroRttLimit>>
        where
            P: Copy + Default + Ord + Into<VarInt>,
            S: Lookup<Option<P>, I>,
        {
            let remembered = Lookup::<Option<P>, I>::get(remembered).unwrap_or_default();
            let sent = Lookup::<Option<P>, I>::get(sent).unwrap_or_default();
            (sent < remembered).then(|| LoweredLimit {
                limit,
                remembered: remembered.into(),
                sent: sent.into(),
            })
        }
        lowered::<ActiveConnectionIdLimit, Ia, _>(
            ZeroRttLimit::ActiveConnectionIdLimit,
            remembered,
            sent,
        )
        .or_else(|| {
            lowered::<InitialMaxData, Id, _>(ZeroRttLimit::InitialMaxData, remembered, sent)
        })
        .or_else(|| {
            lowered::<InitialMaxStreamDataBidiLocal, Ibl, _>(
                ZeroRttLimit::InitialMaxStreamDataBidiLocal,
                remembered,
                sent,
            )
        })
        .or_else(|| {
            lowered::<InitialMaxStreamDataBidiRemote, Ibr, _>(
                ZeroRttLimit::InitialMaxStreamDataBidiRemote,
                remembered,
                sent,
            )
        })
        .or_else(|| {
            lowered::<InitialMaxStreamDataUni, Iu, _>(
                ZeroRttLimit::InitialMaxStreamDataUni,
                remembered,
                sent,
            )
        })
        .or_else(|| {
            lowered::<InitialMaxStreamsBidi, Isb, _>(
                ZeroRttLimit::InitialMaxStreamsBidi,
                remembered,
                sent,
            )
        })
        .or_else(|| {
            lowered::<InitialMaxStreamsUni, Isu, _>(
                ZeroRttLimit::InitialMaxStreamsUni,
                remembered,
                sent,
            )
        })
    }
}

// ---- a client's 0-RTT, accepted ----

/// A part's check, on a client whose 0-RTT the server accepted, of the
/// server's parameters of this handshake against those remembered: the
/// part's parameters that its 0-RTT relied on are not lowered, as RFC 9000
/// §7.4.1 forbids a server that accepts 0-RTT for version 1 and RFC 9221 §3
/// for DATAGRAM. The client may already have sent within the remembered
/// limits, so the two sides would disagree.
///
/// `Full` is the whole list of parts and `S` the slots of all their
/// parameters; `I` is where the part's are among them, or
/// [`NoParameters`] for a part that defines none, which has nothing to
/// check. The compiler infers it.
///
/// For a part with one or more parameters, [`PartZeroRttCheck`] resolves `I`
/// to the one-element tuple `(FirstParameterPosition::Index,)`, where
/// [`FirstParameterPosition`](crate::part::FirstParameterPosition) locates the
/// part's first parameter slot in `Full`. A multi-parameter extension can
/// implement `AcceptedZeroRttParametersPart<Full, S, (FirstIndex,)>` and use
/// [`TransportParameterPosition`](crate::part::TransportParameterPosition) on
/// `Full` to look up its remaining parameter slots.
pub trait AcceptedZeroRttParametersPart<Full, S, I>: ConnectionErrorPart<Full> {
    /// Check `received`, the server's slots of this handshake, against
    /// `remembered`, those of the ticket.
    ///
    /// # Errors
    ///
    /// The part's error for a parameter the server lowered.
    fn check_accepted(remembered: &S, received: &S) -> Result<(), Self::ConnectionError>;
}

/// A part that defines no parameters has nothing to check.
impl<P, Full, S> AcceptedZeroRttParametersPart<Full, S, NoParameters> for P
where
    P: ParametersPart<TransportParameterSpace, Parameters = List0> + ConnectionErrorPart<Full>,
{
    fn check_accepted(_: &S, _: &S) -> Result<(), P::ConnectionError> {
        Ok(())
    }
}

/// The checks of a list of parts in the composition of the whole list
/// `Full` ([`AcceptedZeroRttParametersPart`]), in the order of the parts;
/// the first part that fails gives the error, at its position. `Is` holds
/// the place of each part's; the compiler infers it.
pub trait AcceptedZeroRttParametersIn<Full, S, Is>: ConnectionErrorsIn<Full> {
    /// Check `received` against `remembered`, part by part.
    ///
    /// # Errors
    ///
    /// The error of the first part whose check fails.
    fn check_accepted(
        remembered: &S,
        received: &S,
    ) -> Result<(), <Self as ConnectionErrorsIn<Full>>::ConnectionErrors>;
}

/// The checks of a composition's list of parts, on a client whose 0-RTT
/// the server accepted ([`AcceptedZeroRttParametersIn`] of the list
/// itself, on the slots of all its parameters).
pub trait AcceptedZeroRttParameters<Is>:
    ConnectionErrorsOf + ParametersOf<TransportParameterSpace>
{
    /// Check `received`, the server's slots of this handshake, against
    /// `remembered`, those of the ticket.
    ///
    /// # Errors
    ///
    /// The error of the first part whose check fails.
    fn check_accepted(
        remembered: &TransportParameterSlots<Self>,
        received: &TransportParameterSlots<Self>,
    ) -> Result<(), ConnectionErrorOf<Self>>;
}

impl<L, Is> AcceptedZeroRttParameters<Is> for L
where
    L: AcceptedZeroRttParametersIn<L, TransportParameterSlots<L>, Is>
        + StreamResetsOf
        + ParametersOf<TransportParameterSpace>,
{
    fn check_accepted(
        remembered: &TransportParameterSlots<L>,
        received: &TransportParameterSlots<L>,
    ) -> Result<(), ConnectionErrorOf<L>> {
        <L as AcceptedZeroRttParametersIn<L, TransportParameterSlots<L>, Is>>::check_accepted(
            remembered, received,
        )
        .map_err(PartsError)
    }
}

/// Maps a protocol part's parameter list to its accepted-0-RTT witness in `Parts`.
///
/// Gives [`NoParameters`] when `Part` defines `List0` parameters, and
/// `(<Parts as FirstParameterPosition<Part>>::Index,)` otherwise so
/// multi-parameter extensions can also resolve further slots with
/// [`TransportParameterPosition`](crate::part::TransportParameterPosition).
#[doc(hidden)]
pub trait PartZeroRttCheck<Parts> {
    type Check: 'static;
}

impl<Parts, Part, Params> PartZeroRttCheck<Parts> for Part
where
    Part: ParametersPart<TransportParameterSpace, Parameters = Params>,
    Params: ParameterCheckWitness<Parts, Part>,
{
    type Check = Params::Check;
}

/// Selects [`NoParameters`] for empty parameter lists and the part's first parameter index otherwise.
#[doc(hidden)]
pub trait ParameterCheckWitness<Parts, Part> {
    type Check: 'static;
}

impl<Parts, Part> ParameterCheckWitness<Parts, Part> for List0 {
    type Check = NoParameters;
}

macro_rules! parameter_check_witness {
    (empty $list:path) => {};
    (segment $krate:tt::list::$list:ident; $rest:ident $tail:ident; $(($item:ident $slot:ident))+) => {
        impl<Parts, Part, $($item,)+ $rest: FullList> ParameterCheckWitness<Parts, Part>
            for $krate::list::$list<$($item,)+ $rest>
        where
            Parts: crate::part::FirstParameterPosition<Part>,
            <Parts as crate::part::FirstParameterPosition<Part>>::Index: 'static,
        {
            type Check = (<Parts as crate::part::FirstParameterPosition<Part>>::Index,);
        }
    };
}

for_list_shapes!(parameter_check_witness);

/// How the peer's transport parameters, once read, fail the checks of
/// version 1 on the connection IDs: each closes the connection with
/// TRANSPORT_PARAMETER_ERROR (RFC 9000 §7.3, §18.2).
///
/// Failures of reading them are not here: one of the encoding, or of the
/// value of a parameter of version 1, is
/// a failure to read the transport parameters, and one of the value of a
/// parameter of another part is that part's error
/// ([`TransportParameterValueErrorPart`](crate::error::TransportParameterValueErrorPart)).
#[derive(Debug, Snafu)]
#[snafu(visibility(pub(crate)))]
pub enum PeerTransportParametersError {
    /// The peer sent no `initial_source_connection_id`.
    #[snafu(display("initial_source_connection_id absent"))]
    InitialSourceConnectionIdAbsent,
    /// The peer's `initial_source_connection_id` is not the Source
    /// Connection ID of the first Initial packet that opened from it.
    #[snafu(display("initial_source_connection_id {received:?} is not the peer's"))]
    InitialSourceConnectionIdMismatch {
        /// The connection ID it states.
        received: ConnectionId,
    },
    /// The server sent no `original_destination_connection_id`.
    #[snafu(display("original_destination_connection_id absent"))]
    OriginalDestinationConnectionIdAbsent,
    /// The server's `original_destination_connection_id` is not the
    /// Destination Connection ID of the client's first Initial packet.
    #[snafu(display("original_destination_connection_id {received:?} is not the client's"))]
    OriginalDestinationConnectionIdMismatch {
        /// The connection ID it states.
        received: ConnectionId,
    },
    /// The server sent a `retry_source_connection_id`, though the client
    /// received no Retry.
    #[snafu(display("retry_source_connection_id {received:?} without a Retry"))]
    RetrySourceConnectionIdWithoutRetry {
        /// The connection ID it states.
        received: ConnectionId,
    },
    /// The client received a Retry, and the server sent no
    /// `retry_source_connection_id`.
    #[snafu(display("retry_source_connection_id absent after a Retry"))]
    RetrySourceConnectionIdAbsent,
    /// The server's `retry_source_connection_id` is not the Source
    /// Connection ID of the Retry the client received.
    #[snafu(display("retry_source_connection_id {received:?} is not the Retry's"))]
    RetrySourceConnectionIdMismatch {
        /// The connection ID it states.
        received: ConnectionId,
    },
    /// The server chose a zero-length connection ID and still sent a
    /// `preferred_address` (RFC 9000 §18.2).
    #[snafu(display("preferred_address with a zero-length initial_source_connection_id"))]
    PreferredAddressWithZeroLengthSourceConnectionId,
}

impl PeerTransportParametersError {
    /// The QUIC transport error code for this violation.
    pub const fn transport_error_code(&self) -> TransportErrorCode {
        TransportErrorCode::TRANSPORT_PARAMETER_ERROR
    }
}

/// Check that the peer's `initial_source_connection_id` among `slots`
/// states `chosen`, the Source Connection ID of the first Initial packet
/// that opened from it; `None` when none opened, which none matches.
pub fn check_initial_source<S, I>(
    slots: &S,
    chosen: Option<ConnectionId>,
) -> Result<(), PeerTransportParametersError>
where
    S: Lookup<Option<InitialSourceConnectionId>, I>,
{
    let received = Lookup::<Option<InitialSourceConnectionId>, I>::get(slots)
        .ok_or(PeerTransportParametersError::InitialSourceConnectionIdAbsent)?
        .get();
    ensure!(
        Some(received) == chosen,
        InitialSourceConnectionIdMismatchSnafu { received }
    );
    Ok(())
}

/// Check, as a client, that the server's `original_destination_connection_id`
/// among `slots` states `original`, the Destination Connection ID of the
/// client's first Initial packet, and that its `retry_source_connection_id`
/// states `retry_source`, the Source Connection ID of the Retry the client
/// received: absent when it received none (RFC 9000 §7.3).
pub fn check_server_destination<S, Io, Ir>(
    slots: &S,
    original: ConnectionId,
    retry_source: Option<ConnectionId>,
) -> Result<(), PeerTransportParametersError>
where
    S: Lookup<Option<OriginalDestinationConnectionId>, Io>
        + Lookup<Option<RetrySourceConnectionId>, Ir>,
{
    let received = Lookup::<Option<OriginalDestinationConnectionId>, Io>::get(slots)
        .ok_or(PeerTransportParametersError::OriginalDestinationConnectionIdAbsent)?
        .get();
    ensure!(
        received == original,
        OriginalDestinationConnectionIdMismatchSnafu { received }
    );
    let stated = Lookup::<Option<RetrySourceConnectionId>, Ir>::get(slots).map(|id| id.get());
    match (retry_source, stated) {
        (None, None) => Ok(()),
        (None, Some(received)) => RetrySourceConnectionIdWithoutRetrySnafu { received }.fail(),
        (Some(_), None) => Err(PeerTransportParametersError::RetrySourceConnectionIdAbsent),
        (Some(retry), Some(received)) => {
            ensure!(
                received == retry,
                RetrySourceConnectionIdMismatchSnafu { received }
            );
            Ok(())
        }
    }
}

/// Check, as a client, that a server whose `initial_source_connection_id`
/// among `slots` is of zero length sent no `preferred_address` (RFC 9000
/// §18.2). An absent `initial_source_connection_id` passes:
/// [`check_initial_source`] rejects it.
pub(crate) fn check_preferred_address<S, Ia, Ip>(
    slots: &S,
) -> Result<(), PeerTransportParametersError>
where
    S: Lookup<Option<InitialSourceConnectionId>, Ia> + Lookup<Option<PreferredAddress>, Ip>,
{
    let chosen = Lookup::<Option<InitialSourceConnectionId>, Ia>::get(slots);
    let preferred = Lookup::<Option<PreferredAddress>, Ip>::get(slots);
    ensure!(
        preferred.is_none() || chosen.is_none_or(|chosen| chosen.get() != ConnectionId::EMPTY),
        PreferredAddressWithZeroLengthSourceConnectionIdSnafu
    );
    Ok(())
}

/// What the tests of each part's settling on resumption share.
///
/// Only for tests: compiled with the feature `test-util`.
#[cfg(any(test, feature = "test-util"))]
pub mod resume_tests {
    use bytes::Bytes;
    use sakuya_wire::parts::List;
    use sakuya_wire_v1::parameters::ParametersPart;
    use sakuya_wire_v1::{
        role::Role,
        transport_parameters::{TransportParameterSpace, codec::write_transport_parameters},
    };

    use super::{
        LocalTransportParameters, OverlaySlots, PartResumedParametersPolicy, PartSlots,
        RememberedParameterLimits, ResumedParametersDecision, ResumedParametersPolicy,
    };
    use nitori_driver::{capability::EachRun, need::EmptyPos};
    use sakuya_wire_v1::parameters::ParametersOf;

    use super::resume_driver::{ResumePartParameters, ResumingParameters};

    /// A policy that picks `0`, and keeps what it was asked with.
    #[derive(Debug, Clone)]
    pub struct Picks<S>(
        /// What it picks.
        pub ResumedParametersDecision,
        /// The remembered and the configured parameters it was asked with.
        pub Option<(S, S)>,
    );

    impl<S: Clone> ResumedParametersPolicy<S> for Picks<S> {
        fn decide(
            &mut self,
            remembered: &S,
            configured: &S,
            _: Option<&kasen_handshake::extension::alpn::ProtocolName<Bytes>>,
        ) -> ResumedParametersDecision {
            self.1 = Some((remembered.clone(), configured.clone()));
            self.0
        }
    }

    /// The parameters `slots` of the part `P` alone, as a server sent them.
    pub fn encoded<P>(slots: PartSlots<P>) -> Bytes
    where
        P: ParametersPart<TransportParameterSpace>,
        List![P]: sakuya_wire_v1::parameters::ParametersOf<
                TransportParameterSpace,
                Parameters = <P as ParametersPart<TransportParameterSpace>>::Parameters,
            >,
    {
        let mut parameters =
            sakuya_wire_v1::transport_parameters::TransportParameters::<Bytes, List![P]>::new();
        parameters.known = slots;
        let mut encoded = Vec::new();
        write_transport_parameters(&mut encoded, parameters, Role::Server)
            .expect("valid parameters");
        Bytes::from(encoded)
    }

    /// What the part `P`, configured with `configured` and picking
    /// `decision`, settles on against `remembered`: whether it accepts,
    /// what it is to send, and what its policy was asked with.
    #[allow(clippy::type_complexity)] // the outcome of a settling
    pub fn resume<P>(
        configured: PartSlots<P>,
        decision: ResumedParametersDecision,
        remembered: &Bytes,
    ) -> (bool, PartSlots<P>, Option<(PartSlots<P>, PartSlots<P>)>)
    where
        P: RememberedParameterLimits + 'static,
        List![P]: ParametersOf<TransportParameterSpace, Parameters = P::Parameters>,
        PartSlots<P>: Clone + OverlaySlots + 'static,
    {
        let mut local = LocalTransportParameters::Configured(configured);
        let mut policy = PartResumedParametersPolicy::new(Picks(decision, None));
        let mut resuming = ResumingParameters::new(remembered, None);
        ResumePartParameters::<P, Picks<PartSlots<P>>>::each_run::<EmptyPos>(
            nitori_hetero::list::list![
                &mut local,
                nitori_driver::need::SingleView::new(&mut policy)
            ],
            &mut resuming,
        );
        let accepted = resuming.accepted();
        let settled = local.configured().expect("still configured").clone();
        (accepted, settled, policy.policy().1.clone())
    }
}

#[cfg(test)]
mod tests {
    use core::marker::PhantomData;

    use bytes::{Buf, BufMut};
    use sakuya_var_int::VarInt;
    use sakuya_wire::parts::{Alternative, In, Next, Sum, Sum2, list};
    use sakuya_wire_v1::parameters::{
        KeyedParameter, ParametersPart, TrailingBytesError, ValueSource, codec::ReadParametersError,
    };
    use sakuya_wire_v1::{
        connection_id::{NonEmptyCid, StatelessResetToken},
        role::Role,
        transport_error::TransportErrorCode,
        transport_parameters::{
            RememberedForZeroRtt, SentBy, TransportParameterAttributes, TransportParameterSpace,
            TransportParameters,
            codec::{ReadTransportParametersError, read_transport_parameters},
            integer::AckDelayExponent,
            preferred_address::PreferredAddressFamilies,
        },
    };

    use crate::protocol::{Empty, Protocol, ProtocolStep};

    use super::*;
    use crate::{
        error::{
            ConnectionErrorPart, TransportParameterValueErrorPart, TransportParameterValueErrorsOf,
        },
        part::TransportParameterPosition,
        v1::{
            Part,
            advancing::parameters::read_transport_parameters_error,
            close::TransportClose,
            error::{ConnectionError, V1ConnectionErrorOf},
        },
    };

    fn id(byte: u8) -> ConnectionId {
        ConnectionId::new(&[byte; 8]).unwrap()
    }

    /// The ID of the parameter of the extension of the tests.
    const EXTENSION_ID: u32 = 0x2a;

    /// The parameter of the extension of the tests: its value is empty.
    #[derive(Debug, Clone, PartialEq)]
    struct Flag;

    impl KeyedParameter for Flag {
        type Space = TransportParameterSpace;
        type ValueError = TrailingBytesError;

        const ID: VarInt = VarInt::from_u32(EXTENSION_ID);
        const ATTRIBUTES: TransportParameterAttributes = TransportParameterAttributes {
            sent_by: SentBy::Either,
            remembered_for_zero_rtt: RememberedForZeroRtt::Prohibited,
        };

        fn read_value<D: Buf>(_: &mut ValueSource<D>) -> Result<Self, TrailingBytesError> {
            Ok(Self)
        }

        fn value_len(&self) -> usize {
            0
        }

        fn write_value<B: BufMut>(&self, _: &mut B) {}
    }

    /// An extension with a transport parameter of its own.
    #[derive(nitori_driver::id::Numbered)]
    struct Extension;

    /// The extension's error: the value of its parameter broke the rule of
    /// its type.
    #[derive(Debug)]
    struct ExtensionValueError {
        id: VarInt,
        #[expect(dead_code, reason = "the tests match the ID only")]
        source: PartsError<Sum![TrailingBytesError]>,
    }

    impl<L> ConnectionErrorPart<L> for Extension {
        type ConnectionError = ExtensionValueError;
    }

    impl<Prev: Protocol> ProtocolStep<Prev> for Extension {
        type Output = Prev;
    }

    impl ParametersPart<TransportParameterSpace> for Extension {
        type Parameters = List![Flag];
    }

    impl<L> TransportParameterValueErrorPart<Sum![TrailingBytesError], L> for Extension {
        fn value_error(
            id: VarInt,
            source: PartsError<Sum![TrailingBytesError]>,
        ) -> ExtensionValueError {
            ExtensionValueError { id, source }
        }
    }

    /// The connection's error for `encoding`, sent by a server, read for
    /// the parts `L`.
    fn read_error<L, Iv>(encoding: &[u8]) -> ConnectionErrorOf<L>
    where
        L: TransportParameterValueErrorsOf,
        L::ConnectionErrors: Alternative<V1ConnectionErrorOf<L>, Iv>,
    {
        let mut source = encoding;
        match read_transport_parameters(&mut source, Role::Server, PhantomData::<L>) {
            Ok(_) => panic!("the transport parameters were read"),
            Err(error) => read_transport_parameters_error::<L, Iv>(error),
        }
    }

    /// The read failure in version 1's error, which closes with
    /// TRANSPORT_PARAMETER_ERROR.
    fn v1_read_failure<S>(error: PartsError<S>) -> ReadTransportParametersError
    where
        S: Alternative<ConnectionError, In<0>>,
    {
        let Some(error) = sakuya_wire::parts::take(error.0) else {
            panic!("version 1's error is not at the head");
        };
        assert_eq!(error.code(), TransportErrorCode::TRANSPORT_PARAMETER_ERROR);
        match error {
            ConnectionError::ReadTransportParameters { source } => source,
            other => panic!("not a read failure: {other:?}"),
        }
    }

    type V1Alone = List![Part];
    type WithExtension = List![Part, Extension];

    #[test]
    fn local_parameters_are_settled_when_sent() {
        let mut local = LocalTransportParameters::<Extension>::Configured(list![None]);
        assert_eq!(local.sent(), None);
        drop(local.send_with(|_| list![Some(Flag)]));
        assert_eq!(
            (local.sent(), local.configured()),
            (Some(&list![Some(Flag)]), None)
        );
    }

    #[test]
    fn a_read_failure_of_version_1_alone_is_its_error() {
        // max_idle_timeout twice
        let error = read_error::<V1Alone, _>(&[0x01, 0x01, 0x05, 0x01, 0x01, 0x05]);
        assert!(matches!(
            v1_read_failure(error),
            ReadParametersError::Duplicate { source } if source.id() == VarInt::from_u32(0x01)
        ));
        // a Length of 4 with one byte after it
        let error = read_error::<V1Alone, _>(&[0x01, 0x04, 0x05]);
        let failure = v1_read_failure(error);
        assert!(matches!(failure, ReadParametersError::Value { .. }));
        assert!(failure.is_incomplete());
        // ack_delay_exponent 21
        let error = read_error::<V1Alone, _>(&[0x0a, 0x01, 0x15]);
        let failure = v1_read_failure(error);
        assert!(failure.value_error::<AckDelayExponent>().is_some());
    }

    #[test]
    fn the_value_of_another_parts_parameter_is_that_parts_error() {
        let error = read_error::<WithExtension, _>(&[EXTENSION_ID as u8, 0x01, 0x00]);
        assert!(matches!(
            error,
            PartsError(Sum2::V1(ExtensionValueError { id, .. }))
                if id == VarInt::from_u32(EXTENSION_ID)
        ));
        // the value of a parameter of version 1 stays version 1's
        let error = read_error::<WithExtension, _>(&[0x0a, 0x01, 0x15]);
        assert!(
            v1_read_failure(error)
                .value_error::<AckDelayExponent>()
                .is_some()
        );
        // the extension's parameter twice is a failure of the encoding
        let error =
            read_error::<WithExtension, _>(&[EXTENSION_ID as u8, 0x00, EXTENSION_ID as u8, 0x00]);
        assert!(matches!(
            v1_read_failure(error),
            ReadParametersError::Duplicate { source }
                if source.id() == VarInt::from_u32(EXTENSION_ID)
        ));
    }

    #[test]
    fn the_initial_source_connection_id_states_the_peers() {
        // The sixteenth v1 slot can move within a segment as parts are added.
        fn position<P, I>()
        where
            P: ParametersOf<TransportParameterSpace>
                + TransportParameterPosition<Part, InitialSourceConnectionId, Index = I>,
            TransportParameterSlots<P>: Lookup<Option<InitialSourceConnectionId>, I>,
        {
        }
        position::<V1Alone, Next<Next<In<5>>>>();
        position::<WithExtension, Next<Next<In<4>>>>();
        position::<List![Extension, Part], Next<Next<In<5>>>>();

        let mut parameters = TransportParameters::<&[u8]>::new();
        assert!(matches!(
            check_initial_source::<_, _>(&parameters.known, Some(id(1))),
            Err(PeerTransportParametersError::InitialSourceConnectionIdAbsent)
        ));
        parameters.set(InitialSourceConnectionId::new(id(2)));
        assert!(matches!(
            check_initial_source::<_, _>(&parameters.known, Some(id(1))),
            Err(PeerTransportParametersError::InitialSourceConnectionIdMismatch { received })
                if received == id(2)
        ));
        assert!(matches!(
            check_initial_source::<_, _>(&parameters.known, None),
            Err(PeerTransportParametersError::InitialSourceConnectionIdMismatch { .. })
        ));
        assert!(check_initial_source::<_, _>(&parameters.known, Some(id(2))).is_ok());
    }

    #[test]
    fn a_server_with_a_zero_length_connection_id_has_no_preferred_address() {
        let preferred = PreferredAddress {
            addresses: PreferredAddressFamilies::Ipv4("192.0.2.1:4433".parse().unwrap()),
            connection_id: NonEmptyCid::new(id(3)).unwrap(),
            stateless_reset_token: StatelessResetToken::new([4; 16]),
        };
        let mut parameters = TransportParameters::<&[u8]>::new();
        parameters.set(InitialSourceConnectionId::new(ConnectionId::EMPTY));
        assert!(check_preferred_address::<_, _, _>(&parameters.known).is_ok());
        parameters.set(preferred);
        let error = check_preferred_address::<_, _, _>(&parameters.known).unwrap_err();
        assert!(matches!(
            error,
            PeerTransportParametersError::PreferredAddressWithZeroLengthSourceConnectionId
        ));
        assert_eq!(
            error.transport_error_code(),
            TransportErrorCode::TRANSPORT_PARAMETER_ERROR
        );
        parameters.set(InitialSourceConnectionId::new(id(2)));
        assert!(check_preferred_address::<_, _, _>(&parameters.known).is_ok());
    }

    #[test]
    fn a_server_states_the_clients_first_destination_and_no_retry() {
        let mut parameters = TransportParameters::<&[u8]>::new();
        assert!(matches!(
            check_server_destination::<_, _, _>(&parameters.known, id(1), None),
            Err(PeerTransportParametersError::OriginalDestinationConnectionIdAbsent)
        ));
        parameters.set(OriginalDestinationConnectionId::new(id(2)));
        assert!(matches!(
            check_server_destination::<_, _, _>(&parameters.known, id(1), None),
            Err(PeerTransportParametersError::OriginalDestinationConnectionIdMismatch { received })
                if received == id(2)
        ));
        assert!(check_server_destination::<_, _, _>(&parameters.known, id(2), None).is_ok());
        parameters.set(RetrySourceConnectionId::new(id(3)));
        assert!(matches!(
            check_server_destination::<_, _, _>(&parameters.known, id(2), None),
            Err(PeerTransportParametersError::RetrySourceConnectionIdWithoutRetry { received })
                if received == id(3)
        ));
    }

    #[test]
    fn after_a_retry_a_server_states_the_retrys_source() {
        let mut parameters = TransportParameters::<&[u8]>::new();
        parameters.set(OriginalDestinationConnectionId::new(id(2)));
        assert!(matches!(
            check_server_destination::<_, _, _>(&parameters.known, id(2), Some(id(3))),
            Err(PeerTransportParametersError::RetrySourceConnectionIdAbsent)
        ));
        parameters.set(RetrySourceConnectionId::new(id(4)));
        assert!(matches!(
            check_server_destination::<_, _, _>(&parameters.known, id(2), Some(id(3))),
            Err(PeerTransportParametersError::RetrySourceConnectionIdMismatch { received })
                if received == id(4)
        ));
        assert!(check_server_destination::<_, _, _>(&parameters.known, id(2), Some(id(4))).is_ok());
    }

    mod resumption {
        use bytes::Bytes;
        use sakuya_var_int::VarInt;
        use sakuya_wire_v1::{
            stream_count::StreamCount,
            transport_parameters::{
                TransportParameters,
                integer::{
                    ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
                    InitialMaxStreamDataBidiRemote, InitialMaxStreamDataUni, InitialMaxStreamsBidi,
                    InitialMaxStreamsUni, MaxAckDelay, MaxIdleTimeout,
                },
            },
        };

        use sakuya_wire::parts::List;
        use sakuya_wire_v1::transport_error::TransportErrorCode;

        use super::super::{
            AcceptedZeroRttParameters, LoweredLimit, ResumedParametersDecision,
            TransportParameterSlots, ZeroRttLimit, ZeroRttLimitSlots, resume_tests::*,
            v1_limits_kept,
        };
        use crate::v1::{Part, close::TransportClose, error::ConnectionError};

        /// Version 1's parameters with each of the seven limits 0-RTT
        /// relies on at `value`, 2 more for `active_connection_id_limit`.
        fn limits(value: u32) -> TransportParameters<Bytes> {
            let mut parameters = TransportParameters::<Bytes>::new();
            parameters.set(ActiveConnectionIdLimit::new(VarInt::from_u32(value + 2)).unwrap());
            parameters.set(InitialMaxData::new(VarInt::from_u32(value)));
            parameters.set(InitialMaxStreamDataBidiLocal::new(VarInt::from_u32(value)));
            parameters.set(InitialMaxStreamDataBidiRemote::new(VarInt::from_u32(value)));
            parameters.set(InitialMaxStreamDataUni::new(VarInt::from_u32(value)));
            parameters.set(InitialMaxStreamsBidi::new(
                StreamCount::new(u64::from(value)).unwrap(),
            ));
            parameters.set(InitialMaxStreamsUni::new(
                StreamCount::new(u64::from(value)).unwrap(),
            ));
            parameters
        }

        /// Each of the seven, lowered by one below `limits(10)`.
        fn each_lowered() -> Vec<TransportParameterSlots> {
            let lowered: [fn(&mut TransportParameters<Bytes>); 7] = [
                |p| {
                    p.set(ActiveConnectionIdLimit::new(VarInt::from_u32(11)).unwrap());
                },
                |p| {
                    p.set(InitialMaxData::new(VarInt::from_u32(9)));
                },
                |p| {
                    p.set(InitialMaxStreamDataBidiLocal::new(VarInt::from_u32(9)));
                },
                |p| {
                    p.set(InitialMaxStreamDataBidiRemote::new(VarInt::from_u32(9)));
                },
                |p| {
                    p.set(InitialMaxStreamDataUni::new(VarInt::from_u32(9)));
                },
                |p| {
                    p.set(InitialMaxStreamsBidi::new(StreamCount::new(9).unwrap()));
                },
                |p| {
                    p.set(InitialMaxStreamsUni::new(StreamCount::new(9).unwrap()));
                },
            ];
            lowered
                .into_iter()
                .map(|lower| {
                    let mut parameters = limits(10);
                    lower(&mut parameters);
                    parameters.known
                })
                .collect()
        }

        #[test]
        fn configured_values_that_lower_a_limit_reject_0_rtt() {
            let remembered = encoded::<Part>(limits(10).known);
            for configured in each_lowered() {
                let (accepted, settled, _) = resume::<Part>(
                    configured,
                    ResumedParametersDecision::UseConfigured,
                    &remembered,
                );
                assert!(!accepted);
                // the configured values are sent all the same
                assert_eq!(settled, configured);
            }
        }

        #[test]
        fn configured_values_that_lower_no_limit_accept_0_rtt() {
            let remembered = encoded::<Part>(limits(10).known);
            for configured in [limits(10).known, limits(20).known] {
                let (accepted, settled, _) = resume::<Part>(
                    configured,
                    ResumedParametersDecision::UseConfigured,
                    &remembered,
                );
                assert!(accepted);
                assert_eq!(settled, configured);
            }
        }

        /// The seven limits as `each_lowered` lowers them, in its order,
        /// with the values of `limits(10)` and the lowered ones.
        const LOWERED: [(ZeroRttLimit, u32, u32); 7] = [
            (ZeroRttLimit::ActiveConnectionIdLimit, 12, 11),
            (ZeroRttLimit::InitialMaxData, 10, 9),
            (ZeroRttLimit::InitialMaxStreamDataBidiLocal, 10, 9),
            (ZeroRttLimit::InitialMaxStreamDataBidiRemote, 10, 9),
            (ZeroRttLimit::InitialMaxStreamDataUni, 10, 9),
            (ZeroRttLimit::InitialMaxStreamsBidi, 10, 9),
            (ZeroRttLimit::InitialMaxStreamsUni, 10, 9),
        ];

        fn lowered(limit: ZeroRttLimit, remembered: u32, sent: u32) -> LoweredLimit<ZeroRttLimit> {
            LoweredLimit {
                limit,
                remembered: VarInt::from_u32(remembered),
                sent: VarInt::from_u32(sent),
            }
        }

        #[test]
        fn each_lowered_limit_is_named_with_both_values() {
            let remembered = limits(10).known;
            for (sent, (limit, was, now)) in each_lowered().iter().zip(LOWERED) {
                assert_eq!(
                    ZeroRttLimitSlots::lowered_limit(&remembered, sent),
                    Some(lowered(limit, was, now))
                );
            }
            for sent in [limits(10).known, limits(20).known] {
                assert_eq!(ZeroRttLimitSlots::lowered_limit(&remembered, &sent), None);
            }
            // two lowered: the first of the seven is named
            let mut sent = limits(10);
            sent.set(InitialMaxStreamsUni::new(StreamCount::new(3).unwrap()));
            sent.set(InitialMaxData::new(VarInt::from_u32(4)));
            assert_eq!(
                ZeroRttLimitSlots::lowered_limit(&remembered, &sent.known),
                Some(lowered(ZeroRttLimit::InitialMaxData, 10, 4))
            );
        }

        #[test]
        fn an_absent_limit_is_lowered_to_its_default() {
            let none = TransportParameters::<Bytes>::new().known;
            assert_eq!(ZeroRttLimitSlots::lowered_limit(&none, &none), None);
            // active_connection_id_limit defaults to 2
            let mut three = TransportParameters::<Bytes>::new();
            three.set(ActiveConnectionIdLimit::new(VarInt::from_u32(3)).unwrap());
            assert_eq!(
                ZeroRttLimitSlots::lowered_limit(&three.known, &none),
                Some(lowered(ZeroRttLimit::ActiveConnectionIdLimit, 3, 2))
            );
            let mut two = TransportParameters::<Bytes>::new();
            two.set(ActiveConnectionIdLimit::new(VarInt::from_u32(2)).unwrap());
            assert_eq!(ZeroRttLimitSlots::lowered_limit(&two.known, &none), None);
            // the others default to 0
            let mut one = TransportParameters::<Bytes>::new();
            one.set(InitialMaxStreamDataUni::new(VarInt::from_u32(1)));
            assert_eq!(
                ZeroRttLimitSlots::lowered_limit(&one.known, &none),
                Some(lowered(ZeroRttLimit::InitialMaxStreamDataUni, 1, 0))
            );
            assert_eq!(ZeroRttLimitSlots::lowered_limit(&none, &one.known), None);
        }

        #[test]
        fn a_lowered_limit_fails_version_1s_check_of_accepted_0_rtt() {
            let remembered = limits(10).known;
            for (received, (limit, was, now)) in each_lowered().iter().zip(LOWERED) {
                let error = <List![Part] as AcceptedZeroRttParameters<_>>::check_accepted(
                    &remembered,
                    received,
                )
                .expect_err("a limit is lowered");
                // version 1 alone: its error is the only one
                let error = error.0.extract();
                assert_eq!(error.code(), TransportErrorCode::PROTOCOL_VIOLATION);
                assert!(matches!(
                    error,
                    ConnectionError::ZeroRttLimitLowered { lowered: found }
                        if found == lowered(limit, was, now)
                ));
            }
            for received in [limits(10).known, limits(20).known] {
                assert!(
                    <List![Part] as AcceptedZeroRttParameters<_>>::check_accepted(
                        &remembered,
                        &received,
                    )
                    .is_ok()
                );
            }
        }

        #[test]
        fn absent_limits_are_their_defaults() {
            let none = TransportParameters::<Bytes>::new().known;
            // nothing remembered: 2 and 0, which nothing lowers
            assert!(v1_limits_kept(&none, &none));
            let mut two = TransportParameters::<Bytes>::new();
            two.set(ActiveConnectionIdLimit::new(VarInt::from_u32(2)).unwrap());
            two.set(InitialMaxData::new(VarInt::from_u32(0)));
            assert!(v1_limits_kept(&two.known, &none));
            assert!(v1_limits_kept(&none, &two.known));
            // a remembered limit above the default is lowered by its absence
            assert!(!v1_limits_kept(&limits(10).known, &none));
        }

        #[test]
        fn the_remembered_values_are_sent_over_those_configured() {
            let mut remembered = limits(10);
            // not remembered for 0-RTT: dropped when the ticket is read
            remembered.set(MaxAckDelay::new(VarInt::from_u32(40)).unwrap());
            let mut configured = limits(5);
            configured.set(MaxIdleTimeout::new(VarInt::from_u32(30_000)));
            configured.set(MaxAckDelay::new(VarInt::from_u32(20)).unwrap());
            let (accepted, settled, asked) = resume::<Part>(
                configured.known,
                ResumedParametersDecision::UseRemembered,
                &encoded::<Part>(remembered.known),
            );
            assert!(accepted);
            let mut expected = limits(10);
            expected.set(MaxIdleTimeout::new(VarInt::from_u32(30_000)));
            expected.set(MaxAckDelay::new(VarInt::from_u32(20)).unwrap());
            assert_eq!(settled, expected.known);
            // the policy saw the remembered values 0-RTT keeps, and those
            // configured
            let (seen_remembered, seen_configured) = asked.expect("asked");
            assert_eq!(seen_remembered, limits(10).known);
            assert_eq!(seen_configured, configured.known);
        }

        #[test]
        fn a_policy_that_rejects_sends_the_configured_values() {
            let configured = limits(20).known;
            let (accepted, settled, _) = resume::<Part>(
                configured,
                ResumedParametersDecision::Reject,
                &encoded::<Part>(limits(10).known),
            );
            assert!(!accepted);
            assert_eq!(settled, configured);
        }

        #[test]
        fn remembered_parameters_that_do_not_read_reject_0_rtt() {
            let configured = limits(20).known;
            // max_idle_timeout twice
            let broken = Bytes::from_static(&[0x01, 0x01, 0x05, 0x01, 0x01, 0x05]);
            for decision in [
                ResumedParametersDecision::UseConfigured,
                ResumedParametersDecision::UseRemembered,
            ] {
                let (accepted, settled, asked) = resume::<Part>(configured, decision, &broken);
                assert!(!accepted);
                assert_eq!(settled, configured);
                assert!(asked.is_none(), "the policy is not asked");
            }
        }

        #[test]
        fn the_parameters_of_other_parts_are_ignored() {
            let mut encoding = encoded::<Part>(limits(10).known).to_vec();
            // a parameter no type of version 1 claims
            encoding.extend_from_slice(&[0x2a, 0x00]);
            let (accepted, _, asked) = resume::<Part>(
                limits(10).known,
                ResumedParametersDecision::UseConfigured,
                &Bytes::from(encoding),
            );
            assert!(accepted);
            assert_eq!(asked.expect("asked").0, limits(10).known);
        }
    }

    #[test]
    fn part_zero_rtt_check_handles_empty_and_multi_parameter_parts() {
        use core::any::TypeId;

        use super::{
            AcceptedZeroRttParameters, AcceptedZeroRttParametersPart, NoParameters,
            PartZeroRttCheck,
        };
        use crate::part::{FirstParameterPosition, TransportParameterPosition};

        const SECOND_EXTENSION_ID: u32 = 0x2b;

        #[derive(Debug, Clone, PartialEq)]
        struct SecondFlag;

        impl KeyedParameter for SecondFlag {
            type Space = TransportParameterSpace;
            type ValueError = TrailingBytesError;

            const ID: VarInt = VarInt::from_u32(SECOND_EXTENSION_ID);
            const ATTRIBUTES: TransportParameterAttributes = TransportParameterAttributes {
                sent_by: SentBy::Either,
                remembered_for_zero_rtt: RememberedForZeroRtt::Prohibited,
            };

            fn read_value<D: Buf>(_: &mut ValueSource<D>) -> Result<Self, TrailingBytesError> {
                Ok(Self)
            }

            fn value_len(&self) -> usize {
                0
            }

            fn write_value<B: BufMut>(&self, _: &mut B) {}
        }

        #[derive(nitori_driver::id::Numbered)]
        struct EmptyParamPart;

        struct EmptyParamProtocol;

        impl Protocol for EmptyParamProtocol {
            type Version = crate::v1::V1VersionSpec;
            type StreamResets = sakuya_stream_sets::resets::Rfc9000StreamResets;
            type LogicalPath = crate::share::SingleLogicalPath;
            type OneRttProtection = crate::v1::keys::SingleSpaceOneRttSpec;
            type ApplicationAck = crate::v1::send::Rfc9000ApplicationAck;
            type ConnectionIdFrames = crate::connection_id::Rfc9000ConnectionIdFrames;
            type QuicBit = crate::protocol::FixedQuicBit;
        }

        impl ProtocolStep<Empty> for EmptyParamPart {
            type Output = EmptyParamProtocol;
        }

        impl<L> ConnectionErrorPart<L> for EmptyParamPart {
            type ConnectionError = !;
        }

        impl ParametersPart<TransportParameterSpace> for EmptyParamPart {
            type Parameters = List0;
        }

        #[derive(nitori_driver::id::Numbered)]
        struct MultiParamPart;

        #[derive(Debug, PartialEq, Eq)]
        enum MultiParamError {
            LoweredFirst,
            LoweredSecond,
        }

        impl<L> ConnectionErrorPart<L> for MultiParamPart {
            type ConnectionError = MultiParamError;
        }

        impl<Prev: Protocol> ProtocolStep<Prev> for MultiParamPart {
            type Output = Prev;
        }

        impl ParametersPart<TransportParameterSpace> for MultiParamPart {
            type Parameters = List![Flag, SecondFlag];
        }

        impl sakuya_wire_v1::parameters::ParameterOffset<TransportParameterSpace, Flag> for MultiParamPart {
            type Offset = List0;
            type LocalIndex = In<0>;
        }

        impl sakuya_wire_v1::parameters::ParameterOffset<TransportParameterSpace, SecondFlag>
            for MultiParamPart
        {
            type Offset = List![()];
            type LocalIndex = In<1>;
        }

        impl<Full, I1, I2> AcceptedZeroRttParametersPart<Full, TransportParameterSlots<Full>, (I1,)>
            for MultiParamPart
        where
            Full: ParametersOf<TransportParameterSpace>
                + TransportParameterPosition<Self, Flag, Index = I1>
                + TransportParameterPosition<Self, SecondFlag, Index = I2>,
            TransportParameterSlots<Full>:
                Lookup<Option<Flag>, I1> + Lookup<Option<SecondFlag>, I2>,
        {
            fn check_accepted(
                remembered: &TransportParameterSlots<Full>,
                received: &TransportParameterSlots<Full>,
            ) -> Result<(), Self::ConnectionError> {
                if Lookup::<Option<Flag>, I1>::get(remembered).is_some()
                    && Lookup::<Option<Flag>, I1>::get(received).is_none()
                {
                    return Err(MultiParamError::LoweredFirst);
                }
                if Lookup::<Option<SecondFlag>, I2>::get(remembered).is_some()
                    && Lookup::<Option<SecondFlag>, I2>::get(received).is_none()
                {
                    return Err(MultiParamError::LoweredSecond);
                }
                Ok(())
            }
        }

        type Parts = List![EmptyParamPart, MultiParamPart];
        assert_eq!(
            TypeId::of::<<EmptyParamPart as PartZeroRttCheck<Parts>>::Check>(),
            TypeId::of::<NoParameters>()
        );
        assert_eq!(
            TypeId::of::<<MultiParamPart as PartZeroRttCheck<Parts>>::Check>(),
            TypeId::of::<(<Parts as FirstParameterPosition<MultiParamPart>>::Index,)>()
        );

        type Checks = List![
            <EmptyParamPart as PartZeroRttCheck<Parts>>::Check,
            <MultiParamPart as PartZeroRttCheck<Parts>>::Check,
        ];
        let both = list![Some(Flag), Some(SecondFlag)];
        let missing_second = list![Some(Flag), None];
        let missing_first = list![None, Some(SecondFlag)];

        assert!(<Parts as AcceptedZeroRttParameters<Checks>>::check_accepted(&both, &both).is_ok());
        assert!(matches!(
            <Parts as AcceptedZeroRttParameters<Checks>>::check_accepted(&both, &missing_first),
            Err(PartsError(Sum2::V1(MultiParamError::LoweredFirst)))
        ));
        assert!(matches!(
            <Parts as AcceptedZeroRttParameters<Checks>>::check_accepted(&both, &missing_second),
            Err(PartsError(Sum2::V1(MultiParamError::LoweredSecond)))
        ));
    }
}

#[cfg(test)]
#[test]
fn current_parameters_never_read_a_ticket() {
    for old in [true, false] {
        for new in [true, false] {
            let mut parameters = PeerTransportParameters::NotYet;
            assert_eq!(parameters.current(), None);
            let _ = parameters.remember(old);
            assert_eq!(parameters.current(), None);
            assert!(parameters.receive(new).is_none());
            assert_eq!(parameters.slots(), Some(&old));
            assert_eq!(parameters.current(), Some(&new));
            assert!(parameters.settle_received().is_some());
            assert_eq!(parameters.current(), Some(&new));
        }
    }
}
