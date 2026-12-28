//! Checking the Initial of an attempt registered from 0-RTT.

use core::{
    fmt,
    future::poll_fn,
    task::{Poll, ready},
};
use kasen_handshake::clock::Clock as _;
use nitori_sync::SharedState as _;
use sakuya_connection::v1::input::LogicalPathDatagramReceiver as _;
use sakuya_link::Link as _;
use sakuya_wire_v1::header::VersionRecognizer;
use snafu::Snafu;

use super::TakenDatagram;
use crate::{
    address_token::{AddressTokens, UsedNewTokens},
    choices::{
        ConnectionDatagramReceiver, DatagramOf, EndpointChoices, LinkOf, PeerOf, SharedStateOf,
        claim_copied,
    },
    domain::{BindingRegistration, Domain, InputProgress},
    endpoint::{BindingStoppedError, EndpointClosedError},
    stateless_check::{
        AttemptInitial, AttemptPackets, CheckedDatagram, LateInitialOutcome, ReturnedToken,
        StatelessResponse, TokenCheck,
    },
};

/// How many datagrams an attempt registered from 0-RTT takes at most
/// before its Initial, the first one included; later ones of the same
/// attempt are dropped (RFC 9000 §5.2.2 lets a server buffer a limited
/// number of 0-RTT packets). It is the default of
/// [`max_held_inputs`](crate::v1::ConnectionConfig::max_held_inputs), as
/// many as the connection holds until it can open them.
const MAX_DATAGRAMS_BEFORE_INITIAL: usize = 16;

/// Wait for an Initial on the published receiver before the host
/// selects a connection configuration.
///
/// Every datagram queued in the receiver is of this attempt: its deliverer
/// leaves the others out until the attempt starts.
pub(super) struct InitialArrival<'a, E: EndpointChoices, Tk> {
    pub(super) domain: &'a Domain<E>,
    pub(super) receiver: &'a mut ConnectionDatagramReceiver<E>,
    pub(super) binding: BindingRegistration,
    pub(super) recognizer: E::VersionRecognizer,
    pub(super) datagrams: &'a mut Vec<TakenDatagram<E>>,
    pub(super) tokens: &'a Tk,
    pub(super) used_new_tokens: &'a SharedStateOf<E, UsedNewTokens>,
}

impl<E: EndpointChoices, Tk: AddressTokens<PeerOf<E>>> InitialArrival<'_, E, Tk> {
    pub(super) async fn wait(mut self) -> Result<ReturnedToken, InitialInputError<LinkOf<E>>> {
        loop {
            let received = self
                .domain
                .wait_for_input(
                    Some(self.binding.clone()),
                    poll_fn(|cx| {
                        let mut area = self.receiver.lock();
                        ready!(area.poll_ready(cx));
                        // invariant: a ready receive area holds a record
                        let delivery = area.front().expect("a queued datagram is there");
                        let datagram = claim_copied::<E>(delivery);
                        let discarded = area.discard_front();
                        drop(area);
                        // outside the receive area, as every receiver does
                        drop(discarded);
                        Poll::Ready(datagram)
                    }),
                )
                .await;
            let datagram = InitialInputError::<LinkOf<E>>::resolve_wait(received)?;
            match AttemptPackets::read(
                datagram.payload().as_ref(),
                &self.recognizer,
                datagram.arrival().allows_any_first_byte().into(),
            ) {
                Some(AttemptPackets::Initial(initial)) => {
                    if let Some(token) = self.check_initial(datagram, &initial)? {
                        return Ok(token);
                    }
                }
                Some(AttemptPackets::ZeroRtt { .. }) => self.hold_zero_rtt(datagram),
                Some(AttemptPackets::SmallInitial { .. }) | None => {}
            }
        }
    }

    /// Keep more of the client's 0-RTT, before its Initial.
    fn hold_zero_rtt(&mut self, datagram: DatagramOf<E>) {
        if self.datagrams.len() >= MAX_DATAGRAMS_BEFORE_INITIAL {
            return;
        }
        let quota = self.domain.births.accounts().incoming();
        if let Some(charge) = crate::incoming::charge_taken::<E>(quota, datagram.payload().len()) {
            self.datagrams.push(TakenDatagram {
                datagram,
                _charge: charge,
            });
        } else {
            quota.count_refused();
        }
    }

    /// No receive area or token record is borrowed while checking the
    /// peer, issuing a response, or consulting the clock.
    fn check_initial(
        &mut self,
        datagram: DatagramOf<E>,
        initial: &AttemptInitial<<E::VersionRecognizer as VersionRecognizer>::Version>,
    ) -> Result<Option<ReturnedToken>, InitialInputError<LinkOf<E>>> {
        let peer = &datagram.link().id().peer;
        let peer = self.tokens.binds(peer).then_some(peer);
        let now = self.domain.wall_clock.now();
        let check = TokenCheck::<_, _, E::ConnectionIds, _>::new(
            self.tokens,
            &self.domain.crypto,
            &self.domain.connection_ids,
            self.recognizer,
        );
        let CheckedDatagram { outcome, new_token } = check.late_initial_unrecorded(
            datagram.payload().as_ref(),
            initial,
            peer,
            now,
            |valid| self.used_new_tokens.with(|used| used.available(valid, now)),
        );
        match outcome {
            LateInitialOutcome::Admit(mut token) => {
                // Only an admitted datagram is retained in the first flight.
                // A response needs no additional room in that flight.
                let quota = self.domain.births.accounts().incoming();
                let Some(charge) =
                    crate::incoming::charge_taken::<E>(quota, datagram.payload().len())
                else {
                    quota.count_refused();
                    return Ok(None);
                };
                // We have space now. Recheck expiry and competing admissions
                // immediately before storing the datagram, without yielding.
                if let Some(new_token) = new_token {
                    let now = self.domain.wall_clock.now();
                    token = self
                        .used_new_tokens
                        .with(|used| new_token.record(used, now));
                }
                self.datagrams.push(TakenDatagram {
                    datagram,
                    _charge: charge,
                });
                Ok(Some(token))
            }
            LateInitialOutcome::Release(_) => Ok(None),
            LateInitialOutcome::SendInvalidTokenClose(packet) => {
                Err(InitialInputError::InvalidRetryToken {
                    response: StatelessResponse {
                        link: datagram.link().clone(),
                        payload: packet,
                    },
                })
            }
        }
    }
}

/// What interrupted the first Initial or the first flight of an incoming
/// connection on a link of type `L`.
#[derive(Snafu)]
#[snafu(module)]
pub enum InitialInputError<L> {
    /// The endpoint closed while the application was waiting.
    #[snafu(display("the endpoint closed during initial input"))]
    EndpointClosed {
        /// The endpoint's reason.
        source: EndpointClosedError,
    },
    /// The original binding driver stopped and more input is needed.
    #[snafu(display("the binding driver stopped during initial input"))]
    BindingStopped {
        /// Why the original link no longer receives.
        source: BindingStoppedError,
    },
    /// The client returned an invalid Retry token. This Initial was not
    /// admitted. The application can send the response independently of
    /// keeping the registered input to wait for a different Initial.
    #[snafu(display("the Initial returned an invalid Retry token"))]
    InvalidRetryToken {
        /// The INVALID_TOKEN close on the arrival link.
        response: StatelessResponse<L>,
    },
}

impl<L> InitialInputError<L> {
    pub(super) fn resolve_wait<T>(
        wait: Result<InputProgress<T>, EndpointClosedError>,
    ) -> Result<T, Self> {
        match wait {
            Ok(InputProgress::Ready(value)) => Ok(value),
            Ok(InputProgress::BindingStopped) => Err(Self::BindingStopped {
                source: BindingStoppedError,
            }),
            Err(source) => Err(Self::EndpointClosed { source }),
        }
    }
}

impl<L> fmt::Debug for InitialInputError<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EndpointClosed { source } => {
                f.debug_tuple("EndpointClosed").field(source).finish()
            }
            Self::BindingStopped { source } => {
                f.debug_tuple("BindingStopped").field(source).finish()
            }
            Self::InvalidRetryToken { .. } => {
                f.debug_struct("InvalidRetryToken").finish_non_exhaustive()
            }
        }
    }
}

/// Waiting for the Initial stopped. The application regains ownership of
/// the registered input, including any earlier 0-RTT.
#[derive(Snafu)]
#[snafu(display("waiting for the Initial was interrupted"))]
pub struct InitialArrivedError<H, L: 'static> {
    /// The original registered input, still waiting for an Initial.
    pub input: H,
    /// What interrupted the wait.
    pub source: InitialInputError<L>,
}

impl<H, L> fmt::Debug for InitialArrivedError<H, L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InitialArrivedError")
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}
