//! Server policy and the decision to publish an initial route.
//!
//! A host can inspect an input, apply its policy and keep the result
//! while deciding whether to allocate a receiver. Checking a token does
//! not yet count it as used. The same record is consulted when the first
//! Initial reaches a receiver that was created for an earlier 0-RTT packet.

use alloc::sync::Arc;
use core::{fmt, num::NonZeroUsize};
use kasen_handshake::clock::Clock as _;
use nitori_sync::{SharedState as _, Synchronization as _};
use sakuya_link::Link as _;
use snafu::Snafu;

use super::{EndpointGoneError, UnclaimedInitial};
use crate::{
    address_token::{AddressTokens, UsedNewTokens},
    choices::{EndpointChoices, LinkOf, PeerOf, SharedStateOf, SynchronizationOf},
    domain::Publication,
    endpoint::{BindingStoppedError, EndpointClosedError},
    incoming::{AdmittedVersion, registered::RegisteredInput},
    retry::StatelessRetryPolicy,
    stateless_check::{
        AdmittedDatagram, AttemptPackets, CheckedDatagram, DatagramCheck, FirstDatagramOutcome,
        IncomingLoad, ReleaseReason, StatelessResponse, UnrecordedNewToken,
    },
};

/// The host's measure of load when it considers sending a Retry.
/// Neither value limits the number of receivers the endpoint can publish.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerLoad {
    /// Work currently waiting for the application.
    pub waiting: usize,
    /// The host's reference capacity for its Retry policy.
    pub capacity: NonZeroUsize,
}

type AdmissionResult<E, I> = Result<InitialDisposition<LinkOf<E>, I>, AdmissionError<E>>;

/// Address-token validation shared by the host's server tasks.
///
/// Keep one instance per token issuer and reuse it for all its attempts.
/// Clones and receivers published through any clone share the same
/// accepted-token record. This value owns no endpoint or binding.
pub struct Admission<E: EndpointChoices, Tk> {
    tokens: Arc<Tk>,
    used: SharedStateOf<E, UsedNewTokens>,
}

impl<E: EndpointChoices, Tk> Clone for Admission<E, Tk> {
    fn clone(&self) -> Self {
        Self {
            tokens: Arc::clone(&self.tokens),
            used: self.used.clone(),
        }
    }
}

/// The action for this datagram. Only the last branch needs another
/// decision from the caller.
#[must_use]
pub enum InitialDisposition<L, I> {
    /// Existing receivers had priority. The input can return to the
    /// callback if they all decline it.
    Offered,
    /// Send this independent response or let it go. The datagram has
    /// already been consumed.
    Reply(StatelessResponse<L>),
    /// Release the original without a response.
    Released(ReleaseReason),
    /// A checked datagram, or a newly registered receiver.
    Continue(I),
}

/// A candidate for registration after checking the header, token and
/// Retry policy. There is no receiver yet. Dropping this value releases
/// the input and leaves its NEW_TOKEN unused.
#[must_use]
pub struct CheckedInitial<E: EndpointChoices, Tk> {
    input: UnclaimedInitial<E>,
    admission: Admission<E, Tk>,
    accepted: AdmittedDatagram,
    version: AdmittedVersion<E>,
    token: Option<UnrecordedNewToken>,
}

/// Why the original datagram could not become a registered attempt.
#[derive(Snafu)]
pub enum AdmissionError<E: EndpointChoices> {
    /// The last owner of the routing domain has gone away.
    #[snafu(transparent)]
    EndpointGone {
        /// The routing domain error.
        source: EndpointGoneError<E>,
    },
    /// The endpoint stopped admitting new connections.
    #[snafu(display("the endpoint closed before registration"))]
    EndpointClosed {
        /// The input, still charged to its original quota.
        input: UnclaimedInitial<E>,
        /// The endpoint's shutdown.
        source: EndpointClosedError,
    },
    /// The receiver of the original binding generation is gone.
    #[snafu(display("the original binding stopped before registration"))]
    BindingStopped {
        /// The original input and routing history.
        input: UnclaimedInitial<E>,
        /// The end of the original binding driver.
        source: BindingStoppedError,
    },
    /// The global budget for input retained by new attempts was reached.
    #[snafu(display("the initial receive budget is exhausted"))]
    ReceiveBudget {
        /// Can be retried when space is available.
        input: UnclaimedInitial<E>,
    },
    /// The NEW_TOKEN used for the decision expired or has since been used.
    #[snafu(display("the checked NEW_TOKEN is no longer available"))]
    NewTokenChanged {
        /// The original charged input. Check it again under the host's policy.
        input: UnclaimedInitial<E>,
    },
    /// No receiver could be prepared.
    #[snafu(display("failed to prepare the initial receiver"))]
    Preparation {
        /// The input has not moved to another receiver.
        input: UnclaimedInitial<E>,
    },
    /// Registration raced endpoint shutdown. The receiver and its
    /// registration have already been released.
    #[snafu(display("the endpoint closed during registration"))]
    ClosedAfterPublication {
        /// Why the handoff failed.
        source: EndpointClosedError,
    },
}

impl<E: EndpointChoices> fmt::Debug for AdmissionError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl<E: EndpointChoices, Tk: AddressTokens<PeerOf<E>>> Admission<E, Tk> {
    /// Start a shared token record with space for at most `capacity`
    /// accepted NEW_TOKEN tokens.
    pub fn new(tokens: Tk, capacity: NonZeroUsize) -> Self {
        Self {
            tokens: Arc::new(tokens),
            used: SynchronizationOf::<E>::share(UsedNewTokens::new(capacity)),
        }
    }

    /// Recheck the input at the original endpoint before consulting the
    /// host's Retry policy. When an Initial is needed after an earlier
    /// 0-RTT packet, the registered receiver performs the remaining check.
    ///
    /// # Errors
    ///
    /// Returns the original input if its endpoint is unavailable.
    #[allow(
        clippy::result_large_err,
        reason = "the error returns an entire charged datagram"
    )]
    pub fn check(
        &self,
        input: UnclaimedInitial<E>,
        policy: &impl StatelessRetryPolicy<PeerOf<E>>,
        load: ServerLoad,
    ) -> AdmissionResult<E, CheckedInitial<E, Tk>> {
        let Some(domain) = input.origin.upgrade() else {
            return Err(EndpointGoneError { input }.into());
        };
        let Some(input) = input.offer(&domain) else {
            return Ok(InitialDisposition::Offered);
        };
        if domain.is_closed() {
            return Err(AdmissionError::EndpointClosed {
                input,
                source: EndpointClosedError,
            });
        }
        let datagram = input.datagram();
        let peer = &datagram.link().id().peer;
        let peer = self.tokens.binds(peer).then_some(peer);
        let now = domain.wall_clock.now();
        let recognizer = E::VersionRecognizer::default();
        let Some(packets) = AttemptPackets::read(
            datagram.as_ref(),
            &recognizer,
            datagram.arrival().allows_any_first_byte().into(),
        ) else {
            return Ok(InitialDisposition::Released(ReleaseReason::Unreadable));
        };
        let version = AdmittedVersion::<E> {
            tag: packets.version(),
            recognizer,
        };
        let check = DatagramCheck::<_, _, E::ConnectionIds, _>::for_host(
            policy,
            domain.crypto.clone(),
            domain.connection_ids.clone(),
            load.capacity,
            recognizer,
        );
        let CheckedDatagram { outcome, new_token } = check.check_packets(
            self.tokens.as_ref(),
            datagram.as_ref(),
            packets,
            peer,
            IncomingLoad {
                waiting: load.waiting,
                waiting_born_from_zero_rtt: 0,
            },
            now,
            |valid| self.used.with(|used| used.available(valid, now)),
        );
        Ok(match outcome {
            FirstDatagramOutcome::Release(reason) => InitialDisposition::Released(reason),
            FirstDatagramOutcome::SendRetry(payload)
            | FirstDatagramOutcome::SendInvalidTokenClose(payload) => {
                InitialDisposition::Reply(StatelessResponse {
                    link: datagram.link().clone(),
                    payload,
                })
            }
            FirstDatagramOutcome::Admit(accepted) => InitialDisposition::Continue(CheckedInitial {
                input,
                admission: self.clone(),
                accepted,
                version,
                token: new_token,
            }),
        })
    }

    /// Check this input and publish its receiver immediately when eligible.
    /// If the checked NEW_TOKEN changes before registration, repeat the
    /// check once with the same policy and load. A further change returns
    /// [`AdmissionError::NewTokenChanged`] with the input.
    /// The caller takes the receiver directly and can give it to another task.
    ///
    /// # Errors
    ///
    /// See [`AdmissionError`]. No error consumes a NEW_TOKEN.
    #[allow(
        clippy::result_large_err,
        reason = "failed registration returns the charged datagram"
    )]
    pub fn process(
        &self,
        input: UnclaimedInitial<E>,
        policy: &impl StatelessRetryPolicy<PeerOf<E>>,
        load: ServerLoad,
    ) -> AdmissionResult<E, RegisteredInput<E, Tk>> {
        match self.process_once(input, policy, load) {
            Err(AdmissionError::NewTokenChanged { input }) => {
                self.process_once(input, policy, load)
            }
            result => result,
        }
    }

    #[allow(
        clippy::result_large_err,
        reason = "failed registration returns the charged datagram"
    )]
    fn process_once(
        &self,
        input: UnclaimedInitial<E>,
        policy: &impl StatelessRetryPolicy<PeerOf<E>>,
        load: ServerLoad,
    ) -> AdmissionResult<E, RegisteredInput<E, Tk>> {
        Ok(match self.check(input, policy, load)? {
            InitialDisposition::Offered => InitialDisposition::Offered,
            InitialDisposition::Reply(reply) => InitialDisposition::Reply(reply),
            InitialDisposition::Released(reason) => InitialDisposition::Released(reason),
            InitialDisposition::Continue(checked) => match checked.register()? {
                Some(registered) => InitialDisposition::Continue(registered),
                None => InitialDisposition::Offered,
            },
        })
    }
}

impl<E: EndpointChoices, Tk: AddressTokens<PeerOf<E>>> CheckedInitial<E, Tk> {
    /// What was seen during the check. A NEW_TOKEN may still expire or be
    /// used elsewhere before registration. In that case [`Self::register`]
    /// still offers the input to any new recipients before returning it.
    pub fn facts(&self) -> &AdmittedDatagram {
        &self.accepted
    }

    /// The datagram to which those facts apply.
    pub fn input(&self) -> &UnclaimedInitial<E> {
        &self.input
    }

    /// Discard the decision and regain the input, including its routing
    /// history. A later attempt must check the token and policy again.
    pub fn into_input(self) -> UnclaimedInitial<E> {
        self.input
    }

    /// Register the receiver. A new recipient in the meantime gets the
    /// datagram first, in which case this returns `Ok(None)`.
    ///
    /// # Errors
    ///
    /// [`AdmissionError::NewTokenChanged`] returns the original input for
    /// a new policy decision if the NEW_TOKEN is no longer valid and no
    /// other receiver took priority. Failure does not record a token.
    #[allow(
        clippy::result_large_err,
        reason = "failed registration returns the charged datagram"
    )]
    pub fn register(self) -> Result<Option<RegisteredInput<E, Tk>>, AdmissionError<E>> {
        let Self {
            input,
            admission,
            accepted,
            version,
            token,
        } = self;
        let Some(domain) = input.origin.upgrade() else {
            return Err(EndpointGoneError { input }.into());
        };
        let quota = domain.births.accounts().incoming();
        let Some(charge) =
            crate::incoming::charge_taken::<E>(quota, input.datagram().as_ref().len())
        else {
            // Sample before the final offer: even a clock callback may
            // allow another receiver to appear or the binding to stop.
            let changed = token.as_ref().is_some_and(|token| {
                let now = domain.wall_clock.now();
                !admission
                    .used
                    .with(|used| used.available(token.validated(), now))
            });
            // An existing receiver needs no new allocation for an attempt.
            let Some(input) = input.offer(&domain) else {
                return Ok(None);
            };
            if domain.is_closed() {
                return Err(AdmissionError::EndpointClosed {
                    input,
                    source: EndpointClosedError,
                });
            }
            if input.datagram().link().binding_stopped() {
                return Err(AdmissionError::BindingStopped {
                    input,
                    source: BindingStoppedError,
                });
            }
            if changed {
                return Err(AdmissionError::NewTokenChanged { input });
            }
            quota.count_refused();
            return Err(AdmissionError::ReceiveBudget { input });
        };
        let UnclaimedInitial { origin, work } = input;
        let restore = |work| UnclaimedInitial { origin, work };
        let publication = match token {
            Some(token) => domain.publish_with_token(work, token.validated(), &admission.used),
            None => domain.publish(work),
        };
        let born = match publication {
            Publication::NewTokenChanged(work) => {
                return Err(AdmissionError::NewTokenChanged {
                    input: restore(work),
                });
            }
            Publication::Offered => return Ok(None),
            Publication::BindingStopped(work) => {
                return Err(AdmissionError::BindingStopped {
                    input: restore(work),
                    source: BindingStoppedError,
                });
            }
            Publication::EndpointClosed(work) => {
                return Err(AdmissionError::EndpointClosed {
                    input: restore(work),
                    source: EndpointClosedError,
                });
            }
            Publication::PreparationFailed(work) => {
                return Err(AdmissionError::Preparation {
                    input: restore(work),
                });
            }
            Publication::ClosedAfterRegistering => {
                return Err(AdmissionError::ClosedAfterPublication {
                    source: EndpointClosedError,
                });
            }
            Publication::Published(born) => born,
        };
        Ok(Some(RegisteredInput::new(
            domain,
            born,
            accepted,
            version,
            charge,
            admission.tokens,
            admission.used,
        )))
    }
}
