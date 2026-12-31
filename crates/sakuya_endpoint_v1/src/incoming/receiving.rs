//! Receive the first flight using just the state and budgets it needs.

use super::{
    registered::ReadyInput,
    reply::{self, ReplySource},
    *,
};
use crate::{
    address_token::AddressTokens,
    choices::{LocalOf, PeerOf, ReaderKind, ZeroLengthOccupancyOf},
};
use core::{
    marker::PhantomData,
    task::{Context, Poll},
};
use kasen_handshake::message::MessageLimits;
use sakuya_connection::v1::{
    crypto::{CryptoReceiveCapacities, CryptoWindowError, InitialWindow},
    first_flight::{FirstFlightReadParts, InitialReader, read_initial_with_for},
};
use sakuya_datagram_routing_v1::claim::queue::QueueByteCapacityError;
use sakuya_link::LinkId;
use sakuya_recovery_v1::receive_journals::MaxAckRanges;

/// Everything needed to receive Initial packets before choosing a server
/// configuration. The held packet limits apply until ordinary I/O starts.
///
/// The receive queue limits the datagrams waiting for processing. What
/// processed datagrams leave behind has a limit of its own: keeping the
/// layout accumulates a record for each, and enabling connection events
/// retains the opened Initial packets for reporting at startup. With both
/// disabled, set Initials alone cost nothing against the retention limit.
/// Once a compatible link delivers an authenticated clear Initial, the
/// separate set-only history also counts its unread CRYPTO bytes and a
/// fixed charge per unread range, even with layout and events disabled.
#[derive(Clone, Copy, Debug)]
pub struct InitialReceiveSettings {
    /// The checked space for the first message, in bytes beyond the read position.
    pub window: InitialWindow,
    /// Number of acknowledgment ranges to keep during receipt.
    pub max_ack_ranges: MaxAckRanges,
    /// Maximum number of packets held for unavailable keys.
    pub max_held_inputs: usize,
    /// Maximum total payload bytes of these packets.
    pub max_held_input_bytes: usize,
    /// Whether to keep the layout of the first flight, which
    /// [`into_passthrough_handoff`](PrereadInput::into_passthrough_handoff)
    /// gives to rebuild its packets.
    pub keep_first_flight_layout: bool,
    /// Maximum total bytes of the layout and of the Initial packets retained
    /// for connection events, including the separate set-only history and
    /// its unread CRYPTO bytes and range metadata after a clear Initial
    /// authenticates. With layout and events disabled, set Initials alone
    /// incur no charge. The default is
    /// [`DEFAULT_MAX_RETAINED_BYTES`](sakuya_connection::v1::first_flight::DEFAULT_MAX_RETAINED_BYTES)
    /// unless there is a reason for another value. Reading fails with
    /// [`RetainedBytesExceeded`](ReadFirstFlightError::RetainedBytesExceeded)
    /// when it passes this limit and still needs more input. It does not
    /// apply when none of these are retained.
    pub max_retained_bytes: usize,
}

/// The reader has not yet reported a complete first message.
pub enum Reading {}

/// The application or the default reader has read the first message.
pub enum MessageRead {}

/// An incoming attempt whose first ClientHello the host reads before it
/// decides, for connections of the server role `S`. It holds the
/// registration, packet state and Initial CRYPTO input. It cannot send
/// acknowledgments, publish a server connection ID or move to normal I/O
/// during a read.
///
/// `Phase` is [`Reading`], or [`MessageRead`] once the reader reported a
/// complete message. The role is chosen here since its connections' choices
/// give the types that receive the packets.
#[must_use]
pub struct PrereadInput<E: EndpointChoices, S: AcceptingServerRole<E>, Phase = Reading> {
    pub(super) route: RegisteredRoute<E, S::Tokens>,
    pub(super) flight: IncomingFlight<E, S>,
    pub(super) zero_length: Option<ZeroLengthOccupancyOf<E>>,
    settings: InitialReceiveSettings,
    phase: PhantomData<fn() -> Phase>,
}

/// The reader's result and the same attempt, ready for the host to choose
/// its remaining configuration. Move any parser progress with the result.
#[must_use]
pub struct InitialRead<I, O> {
    /// The attempt, which owns the admitted datagrams.
    pub input: I,
    /// The value produced outside QUIC.
    pub output: O,
}

impl<E: EndpointChoices, Tk: AddressTokens<PeerOf<E>>> ReadyInput<E, Tk> {
    /// Start receiving without enabling sends or choosing a complete
    /// connection configuration. Registration and charges stay in place.
    pub fn receive<S: AcceptingServerRole<E, Tokens = Tk>>(
        self,
        settings: InitialReceiveSettings,
    ) -> PrereadInput<E, S> {
        PrereadInput {
            route: self.route,
            flight: IncomingFlight::Taken(self.datagrams),
            zero_length: self.zero_length,
            settings,
            phase: PhantomData,
        }
    }
}

impl<E: EndpointChoices, S: AcceptingServerRole<E>, P> fmt::Debug for PrereadInput<E, S, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrereadInput")
            .field("version", &self.route.facts.version)
            .field("token", &self.route.facts.token)
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl<E: EndpointChoices, S: AcceptingServerRole<E>, P> ReplySource<E> for PrereadInput<E, S, P> {
    type Tokens = S::Tokens;
    fn route(&self) -> &RegisteredRoute<E, S::Tokens> {
        &self.route
    }
    fn received_bytes(&self) -> usize {
        self.flight.received_bytes(&self.route.link)
    }
}

#[expect(
    clippy::result_large_err,
    reason = "return the attempt and its progress by value"
)]
impl<E: EndpointChoices, S: AcceptingServerRole<E>, P> PrereadInput<E, S, P> {
    /// Facts recorded when the Initial was admitted.
    pub fn facts(&self) -> &IncomingFacts<PeerOf<E>> {
        &self.route.facts
    }

    /// The identity of the link that delivered the first datagram.
    pub fn first_link_id(&self) -> &LinkId<LocalOf<E>, PeerOf<E>> {
        self.route.link.id()
    }

    /// The effective `fully_deployed_versions` of the binding on which this
    /// attempt arrived.
    pub fn fully_deployed_versions(&self) -> &[Version] {
        self.route
            .domain
            .births
            .fully_deployed_versions(self.route.declarations.as_deref())
            .as_slice()
    }

    /// The current Initial window and limits used to process this flight.
    pub fn settings(&self) -> InitialReceiveSettings {
        self.settings
    }

    /// Increase the Initial CRYPTO window without resetting the read
    /// position or discarding any fragments.
    ///
    /// # Errors
    ///
    /// Reports a level that has already been left.
    pub fn ensure_initial_window(
        &mut self,
        window: InitialWindow,
    ) -> Result<bool, CryptoWindowError> {
        if self.settings.window.capacity() >= window.capacity() {
            return Ok(false);
        }
        if let IncomingFlight::Read(state) = &mut self.flight {
            state.ensure_initial_window(window)?;
        }
        self.settings.window = window;
        Ok(true)
    }

    /// Grow the first path's datagram queue. Its existing contents and the
    /// routing domain's shared limits remain in force.
    ///
    /// # Errors
    ///
    /// An unsupported capacity leaves the queue unchanged.
    pub fn ensure_receive_queue_byte_capacity(
        &mut self,
        bytes: usize,
    ) -> Result<bool, QueueByteCapacityError> {
        self.route.receiver.ensure_byte_capacity(bytes)
    }

    /// Decline to handle this attempt.
    ///
    /// The reply is at most 1200 bytes and at most three times the bytes
    /// received; the reason phrase is cut to fit.
    ///
    /// # Errors
    ///
    /// An insufficient amplification allowance returns this attempt. A failed
    /// send ends it.
    pub async fn refuse(
        self,
        close: sakuya_stream_v1::connection::TransportImmediateClose,
    ) -> Result<(), RefuseError<Self, <LinkOf<E> as Link>::SendError>> {
        reply::refuse::<E, _>(self, close).await
    }

    /// Request a new attempt with a token.
    ///
    /// # Errors
    ///
    /// [`RetryError`]. Every failure before the packet was given to the link
    /// returns this attempt. A failed send ends it.
    pub async fn retry(self) -> Result<(), RetryError<Self, <LinkOf<E> as Link>::SendError>> {
        reply::retry::<E, _>(self).await
    }
}

type VersionFor<E> = <<E as EndpointChoices>::VersionRecognizer as sakuya_wire_v1::header::VersionRecognizer>::Version;
type ReadState<E, S> = FirstFlightReadState<<S as AcceptingServerRole<E>>::Choices, VersionFor<E>>;
type ReadError<E, S> = ReadClientHelloError<
    PrereadInput<E, S>,
    ConnectionErrorOf<ConnectionPartsOf<<S as AcceptingServerRole<E>>::Parts>>,
    LinkOf<E>,
>;
type Complete<E, S, O> = InitialRead<PrereadInput<E, S, MessageRead>, O>;

#[expect(
    clippy::result_large_err,
    reason = "return the attempt and its progress by value"
)]
impl<E: EndpointChoices, S: AcceptingServerRole<E>> PrereadInput<E, S, Reading> {
    /// Raises the limit on what reading retains of the first flight to at
    /// least `bytes`. Returns whether the limit increased. After
    /// [`RetainedBytesExceeded`](ReadFirstFlightError::RetainedBytesExceeded),
    /// a reader passed to [`read_initial_with`](PrereadInput::read_initial_with)
    /// that kept its progress continues where it stopped.
    pub fn ensure_max_retained_bytes(&mut self, bytes: usize) -> bool {
        if self.settings.max_retained_bytes >= bytes {
            return false;
        }
        if let IncomingFlight::Read(state) = &mut self.flight {
            state.set_max_retained_bytes(bytes);
        }
        self.settings.max_retained_bytes = bytes;
        true
    }

    async fn read<O>(
        mut self,
        read: impl AsyncFnOnce(
            &mut ReadState<E, S>,
            E::VersionRecognizer,
            Vec<DatagramOf<E>>,
            &mut ConnectionDatagramReceiver<E>,
        ) -> Result<
            O,
            ReadFirstFlightError<ConnectionErrorOf<ConnectionPartsOf<S::Parts>>>,
        >,
    ) -> Result<Complete<E, S, O>, ReadError<E, S>>
    where
        ConnectionPartsOf<S::Parts>: ConnectionErrorsOf,
    {
        if self.route.domain.is_closed() {
            return Err(ReadClientHelloError::InitialInput {
                input: self,
                source: InitialInputError::EndpointClosed {
                    source: EndpointClosedError,
                },
            });
        }
        let recognizer = self.route.version.recognizer;
        let binding = self.route.link.registration();
        let settings = self.settings;
        let route = &mut self.route;
        let flight = &mut self.flight;
        let operation = async {
            // Take the charged records only once the wait actually polls us.
            // A close observed before this point leaves them with the caller.
            let taken = if matches!(flight, IncomingFlight::Taken(_)) {
                let mut state = Box::new(FirstFlightReadState::new_for(
                    route.version.tag,
                    &route.domain.crypto,
                    &route.client_dcid,
                    &CryptoReceiveCapacities::server_initial(settings.window),
                    settings.max_ack_ranges,
                    settings.max_held_inputs,
                    settings.max_held_input_bytes,
                ));
                if settings.keep_first_flight_layout {
                    state.keep_layout();
                }
                state.set_max_retained_bytes(settings.max_retained_bytes);
                let IncomingFlight::Taken(taken) =
                    core::mem::replace(flight, IncomingFlight::Read(state))
                else {
                    unreachable!("the flight was not read before the replacement")
                };
                taken.into_iter().map(|input| input.datagram).collect()
            } else {
                Vec::new()
            };
            let IncomingFlight::Read(state) = flight else {
                unreachable!("the first read constructed the packet state")
            };
            read(state, recognizer, taken, &mut route.receiver).await
        };
        let result = route.domain.wait_for_input(Some(binding), operation).await;
        match InitialInputError::resolve_wait(result) {
            Err(source) => Err(ReadClientHelloError::InitialInput {
                input: self,
                source,
            }),
            Ok(Err(source)) => Err(ReadClientHelloError::FirstFlight {
                input: self,
                source,
            }),
            Ok(Ok(output)) => Ok(InitialRead {
                input: PrereadInput {
                    route: self.route,
                    flight: self.flight,
                    zero_length: self.zero_length,
                    settings,
                    phase: PhantomData,
                },
                output,
            }),
        }
    }

    /// Let a reader consume ordered Initial CRYPTO bytes without access to
    /// packet protection or the receive queue. Return Pending only when it
    /// needs more bytes. Ready reports a complete first message. Put any
    /// decoder progress needed for the continuation in the return value.
    /// Reading never causes acknowledgments or normal server I/O to start.
    ///
    /// No datagrams are saved for replay. A strict start resumes from the
    /// set Initials alone. Give the handshake
    /// what it read with
    /// [`record_first_client_hello`](PrereadInput::record_first_client_hello).
    ///
    /// # Errors
    ///
    /// A receive failure or interrupted wait returns the attempt. A stopped
    /// binding allows all queued datagrams to be processed first.
    pub async fn read_initial_with<Ie, Iv, O>(
        self,
        read: impl FnMut(
            InitialReader<'_, CryptoReceiveBufferOf<S::Choices>>,
            &mut Context<'_>,
        ) -> Poll<O>,
    ) -> Result<Complete<E, S, O>, ReadError<E, S>>
    where
        ConnectionPartsOf<S::Parts>:
            FrameFieldsErrors<ConnectionPartsOf<S::Parts>> + StreamResetsOf,
        <ConnectionPartsOf<S::Parts> as ConnectionErrorsOf>::ConnectionErrors:
            Alternative<V1ConnectionErrorOf<ConnectionPartsOf<S::Parts>>, Ie>,
        for<'f> <ConnectionPartsOf<S::Parts> as FrameSet>::Run<&'f [u8]>:
            Alternative<FrameRun<&'f [u8]>, Iv>,
    {
        self.read(async move |state, recognizer, taken, receiver| {
            read_initial_with_for::<S::Choices, ConnectionPartsOf<S::Parts>, Ie, Iv, _, _, _>(
                state, recognizer, taken, receiver, read,
            )
            .await
        })
        .await
    }

    /// Read and retain the first ClientHello using kasen
    /// ([`first_client_hello`](PrereadInput::first_client_hello)). The
    /// default server handshake continues from the same CRYPTO offset with
    /// this message. How long to wait is the application's: dropping the
    /// future drops the attempt.
    ///
    /// # Errors
    ///
    /// An insufficient Initial window returns the attempt as it was, for the
    /// host to enlarge the window. Read and wait errors retain the work
    /// already done.
    pub async fn read_client_hello<Ie, Iv>(
        self,
        limits: MessageLimits,
    ) -> Result<PrereadInput<E, S, MessageRead>, ReadError<E, S>>
    where
        CryptoReceiveBufferOf<S::Choices>: Unpin,
        ConnectionPartsOf<S::Parts>:
            FrameFieldsErrors<ConnectionPartsOf<S::Parts>> + StreamResetsOf,
        <ConnectionPartsOf<S::Parts> as ConnectionErrorsOf>::ConnectionErrors:
            Alternative<V1ConnectionErrorOf<ConnectionPartsOf<S::Parts>>, Ie>,
        for<'f> <ConnectionPartsOf<S::Parts> as FrameSet>::Run<&'f [u8]>:
            Alternative<FrameRun<&'f [u8]>, Iv>,
    {
        if let Err(source) = InitialWindow::check(
            self.settings.window.capacity(),
            InitialWindow::server_message_requirement(&limits),
        ) {
            return Err(ReadClientHelloError::Capacity {
                input: self,
                source,
            });
        }
        self.read(async move |state, recognizer, taken, receiver| {
            read_first_flight_for::<S::Choices, ConnectionPartsOf<S::Parts>, Ie, Iv, _, _>(
                state, recognizer, taken, receiver, limits,
            )
            .await
        })
        .await
        .map(|read| read.input)
    }
}

impl<E: EndpointChoices, S: AcceptingServerRole<E>> PrereadInput<E, S, MessageRead> {
    /// The first ClientHello, unless a reader of the host's own read it and
    /// did not [record](Self::record_first_client_hello) it.
    pub fn first_client_hello(&self) -> Option<&FirstClientHello> {
        match &self.flight {
            IncomingFlight::Read(state) => state.first_client_hello(),
            IncomingFlight::Taken(_) => None,
        }
    }

    /// Keep the decoded result of a custom reader that uses kasen's
    /// ClientHello representation. Retains the first result on repeated calls.
    pub fn record_first_client_hello(&mut self, hello: FirstClientHello) -> &FirstClientHello {
        let IncomingFlight::Read(state) = &mut self.flight else {
            unreachable!("the reader processed its first datagrams")
        };
        state.record_first_client_hello(hello)
    }

    /// Give the original packet layout and receive registration to a
    /// forwarder. This requires a recorded ClientHello and retained layout,
    /// and sends nothing.
    ///
    /// The receiver goes with it, under the client's first destination
    /// connection ID: the client's later datagrams for the connection keep
    /// coming to it, and create no new registration; see
    /// [`PassthroughReceiver::recv`] for which it takes.
    ///
    /// # Errors
    ///
    /// [`PassthroughHandoffError`] returns the attempt when either item is
    /// missing.
    #[expect(
        clippy::result_large_err,
        reason = "return the attempt and its progress by value"
    )]
    pub fn into_passthrough_handoff(
        self,
    ) -> Result<PassthroughHandoff<E>, PassthroughHandoffError<Self>> {
        match &self.flight {
            IncomingFlight::Read(state) if state.first_client_hello().is_some() => {
                if state.layout().is_none() {
                    return Err(PassthroughHandoffError::NoLayout(self));
                }
            }
            _ => return Err(PassthroughHandoffError::NotRead(self)),
        }
        Ok(handoff::<E, S>(self.route, self.flight))
    }
}

impl<E: EndpointChoices, S: AcceptingServerRole<E>> IncomingFlight<E, S> {
    pub(super) fn received_bytes(&self, link: &LinkOf<E>) -> usize {
        match self {
            Self::Taken(taken) => reply::received::<E>(link, taken),
            Self::Read(state) => state.received_bytes(),
        }
    }
}

fn handoff<E: EndpointChoices, S: AcceptingServerRole<E>>(
    route: RegisteredRoute<E, S::Tokens>,
    flight: IncomingFlight<E, S>,
) -> PassthroughHandoff<E> {
    let RegisteredRoute {
        domain,
        mut receiver,
        link,
        facts,
        client_dcid,
        client_scid,
        declarations,
        ..
    } = route;
    // invariant: as matched above
    let IncomingFlight::Read(state) = flight else {
        unreachable!("the first flight was read")
    };
    let FirstFlightReadParts {
        first_client_hello: Some(client_hello),
        held,
        layout: Some(layout),
    } = state.into_parts()
    else {
        unreachable!("the first ClientHello was read with a layout kept")
    };
    let client = link.id().clone();
    // The receiver goes to the application, whose memory it is, and which
    // judges what it receives.
    let registration = receiver.leave_incoming(ReaderKind::Forwarder);
    let zero_rtt = held
        .into_iter()
        .map(|held| match held {
            HeldInput::Packet(packet) => packet.into_parts().0.into_bytes(),
            // invariant: reading the first flight holds 0-RTT packets
            // only
            HeldInput::Candidate(_) => {
                unreachable!("reading the first flight holds no candidate")
            }
        })
        .collect();
    let versions = domain
        .births
        .initial_route_versions(declarations.as_deref(), facts.version);
    PassthroughHandoff {
        link,
        version: facts.version,
        client_dcid,
        client_scid,
        client_hello,
        layout,
        zero_rtt,
        receiver: PassthroughReceiver::new(
            domain,
            receiver,
            registration,
            client,
            client_scid,
            versions,
        ),
    }
}
