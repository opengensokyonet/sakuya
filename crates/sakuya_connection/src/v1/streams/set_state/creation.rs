use super::*;

/// The initiator of the streams an endpoint in `role` opens.
pub(in crate::v1::streams) fn initiator(role: Role) -> Initiator {
    match role {
        Role::Client => Initiator::Client,
        Role::Server => Initiator::Server,
    }
}

/// The limits of one side's transport parameters, `parameters`, on the
/// streams of each directionality the other side opens, in the ledger's
/// terms.
pub(in crate::v1::streams) fn initial_max_streams(
    parameters: &FlowControlParameters,
) -> InitialMaxStreams {
    InitialMaxStreams {
        bidirectional: parameters.initial_max_streams_bidi.get(),
        unidirectional: parameters.initial_max_streams_uni.get(),
    }
}

impl<S> StreamSetFacts<S> {
    /// Whether this side opens `id`.
    pub(in crate::v1::streams) fn opens(&self, id: StreamId) -> bool {
        id.initiator() == initiator(self.role)
    }

    /// The window of the receiving part of `id`: what this side's
    /// transport parameters grant a stream of its type (RFC 9000 §18.2).
    /// `initial_max_stream_data_bidi_local` is for the bidirectional
    /// streams this side opens, `_bidi_remote` for those the peer opens,
    /// `_uni` for the unidirectional streams the peer opens.
    ///
    /// Also serves as the fixed sliding window `W` of
    /// [`SlidingWindowAdvertisement`]; when this parameter is `0` (or omitted),
    /// the default fixed-window policy will not advertise larger stream limits
    /// from read progress alone.
    pub(in crate::v1::streams) fn receive_window(&self, id: StreamId) -> VarInt {
        let granted = &self.granted_to_peer;
        match (id.directionality(), self.opens(id)) {
            (Directionality::Bidirectional, true) => {
                granted.initial_max_stream_data_bidi_local.get()
            }
            (Directionality::Bidirectional, false) => {
                granted.initial_max_stream_data_bidi_remote.get()
            }
            // the peer's: a unidirectional stream of this side has no
            // receiving part
            (Directionality::Unidirectional, _) => granted.initial_max_stream_data_uni.get(),
        }
    }

    /// The limit of the sending part of `id`: what the peer's transport
    /// parameters, `granted`, grant a stream of its type, the side that
    /// sent them being the peer (RFC 9000 §18.2). A bidirectional stream
    /// the peer opens is its `_bidi_local`, one this side opens its
    /// `_bidi_remote`, a unidirectional stream this side opens its `_uni`.
    pub(in crate::v1::streams) fn send_limit(
        &self,
        granted: &FlowControlParameters,
        id: StreamId,
    ) -> VarInt {
        match (id.directionality(), self.opens(id)) {
            (Directionality::Bidirectional, false) => {
                granted.initial_max_stream_data_bidi_local.get()
            }
            (Directionality::Bidirectional, true) => {
                granted.initial_max_stream_data_bidi_remote.get()
            }
            // this side's: a unidirectional stream of the peer has no
            // sending part
            (Directionality::Unidirectional, _) => granted.initial_max_stream_data_uni.get(),
        }
    }
}

/// Withdraw the intents of the connection in the set's state through
/// `publish`: the layer ended, and its intents end with it.
pub(in crate::v1::streams) fn withdraw_connection_intents<K, P, H>(
    connection: &mut ConnectionIntents<K, P>,
    publish: &mut H,
) where
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
{
    forget_ticket(&mut connection.max_streams.bidirectional, publish);
    forget_ticket(&mut connection.max_streams.unidirectional, publish);
    forget_ticket(&mut connection.streams_blocked.bidirectional, publish);
    forget_ticket(&mut connection.streams_blocked.unidirectional, publish);
    forget_ticket(&mut connection.data_blocked, publish);
}
// ---- making the parts, and the frames of the connection ----

/// The sending part of `id`, a stream of the set of `facts` that the peer
/// grants `granted`, as it is made: the peer's limit for its type, an empty
/// buffer, the codes of the resets its policies send by themselves, and the
/// connection's send flow controller `connection`.
#[allow(clippy::too_many_arguments)]
pub(in crate::v1::streams) fn new_sending_end<Lc, K, Rs: StreamResets, P>(
    facts: &StreamSetFacts<Rs::PeerSupport>,
    granted: &FlowControlParameters,
    support: Rs::PeerSupport,
    id: StreamId,
    send_abandon_code: ApplicationErrorCode,
    destination_exhausted_code: ApplicationErrorCode,
    connection: &Arc<AtomicConnectionSendFlowController>,
    budget: &SharedSendBufferBudget,
) -> SendingEnd<Lc, K, Rs, P>
where
    P: Clone + PartialEq + Default + SendUrgency,
{
    let mut composition =
        send_composition::<Rs, P>(send_abandon_code, destination_exhausted_code, budget);
    Rs::set_peer_support(&mut composition.termination, support);
    SendingEnd::new(StreamSender::new(
        id,
        facts.send_limit(granted, id),
        composition,
        Arc::clone(connection),
    ))
}

/// The receiving part of `id`, a stream of the set of `facts`, as it is
/// made: the window this side grants a stream of its type (used both as the
/// initial stream limit and as the fixed sliding window of
/// [`SlidingWindowAdvertisement`]), and the code of the STOP_SENDING its
/// policy sends by itself.
///
/// If the configured initial receive window for `id`'s stream type is `0`, the
/// default [`SlidingWindowAdvertisement`] policy cannot raise the stream limit
/// from read progress alone; raising it in that setup requires raising the
/// limit separately or using a custom receive flow-control policy.
pub(in crate::v1::streams) fn new_receiving_end<Lc, K, Rs: StreamResets, P>(
    facts: &StreamSetFacts<Rs::PeerSupport>,
    id: StreamId,
    receive_abandon_code: ApplicationErrorCode,
) -> ReceivingEnd<Lc, K, Rs, P>
where
    P: Clone + PartialEq,
{
    let window = facts.receive_window(id);
    ReceivingEnd::new(StreamReceiver::new(
        ReceiveComposition::new(
            PagedReceiveBuffer::new(),
            SlidingWindowAdvertisement::new(window),
            FollowingTermination::new(receive_abandon_code),
        ),
        window,
    ))
}

impl<Lc, K, Rs: StreamResets, P> SendingEnd<Lc, K, Rs, P>
where
    P: Clone + PartialEq + Default + SendUrgency,
{
    /// The layer ended as `end`: the sending part hears of it, the
    /// intents of its tickets are withdrawn through `publish`, and the
    /// writers that wait are woken through `wakes`.
    pub(in crate::v1::streams) fn layer_ended<H>(
        &mut self,
        end: LayerEnd<Lc>,
        publish: &mut H,
        wakes: &mut WriterWakes,
    ) where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        self.fin_data = None;
        self.sender.on_layer_ended(end);
        self.sync_budget();
        forget_ticket(&mut self.data, publish);
        forget_ticket(&mut self.reset, publish);
        forget_ticket(&mut self.blocked, publish);
        self.wake_every_waiter(wakes);
    }
}
