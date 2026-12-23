//! A prefix of a stream that the resets this endpoint decides itself keep.
use sakuya_connection::{
    send_strategy::{AnyActiveLinkPath, HoldWakes, IntentPublisher},
    v1::{
        application_handles::{
            layer_call::LayerLender,
            stream::{StreamWrite, StreamWriter, holder::StreamHolder},
        },
        events::SharedEvents,
        send_planning::StrategyPublisherForTicket,
        streams::{
            locked::application::LockedStreamSendShare,
            owned::{OwnedStreamSet, ends::LentStreamSend},
            send::{SendingEndedError, StreamIntent},
        },
    },
};
use sakuya_stream_reset_stream_at::send::PeerResetStreamAtSupport;
use sakuya_stream_sets::reset_stream_at::send::PrefixKeepingTermination;
use sakuya_stream_v1::send_options::urgency::SendUrgency;
use sakuya_var_int::VarInt;
use snafu::Snafu;

use crate::ReliableStreamResets;

/// Requires a prefix that the automatic resets of a stream keep
/// (`RequirePrefix`), as a protocol does that writes at the start of a stream
/// what the stream belongs to.
pub trait RequirePrefix {
    /// This endpoint's reason for closing, which the layer's end carries.
    type CloseCause;

    /// From now on a reset that this endpoint decides itself, for the peer's
    /// STOP_SENDING or an abandoned writer, keeps the first `end` bytes of the
    /// stream. A STOP_SENDING that arrives before they are written resets the
    /// stream with the write that completes them; until then the stream stays
    /// open. What the application resets with is not changed.
    ///
    /// # Errors
    ///
    /// [`PrefixRequirementError::Ended`], then
    /// [`PrefixRequirementError::NotSupportedByPeer`]; nothing changes then.
    fn require_prefix(
        &mut self,
        end: VarInt,
    ) -> Result<(), PrefixRequirementError<Self::CloseCause>>;
}

/// [`RequirePrefix::require_prefix`] fails.
#[derive(Debug, Clone, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum PrefixRequirementError<C> {
    /// The stream's sending has ended.
    #[snafu(transparent)]
    Ended {
        /// How.
        source: SendingEndedError<C>,
    },
    /// The peer did not announce `reset_stream_at`.
    #[snafu(display("the peer does not take RESET_STREAM_AT"))]
    NotSupportedByPeer,
}

/// What both kinds of share have their termination policy do.
fn require<C>(
    end: VarInt,
) -> impl FnOnce(
    &mut PrefixKeepingTermination,
    Option<PeerResetStreamAtSupport>,
) -> Result<(), PrefixRequirementError<C>> {
    move |policy, support| {
        let support = support.ok_or(PrefixRequirementError::NotSupportedByPeer)?;
        policy.require_prefix(support, end);
        Ok(())
    }
}

impl<E: StreamWrite + RequirePrefix> RequirePrefix for StreamWriter<E> {
    type CloseCause = <E as RequirePrefix>::CloseCause;

    fn require_prefix(
        &mut self,
        end: VarInt,
    ) -> Result<(), PrefixRequirementError<<E as RequirePrefix>::CloseCause>> {
        self.share.require_prefix(end)
    }
}

impl<Lc, K, P, H, E, C> RequirePrefix
    for LockedStreamSendShare<Lc, K, ReliableStreamResets, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    type CloseCause = Lc;

    fn require_prefix(&mut self, end: VarInt) -> Result<(), PrefixRequirementError<Lc>> {
        self.adapt_termination(require(end))?
    }
}

impl<A, Lc, K, P, E, Ij, H: StreamHolder> RequirePrefix for LentStreamSend<A, Ij, H>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, ReliableStreamResets, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    type CloseCause = Lc;

    fn require_prefix(&mut self, end: VarInt) -> Result<(), PrefixRequirementError<Lc>> {
        self.adapt_termination(require(end))?
    }
}
