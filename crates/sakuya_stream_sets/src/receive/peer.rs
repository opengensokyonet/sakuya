//! The application snapshot and the shared predicate for polls and wake-ups.
use super::StreamReceiver;
use core::task::Poll;
use sakuya_stream_v1::connection::LayerEndedError;
use sakuya_stream_v1::receive::flow_control::ReceiveFlowControlPolicy;
use sakuya_stream_v1::receive::peer::{
    OffsetProgress, PeerEnd, PeerReceiveResult, PeerReceiveState, PeerReceiveTarget, ResetWhen,
};
use sakuya_stream_v1::receive::remote_reset::RemoteResetFacts;
use sakuya_stream_v1::receive::termination::ReceiveTerminationPolicy;
use sakuya_stream_v1::receive_buffer::StreamReceiveBuffer;
use sakuya_var_int::VarInt;

impl<C, Lc, F> StreamReceiver<C, Lc, F>
where
    C: StreamReceiveBuffer + ReceiveFlowControlPolicy + ReceiveTerminationPolicy<F>,
    F: RemoteResetFacts,
{
    /// Bytes actually delivered by copying or taking chunks, including chunks
    /// consumed to skip data. Discarding unread data never advances this end.
    ///
    /// # Errors
    ///
    /// Returns the layer error once the layer has ended.
    pub fn delivered_end(&self) -> Result<VarInt, LayerEndedError<Lc>> {
        if let Some(error) = self.closed() {
            return Err(error.clone());
        }
        Ok(self.parts.delivered_end())
    }

    fn current_peer_end(&self) -> Option<PeerEnd<F>> {
        match self.reset {
            Some(reset) => Some(PeerEnd::Reset(reset)),
            None => self
                .parts
                .final_size()
                .map(|final_size| PeerEnd::Fin { final_size }),
        }
    }

    // Reading can end before the final size arrives. Conversely, both EOF
    // and a delivered reliable reset can enter DataRead. Use the direction's
    // completion condition and retain the actual peer facts at that instant.
    pub(super) fn freeze_if_terminal(&mut self) {
        if self.frozen.is_none() && self.is_terminal() {
            self.frozen = self.current_peer_end();
            debug_assert!(self.frozen.is_some());
        }
    }

    /// Observes peer facts independently of local read results and policies.
    /// Later frames still undergo protocol validation after this view freezes.
    ///
    /// # Errors
    ///
    /// Layer end overrides even a frozen snapshot.
    pub fn peer_receive_state(&self) -> Result<PeerReceiveState<F>, LayerEndedError<Lc>> {
        if let Some(error) = self.closed() {
            return Err(error.clone());
        }
        Ok(match self.frozen.or_else(|| self.current_peer_end()) {
            None => PeerReceiveState::Open {
                accounted_end: self.parts.accounted_end(),
            },
            Some(PeerEnd::Fin { final_size }) => PeerReceiveState::Fin { final_size },
            Some(PeerEnd::Reset(reset)) => PeerReceiveState::Reset(reset),
        })
    }

    /// Evaluates a target without registering, consuming or committing a read.
    /// Pending means the peer can still satisfy the target.
    ///
    /// # Errors
    ///
    /// Layer end overrides all targets, including an impossible threshold.
    pub fn observe_peer(
        &self,
        target: PeerReceiveTarget,
    ) -> Poll<Result<PeerReceiveResult<F>, LayerEndedError<Lc>>> {
        let state = self.peer_receive_state()?;
        let result = match target {
            PeerReceiveTarget::Beyond(offset) => {
                let end = state.accounted_end();
                PeerReceiveResult::Beyond(if end > offset {
                    OffsetProgress::Reached(end)
                } else if state.end().is_some() {
                    OffsetProgress::FinalSize(end)
                } else {
                    return Poll::Pending;
                })
            }
            PeerReceiveTarget::FinalSize => {
                let Some(end) = state.end() else {
                    return Poll::Pending;
                };
                PeerReceiveResult::FinalSize(end)
            }
            PeerReceiveTarget::Reset(when) => {
                let hit = match state {
                    PeerReceiveState::Reset(reset) => match when {
                        ResetWhen::Any => Some(reset),
                        ResetWhen::OwedBelow(limit) => (reset.owed_end() < limit).then_some(reset),
                    },
                    _ => None,
                };
                if hit.is_none()
                    && self.frozen.is_none()
                    && when != ResetWhen::OwedBelow(VarInt::ZERO)
                {
                    return Poll::Pending;
                }
                PeerReceiveResult::Reset(hit)
            }
        };
        Poll::Ready(Ok(result))
    }
}
