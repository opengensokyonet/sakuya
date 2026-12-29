use super::*;
impl<E: ResetStreamAt + ?Sized> ResetStreamAt for &mut E {
    fn reset_at(
        &mut self,
        code: ApplicationErrorCode,
        reliable_size: VarInt,
    ) -> Result<(), ResetAtError<E::CloseCause>> {
        (**self).reset_at(code, reliable_size)
    }
}

/// The writer resets through its share.
impl<E: StreamSendOptions + ResetStreamAt> ResetStreamAt for StreamWriter<E> {
    fn reset_at(
        &mut self,
        code: ApplicationErrorCode,
        reliable_size: VarInt,
    ) -> Result<(), ResetAtError<E::CloseCause>> {
        self.share.reset_at(code, reliable_size)
    }
}

/// A share of a locked stream set resets at a reliable size with what the
/// peer's parameters allow, those of this handshake once they are known
/// ([`LockedStreamSendShare::reset_with`]).
impl<Lc, K, P, H, E, C> ResetStreamAt
    for LockedStreamSendShare<Lc, K, ReliableStreamResets, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    fn reset_at(
        &mut self,
        code: ApplicationErrorCode,
        reliable_size: VarInt,
    ) -> Result<(), ResetAtError<Lc>> {
        self.reset_with(ResetStreamAtRequest {
            code,
            reliable_size,
        })
    }
}

/// The sending part of a stream of an owned stream set resets at a reliable
/// size with what the peer's parameters allow, those of this handshake once
/// they are known ([`LentStreamSend::reset_with`]).
impl<A, Lc, K, P, E, Ij, H: StreamHolder> ResetStreamAt for LentStreamSend<A, Ij, H>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, ReliableStreamResets, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    fn reset_at(
        &mut self,
        code: ApplicationErrorCode,
        reliable_size: VarInt,
    ) -> Result<(), ResetAtError<Lc>> {
        self.reset_with(ResetStreamAtRequest {
            code,
            reliable_size,
        })
    }
}
