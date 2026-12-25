//! What a stream's receiving part tells of where the stream ends: the final
//! size the peer stated and how ([`RemoteFinalSize`]), and how far the peer's
//! data reaches ([`AccountedEnd`]). It is for an upper protocol that accounts
//! each stream as a whole, also one the application does not read.

use core::task::{Context, Poll};

use sakuya_stream_v1::connection::LayerEndedError;
use sakuya_var_int::VarInt;

use crate::v1::application_handles::capabilities::ConnectionCloseCause;

/// How the peer ended its sending side, with the final size it stated then.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteTermination {
    /// It ended the stream with a FIN and did not reset it.
    Fin {
        /// The final size of the stream.
        final_size: VarInt,
    },
    /// It reset the stream.
    Reset {
        /// The final size of the stream.
        final_size: VarInt,
        /// The peer still guarantees to deliver the data before this offset;
        /// zero for a RESET_STREAM frame.
        owed_end: VarInt,
    },
}

/// Waits for how the peer ended its sending side, and for the final size, to
/// differ from what the caller knows (`RemoteFinalSize`).
///
/// The answer is there once a FIN or a reset arrived, whether or not the data
/// before it did and whether or not the application read it. It is what the
/// peer said: the receiving part's termination policy does not change it, so a
/// reset is told also when a read gives the normal end of the stream. The
/// final size does not change once stated (RFC 9000 §4.5). A reset after a
/// FIN changes [`RemoteTermination::Fin`] to [`RemoteTermination::Reset`], and
/// a reset that keeps a reliable size may lower `owed_end` later.
///
/// It takes no data and commits no result, and it goes on also once the peer
/// was asked to stop sending or reading was abandoned
/// ([`AbortReading`](super::AbortReading)). A handle of a stream that was
/// reclaimed still answers.
pub trait RemoteFinalSize: ConnectionCloseCause {
    /// Waits until the answer differs from `known`, the one the caller has
    /// already, `None` while it has none, and gives it. Of several changes in
    /// between, only the latest is given.
    ///
    /// Each handle keeps one waker for this wait, apart from the wakers of
    /// its reads and of its other waits: polling again replaces it, and
    /// dropping the handle withdraws it. If the caller stops waiting while
    /// keeping the handle, that waker may still be woken once.
    ///
    /// The waker must not use the stream while it is woken: the connection may
    /// still be borrowed then.
    ///
    /// # Errors
    ///
    /// How the layer ended, once it did.
    fn poll_final_size(
        &mut self,
        cx: &mut Context<'_>,
        known: Option<RemoteTermination>,
    ) -> Poll<Result<RemoteTermination, LayerEndedError<Self::CloseCause>>>;
}

/// Waits for the peer's data to reach beyond an offset (`AccountedEnd`).
///
/// The accounted end is the largest received offset of the stream (RFC 9000
/// §19.10): the highest end of the data that arrived, gaps before it or not,
/// zero while nothing did, and the final size once that was stated. It never
/// decreases, and reading does not change it. It also goes on once the peer
/// was asked to stop sending or reading was abandoned
/// ([`AbortReading`](super::AbortReading)).
pub trait AccountedEnd: ConnectionCloseCause {
    /// The accounted end now. It registers no wait.
    ///
    /// # Errors
    ///
    /// How the layer ended, once it did.
    fn accounted_end(&self) -> Result<VarInt, LayerEndedError<Self::CloseCause>>;

    /// Waits until the accounted end is beyond `offset`, and gives it. Once
    /// the final size is known and not beyond `offset`, it waits until the
    /// layer ends.
    ///
    /// Each handle keeps one waker for this wait, apart from the wakers of
    /// its reads and of its other waits: polling again, with the same offset
    /// or another, replaces it, and dropping the handle withdraws it. The
    /// waker may be woken before the end is beyond `offset`; poll again then.
    ///
    /// The waker must not use the stream while it is woken: the connection may
    /// still be borrowed then.
    ///
    /// # Errors
    ///
    /// How the layer ended, once it did.
    fn poll_accounted_beyond(
        &mut self,
        cx: &mut Context<'_>,
        offset: VarInt,
    ) -> Poll<Result<VarInt, LayerEndedError<Self::CloseCause>>>;
}

/// A borrowed share waits as the share does.
impl<E: RemoteFinalSize + ?Sized> RemoteFinalSize for &mut E {
    fn poll_final_size(
        &mut self,
        cx: &mut Context<'_>,
        known: Option<RemoteTermination>,
    ) -> Poll<Result<RemoteTermination, LayerEndedError<E::CloseCause>>> {
        (**self).poll_final_size(cx, known)
    }
}

/// A borrowed share tells and waits as the share does.
impl<E: AccountedEnd + ?Sized> AccountedEnd for &mut E {
    fn accounted_end(&self) -> Result<VarInt, LayerEndedError<E::CloseCause>> {
        (**self).accounted_end()
    }

    fn poll_accounted_beyond(
        &mut self,
        cx: &mut Context<'_>,
        offset: VarInt,
    ) -> Poll<Result<VarInt, LayerEndedError<E::CloseCause>>> {
        (**self).poll_accounted_beyond(cx, offset)
    }
}
