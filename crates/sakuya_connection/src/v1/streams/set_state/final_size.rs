//! The waits for where a stream ends: what a receiving part keeps for those
//! who wait for the peer's final size or for its data to reach beyond an
//! offset, and what the two parts answer them.

use alloc::boxed::Box;
use core::{
    ops::ControlFlow,
    task::{Poll, Waker},
};

use sakuya_stream_sets::resets::StreamResets;
use sakuya_stream_v1::{
    connection::LayerEndedError,
    receive::remote_reset::RemoteResetFacts,
    receive_buffer::StreamReceiveBuffer,
    send::write::FlushError,
    send_options::urgency::SendUrgency,
    waker_registration::{WakerRegistration, WakerRegistry},
};
use sakuya_var_int::VarInt;

use super::{PartWaiters, ReaderWakes, ReceivingEnd, SendingEnd, WriterWakes};
use crate::v1::application_handles::stream::RemoteTermination;

/// The waits of a receiving part for where the stream ends, apart from those of
/// its readers: reading, abandoning it and asking the peer to stop leave them
/// as they are.
#[derive(Default)]
pub(super) struct EndWaits {
    termination: Option<TerminationWaits>,
    accounted: Option<AccountedWaits>,
}

/// Who waits for the peer's [`RemoteTermination`] to change.
struct TerminationWaits {
    /// The answer when they registered, which all of them know: who knows
    /// another is answered at once. Frames that change it take them all.
    known: Option<RemoteTermination>,
    /// Those with a registration of their own.
    waits: WakerRegistry,
    /// The waker the part keeps for a holder that keeps no registration, the
    /// borrowed half of a held stream; at most one.
    borrowed: PartWaiters,
}

/// Who waits for the accounted end to be beyond an offset.
struct AccountedWaits {
    /// The lowest offset one of them waits beyond: once the end is beyond it,
    /// all are woken, and those who wait for more register again.
    lowest: VarInt,
    /// As [`TerminationWaits::waits`].
    waits: WakerRegistry,
    /// As [`TerminationWaits::borrowed`].
    borrowed: PartWaiters,
}

impl<Lc, K, Rs: StreamResets, P> ReceivingEnd<Lc, K, Rs, P> {
    /// What the peer said of the end of its sending, as the receiving part
    /// keeps it: the facts of a reset, or else the final size of a FIN.
    fn remote_termination(&self) -> Option<RemoteTermination> {
        match self.receiver.remote_reset() {
            Some(reset) => Some(RemoteTermination::Reset {
                final_size: reset.final_size(),
                owed_end: reset.owed_end(),
            }),
            None => self
                .receiver
                .parts()
                .final_size()
                .map(|final_size| RemoteTermination::Fin { final_size }),
        }
    }

    /// The layer's end, once the part heard of it.
    fn not_ended(&self) -> Result<(), LayerEndedError<Lc>> {
        match self.receiver.closed() {
            Some(ended) => Err(ended.clone()),
            None => Ok(()),
        }
    }

    /// The peer's [`RemoteTermination`] once it differs from `known`, or else
    /// where to keep the waker of who waits for that.
    fn remote_termination_beyond(
        &mut self,
        known: Option<RemoteTermination>,
    ) -> ControlFlow<Result<RemoteTermination, LayerEndedError<Lc>>, &mut TerminationWaits> {
        if let Err(ended) = self.not_ended() {
            return ControlFlow::Break(Err(ended));
        }
        let current = self.remote_termination();
        if let Some(current) = current
            && Some(current) != known
        {
            return ControlFlow::Break(Ok(current));
        }
        let waits = self.end_waits.get_or_insert_default();
        let waits = waits.termination.get_or_insert_with(|| TerminationWaits {
            known: current,
            waits: WakerRegistry::default(),
            borrowed: PartWaiters::new(),
        });
        debug_assert!(waits.known == current, "a change takes those who wait");
        ControlFlow::Continue(waits)
    }

    /// The peer's [`RemoteTermination`] once it differs from `known`; while it
    /// does not, `waker` is registered in `registration`, which must be empty.
    pub(in crate::v1::streams) fn poll_remote_final_size(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        waker: &Waker,
        known: Option<RemoteTermination>,
    ) -> Poll<Result<RemoteTermination, LayerEndedError<Lc>>> {
        debug_assert!(registration.is_none(), "dropped under no lock of the set");
        match self.remote_termination_beyond(known) {
            ControlFlow::Break(answer) => Poll::Ready(answer),
            ControlFlow::Continue(waits) => {
                *registration = Some(waits.waits.register(waker));
                Poll::Pending
            }
        }
    }

    /// [`poll_remote_final_size`](Self::poll_remote_final_size) for a holder
    /// that keeps no registration: the part keeps `waker` while there is no
    /// answer, until the next such poll or until it is given up. Also returns
    /// the one kept before, for the caller to drop once it let the part go.
    pub(in crate::v1::streams) fn poll_borrowed_remote_final_size(
        &mut self,
        waker: &Waker,
        known: Option<RemoteTermination>,
    ) -> (
        Poll<Result<RemoteTermination, LayerEndedError<Lc>>>,
        PartWaiters,
    ) {
        let kept = self.end_waits.as_mut();
        let kept = kept.and_then(|waits| waits.termination.as_mut());
        let earlier = kept.map_or_default(|waits| core::mem::take(&mut waits.borrowed));
        let polled = match self.remote_termination_beyond(known) {
            ControlFlow::Break(answer) => Poll::Ready(answer),
            ControlFlow::Continue(waits) => {
                waits.borrowed.push(waker.clone());
                Poll::Pending
            }
        };
        (polled, earlier)
    }

    /// The accounted end, while the layer has not ended.
    pub(in crate::v1::streams) fn accounted_end(&self) -> Result<VarInt, LayerEndedError<Lc>> {
        self.not_ended()?;
        Ok(self.receiver.parts().accounted_end())
    }

    /// The accounted end once it is beyond `offset`, or else where to keep
    /// the waker of who waits for that.
    fn accounted_beyond(
        &mut self,
        offset: VarInt,
    ) -> ControlFlow<Result<VarInt, LayerEndedError<Lc>>, &mut AccountedWaits> {
        match self.accounted_end() {
            Ok(accounted) if accounted <= offset => {}
            answer => return ControlFlow::Break(answer),
        }
        let waits = self.end_waits.get_or_insert_default();
        let waits = waits.accounted.get_or_insert_with(|| AccountedWaits {
            lowest: offset,
            waits: WakerRegistry::default(),
            borrowed: PartWaiters::new(),
        });
        waits.lowest = waits.lowest.min(offset);
        ControlFlow::Continue(waits)
    }

    /// The accounted end once it is beyond `offset`; while it is not, `waker`
    /// is registered in `registration`, which must be empty.
    pub(in crate::v1::streams) fn poll_accounted_beyond(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        waker: &Waker,
        offset: VarInt,
    ) -> Poll<Result<VarInt, LayerEndedError<Lc>>> {
        debug_assert!(registration.is_none(), "dropped under no lock of the set");
        match self.accounted_beyond(offset) {
            ControlFlow::Break(answer) => Poll::Ready(answer),
            ControlFlow::Continue(waits) => {
                *registration = Some(waits.waits.register(waker));
                Poll::Pending
            }
        }
    }

    /// [`poll_accounted_beyond`](Self::poll_accounted_beyond) as
    /// [`poll_borrowed_remote_final_size`](Self::poll_borrowed_remote_final_size).
    pub(in crate::v1::streams) fn poll_borrowed_accounted_beyond(
        &mut self,
        waker: &Waker,
        offset: VarInt,
    ) -> (Poll<Result<VarInt, LayerEndedError<Lc>>>, PartWaiters) {
        let kept = self.end_waits.as_mut();
        let kept = kept.and_then(|waits| waits.accounted.as_mut());
        let earlier = kept.map_or_default(|waits| core::mem::take(&mut waits.borrowed));
        let polled = match self.accounted_beyond(offset) {
            ControlFlow::Break(answer) => Poll::Ready(answer),
            ControlFlow::Continue(waits) => {
                waits.borrowed.push(waker.clone());
                Poll::Pending
            }
        };
        (polled, earlier)
    }

    /// Move into `wakes` those whose wait a frame of the peer may have ended.
    pub(super) fn take_changed_end_waits(&mut self, wakes: &mut ReaderWakes) {
        if self.end_waits.is_none() {
            return;
        }
        let current = self.remote_termination();
        let accounted = self.receiver.parts().accounted_end();
        let Some(waits) = &mut self.end_waits else {
            return;
        };
        if let Some(changed) = waits
            .termination
            .take_if(|termination| termination.known != current)
        {
            wakes.wake_readers(changed.borrowed);
            wakes.wake_also(Some(changed.waits));
        }
        if let Some(passed) = waits.accounted.take_if(|beyond| accounted > beyond.lowest) {
            wakes.wake_readers(passed.borrowed);
            wakes.wake_also(Some(passed.waits));
        }
    }

    /// The wakers of everyone who waits on this part, readers or not, to be
    /// woken or dropped by the caller once it let the part's lock go: the
    /// layer ended, the driver panicked, or the last handle gave the part up.
    pub(in crate::v1::streams) fn take_every_waiter(&mut self) -> ReaderWakes {
        let mut wakes = self.take_readers();
        if let Some(waits) = self.end_waits.take() {
            let EndWaits {
                termination,
                accounted,
            } = *waits;
            if let Some(termination) = termination {
                wakes.wake_readers(termination.borrowed);
                wakes.wake_also(Some(termination.waits));
            }
            if let Some(accounted) = accounted {
                wakes.wake_readers(accounted.borrowed);
                wakes.wake_also(Some(accounted.waits));
            }
        }
        wakes
    }
}

/// What a receiving part keeps of these waits, made with the first of them.
pub(super) type KeptEndWaits = Option<Box<EndWaits>>;

impl<Lc, K, Rs: StreamResets, P> SendingEnd<Lc, K, Rs, P>
where
    P: Clone + PartialEq + Default + SendUrgency,
{
    /// The final size of the sending, once its end is committed; while it is
    /// not, `waker` is registered in `registration`, which must be empty.
    pub(in crate::v1::streams) fn poll_local_final_size(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        waker: &Waker,
    ) -> Poll<Result<VarInt, LayerEndedError<Lc>>> {
        debug_assert!(registration.is_none(), "dropped under no lock of the set");
        match self.local_final_size() {
            Some(answer) => Poll::Ready(answer),
            None => {
                let waits = self.final_size_waits.get_or_insert_default();
                *registration = Some(waits.register(waker));
                Poll::Pending
            }
        }
    }

    /// [`poll_local_final_size`](Self::poll_local_final_size) for a holder
    /// that keeps no registration: the part keeps `waker` while there is no
    /// answer, until the next such poll or until it is given up. Also returns
    /// the one kept before, for the caller to drop once it let the part go.
    pub(in crate::v1::streams) fn poll_borrowed_local_final_size(
        &mut self,
        waker: &Waker,
    ) -> (Poll<Result<VarInt, LayerEndedError<Lc>>>, PartWaiters) {
        let earlier = core::mem::take(&mut self.borrowed_final_size_wait);
        let polled = match self.local_final_size() {
            Some(answer) => Poll::Ready(answer),
            None => {
                self.borrowed_final_size_wait.push(waker.clone());
                Poll::Pending
            }
        };
        (polled, earlier)
    }

    /// The final size once the end is committed, or the layer's end; `None`
    /// while there is neither.
    fn local_final_size(&mut self) -> Option<Result<VarInt, LayerEndedError<Lc>>> {
        if let Err(FlushError::LayerEnded { source }) = self.sender.flush() {
            return Some(Err(source));
        }
        self.sender.end_state().final_size().map(Ok)
    }

    /// After a change of the part: have those who wait for its final size
    /// woken, through `wakes`, once it is fixed.
    pub(super) fn wake_final_size_waits(&mut self, wakes: &mut WriterWakes) {
        let waited = self.final_size_waits.is_some() || !self.borrowed_final_size_wait.is_empty();
        if waited && self.sender.end_state().final_size().is_some() {
            wakes.wake_registered(self.final_size_waits.take());
            wakes.wake(&mut self.borrowed_final_size_wait);
        }
    }
}

impl<Lc, K, Rs: StreamResets, P> SendingEnd<Lc, K, Rs, P> {
    /// Have everyone who waits on this part woken, through `wakes`: the layer
    /// ended or the driver panicked.
    pub(in crate::v1::streams) fn wake_every_waiter(&mut self, wakes: &mut WriterWakes) {
        self.wake_writers(wakes);
        wakes.wake_registered(self.final_size_waits.take());
        wakes.wake(&mut self.borrowed_final_size_wait);
    }
}
