//! Direction-local observations. The caller releases replaced tasks after
//! unlocking the direction, through the connection's notification queue.
use super::{OnPanic, ReaderWakes, ReceivingEnd, SendingEnd, WaitSlot, WriterWakes};
use crate::v1::application_handles::stream::ObservationPoll;
use crate::v1::application_handles::stream::{
    PeerReceiveResult, PeerReceiveTarget, SendProgress, SendTarget,
};
use core::task::{Poll, Waker};
use sakuya_stream_sets::resets::StreamResets;
use sakuya_stream_v1::{
    connection::LayerEndedError, receive::remote_reset::RemoteResetFacts,
    receive_buffer::StreamReceiveBuffer, send::local_reset::LocalResetTarget,
    send_options::urgency::SendUrgency,
};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::application_error::ApplicationErrorCode;

pub(super) struct ReceiveWait {
    target: PeerReceiveTarget,
    task: Waker,
}
pub(super) struct SendWait {
    target: SendTarget,
    task: Waker,
}

impl<Lc, K, Rs: StreamResets, P> ReceivingEnd<Lc, K, Rs, P> {
    fn update_lowest(&mut self) {
        self.lowest = self
            .observers
            .iter()
            .filter_map(|wait| match wait.target {
                PeerReceiveTarget::Beyond(offset) => Some(offset),
                _ => None,
            })
            .min();
    }
    pub(in crate::v1::streams) fn withdraw_peer(
        &mut self,
        slot: &mut Option<WaitSlot>,
    ) -> Option<Waker> {
        let wait = self.observers.withdraw(slot)?;
        if let PeerReceiveTarget::Beyond(offset) = wait.target
            && self.lowest == Some(offset)
        {
            self.update_lowest();
        }
        Some(wait.task)
    }
    pub(in crate::v1::streams) fn poll_peer(
        &mut self,
        slot: &mut Option<WaitSlot>,
        task: &Waker,
        target: PeerReceiveTarget,
        old: &mut Option<Waker>,
    ) -> ObservationPoll<PeerReceiveResult<Rs::Remote>, Lc> {
        let answer = self.receiver.observe_peer(target);
        *old = if answer.is_pending() {
            let reserved = self.observers.reserve(slot);
            let previous = self.observers.keep(
                reserved,
                ReceiveWait {
                    target,
                    task: task.clone(),
                },
            );
            if previous.is_some() {
                self.update_lowest()
            } else if let PeerReceiveTarget::Beyond(offset) = target {
                self.lowest = Some(self.lowest.map_or(offset, |prior| prior.min(offset)));
            }
            previous.map(|w| w.task)
        } else {
            self.withdraw_peer(slot)
        };
        answer
    }
    pub(in crate::v1::streams) fn accounted_end(&self) -> Result<VarInt, LayerEndedError<Lc>> {
        Ok(self.receiver.peer_receive_state()?.accounted_end())
    }
    pub(in crate::v1::streams) fn reading_ended(&self) -> Result<bool, LayerEndedError<Lc>> {
        self.receiver.peer_receive_state()?;
        Ok(self.receiver.is_reading_ended())
    }
    fn owed_end(&self) -> Option<VarInt> {
        self.receiver.remote_reset().map(|reset| reset.owed_end())
    }

    fn collect_observers(&mut self, wakes: &mut ReaderWakes, was_open: bool, owed: Option<VarInt>) {
        if self.observers.is_empty() {
            return;
        }
        let size_fixed = was_open && self.receiver.parts().final_size().is_some();
        let reset_changed = owed != self.owed_end();
        let frozen = self.receiver.is_terminal();
        let advanced = self
            .lowest
            .is_some_and(|offset| self.receiver.parts().accounted_end() > offset);
        if !(size_fixed || reset_changed || frozen || advanced) {
            return;
        }
        let ready = self.observers.take_where(|wait| {
            let affected = match wait.target {
                PeerReceiveTarget::Beyond(_) => advanced || size_fixed,
                PeerReceiveTarget::FinalSize => size_fixed,
                PeerReceiveTarget::Reset(_) => reset_changed || frozen,
            };
            affected && self.receiver.observe_peer(wait.target).is_ready()
        });
        if !ready.is_empty() {
            self.update_lowest();
            wakes.wake_readers(ready.into_iter().map(|w| w.task).collect());
        }
    }

    // Frames, reads (including errors), abandonment and local STOP exposure
    // use the same filter, including when a publisher unwinds.
    pub(in crate::v1::streams) fn changing<R>(
        &mut self,
        wakes: &mut ReaderWakes,
        change: impl FnOnce(&mut Self, &mut ReaderWakes) -> R,
    ) -> R {
        if self.observers.is_empty() {
            return change(self, wakes);
        }
        let was_open = self.receiver.parts().final_size().is_none();
        let owed = self.owed_end();
        let mut guard = OnPanic::new((self, wakes), |(end, wakes)| {
            end.collect_observers(wakes, was_open, owed);
        });
        let (end, wakes) = guard.held();
        change(end, wakes)
    }

    pub(in crate::v1::streams) fn take_every_waiter(&mut self) -> ReaderWakes {
        let mut wakes = self.take_readers();
        self.lowest = None;
        wakes.wake_readers(self.observers.take().map(|w| w.task).collect());
        wakes
    }
}

impl<Lc, K, Rs: StreamResets, P> SendingEnd<Lc, K, Rs, P> {
    pub(in crate::v1::streams) fn withdraw_send(
        &mut self,
        slot: &mut Option<WaitSlot>,
    ) -> Option<Waker> {
        self.send_waits.withdraw(slot).map(|w| w.task)
    }
    pub(in crate::v1::streams) fn withdraw_stop(
        &mut self,
        slot: &mut Option<WaitSlot>,
    ) -> Option<Waker> {
        self.stop_waits.withdraw(slot)
    }
    pub(in crate::v1::streams) fn wake_every_waiter(&mut self, wakes: &mut WriterWakes) {
        self.wake_writers(wakes);
        wakes.wake(
            &mut self
                .send_waits
                .take()
                .map(|w| w.task)
                .chain(self.stop_waits.take())
                .collect(),
        );
    }
    pub(super) fn discard_sender_waits(&mut self, wakes: &mut WriterWakes) {
        wakes.let_go(
            &mut self
                .send_waits
                .take()
                .map(|w| w.task)
                .chain(self.stop_waits.take())
                .collect(),
        );
    }
}

fn reached<R>(progress: &SendProgress<R>, target: SendTarget) -> bool {
    match progress {
        SendProgress::Open => false,
        SendProgress::Fixed { .. } => target == SendTarget::FinalSize,
        SendProgress::Confirmed { .. } => true,
    }
}
impl<Lc, K, Rs: StreamResets, P: Clone + Default + PartialEq + SendUrgency>
    SendingEnd<Lc, K, Rs, P>
{
    pub(in crate::v1::streams) fn poll_send(
        &mut self,
        slot: &mut Option<WaitSlot>,
        task: &Waker,
        target: SendTarget,
        old: &mut Option<Waker>,
    ) -> ObservationPoll<SendProgress<<Rs::Local as LocalResetTarget>::Confirmed>, Lc> {
        let progress = self.sender.send_progress()?;
        if reached(&progress, target) {
            *old = self.withdraw_send(slot);
            Poll::Ready(Ok(progress))
        } else {
            let reserved = self.send_waits.reserve(slot);
            *old = self
                .send_waits
                .keep(
                    reserved,
                    SendWait {
                        target,
                        task: task.clone(),
                    },
                )
                .map(|w| w.task);
            Poll::Pending
        }
    }
    pub(in crate::v1::streams) fn poll_stopped(
        &mut self,
        slot: &mut Option<WaitSlot>,
        task: &Waker,
        old: &mut Option<Waker>,
    ) -> Poll<Result<Option<ApplicationErrorCode>, LayerEndedError<Lc>>> {
        let result = self.sender.stopped();
        *old = if result.is_pending() {
            let reserved = self.stop_waits.reserve(slot);
            self.stop_waits.keep(reserved, task.clone())
        } else {
            self.withdraw_stop(slot)
        };
        result
    }
    pub(super) fn collect_sender_waits(&mut self, wakes: &mut WriterWakes) {
        if !self.send_waits.is_empty() {
            let progress = self.sender.send_progress();
            let ready = self.send_waits.take_where(|w| {
                progress.as_ref().is_ok_and(|p| reached(p, w.target)) || progress.is_err()
            });
            wakes.wake(&mut ready.into_iter().map(|w| w.task).collect());
        }
        if !self.stop_waits.is_empty() && self.sender.stopped().is_ready() {
            wakes.wake(&mut self.stop_waits.take().collect());
        }
    }
}
