//! Abandoning reception: this side reads no more of the stream, and the
//! peer is asked to stop sending it.
//!
//! [`StreamReceiver::stop`] only asks the peer to stop, and leaves reading as
//! it is. [`StreamReceiver::abort_reading`] also ends reading, for an upper
//! protocol that gives up a stream whose reader the application still holds.
use super::{Committed, Reading, StreamReceiver};
use sakuya_stream_v1::receive::flow_control::ReceiveFlowControlPolicy;
use sakuya_stream_v1::receive::read::ReadError;
use sakuya_stream_v1::receive::remote_reset::RemoteResetFacts;
use sakuya_stream_v1::receive::termination::{ReceiveTerminationPolicy, TerminationEvent};
use sakuya_stream_v1::receive_buffer::StreamReceiveBuffer;
use sakuya_wire_v1::application_error::ApplicationErrorCode;

impl<C, Lc, F> StreamReceiver<C, Lc, F>
where
    C: StreamReceiveBuffer + ReceiveFlowControlPolicy + ReceiveTerminationPolicy<F>,
    F: RemoteResetFacts,
{
    /// Abandons reception with application error code `code`.
    ///
    /// - Where [`stop`](Self::stop) would install a request that the peer
    ///   stop sending, it is installed with `code`, and the receive
    ///   termination policy observes [`TerminationEvent::StopRequested`]. A
    ///   request installed before keeps its code, so the peer may see another
    ///   code than `code`; one the protocol no longer needs is not made.
    ///   Neither is a failure.
    /// - The data not read yet is dropped, and the reads from now on fail with
    ///   [`ReadError::Abandoned`], which carries `code`. A result that a read
    ///   returned already, the end of the stream or a terminal error, stays.
    ///   The policy observes [`TerminationEvent::ReadResultCommitted`].
    ///
    /// The receive direction keeps its protocol duties as after
    /// [`reader_dropped`](Self::reader_dropped). The caller wakes the reads
    /// that wait, and reports what the dropped data releases
    /// ([`report_release`](Self::report_release)). Once the layer ended,
    /// nothing happens.
    pub fn abort_reading(&mut self, code: ApplicationErrorCode) {
        if self.closed().is_some() {
            return;
        }
        if let Ok(true) = self.check_stop(code) {
            self.install_stop(code);
            self.notify_termination(TerminationEvent::StopRequested);
        }
        if let Reading::Committed(Committed::End { abandoned }) = &mut self.reading {
            abandoned.get_or_insert(code);
        } else if matches!(self.reading, Reading::Open) {
            self.commit_error(ReadError::Abandoned { code });
        }
    }
}
