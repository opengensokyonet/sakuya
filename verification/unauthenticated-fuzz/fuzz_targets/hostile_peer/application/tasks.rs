//! Real-`Waker` task wrappers and per-role application state machines.

use core::{
    future::{Future, poll_fn},
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::{Buf as _, Bytes};
use nitori_io::{
    ChunkSegment, PollWriteExt as _, ReadChunkHostExt as _, ReceiveItemHostExt as _,
    calls::SendHostExt as _,
};
use sakuya_connection::{
    prelude::*, v1::application_handles::established_layer::EstablishedLayerHandle,
};
use sakuya_connection_datagram::application::Datagrams;
use sakuya_connection_reset_stream_at::ResetStreamAt as _;
use sakuya_var_int::VarInt;
use sakuya_wire_v1::application_error::ApplicationErrorCode;

use super::super::{
    frames::stream_pattern_byte,
    harness::{ClientComp, ServerComp, SharedConn, WakeFlag},
    memory,
};

pub(super) const MAX_WRITERS: usize = 10;
pub(super) const MAX_READERS: usize = 10;
pub(super) const MAX_PENDING_OPENS: usize = 4;
pub(super) const MAX_DG_TICKETS: usize = 12;
pub(super) const MAX_PATH_WAITS: usize = 4;

/// A suspended future paired with its own real `WakeFlag`.
pub(super) struct WokenTask<T> {
    fut: Pin<Box<dyn Future<Output = T>>>,
    wake: WakeFlag,
    /// Set once the future has been polled at least once and returned `Pending`.
    parked: bool,
}

impl<T> WokenTask<T> {
    pub(super) fn new(fut: impl Future<Output = T> + 'static) -> Self {
        memory::paused(|| Self {
            fut: Box::pin(fut),
            wake: WakeFlag::new(true),
            parked: false,
        })
    }

    /// Polls the future ONLY if its `WakeFlag` is set.
    pub(super) fn poll_if_woken(&mut self) -> Option<T> {
        if !self.wake.take() {
            return None;
        }
        let waker = self.wake.waker();
        let mut cx = Context::from_waker(&waker);
        match memory::running(|| self.fut.as_mut().poll(&mut cx)) {
            Poll::Ready(out) => Some(out),
            Poll::Pending => {
                self.parked = true;
                None
            }
        }
    }

    /// Verifies R3 after the connection has closed: any parked task MUST have
    /// been woken by a real `Waker` and MUST resolve to `Poll::Ready` now.
    pub(super) fn assert_finishes_on_close(mut self, label: &str) -> T {
        if self.parked {
            assert!(
                self.wake.take(),
                "R3 missed wakeup: parked application task '{label}' was NOT woken when connection closed"
            );
        }
        let waker = self.wake.waker();
        let mut cx = Context::from_waker(&waker);
        match memory::running(|| self.fut.as_mut().poll(&mut cx)) {
            Poll::Ready(out) => out,
            Poll::Pending => {
                panic!(
                    "R3 hang: parked application task '{label}' returned Pending after connection closed"
                )
            }
        }
    }
}

/// Generic per-role application state (instantiated for `ServerComp` and `ClientComp`).
pub(super) struct RoleApp<L, W, R, DgSend, DgRead, DgTicket> {
    pub(super) layer: L,
    pub(super) accept_bi: Option<WokenTask<Option<(W, R)>>>,
    pub(super) accept_uni: Option<WokenTask<Option<R>>>,
    pub(super) pending_open_bi: Vec<WokenTask<Option<(W, R)>>>,
    pub(super) pending_open_uni: Vec<WokenTask<Option<W>>>,
    pub(super) writers: Vec<WriterSlot<W>>,
    pub(super) readers: Vec<ReaderSlot<R>>,
    pub(super) dg_writer: DgSend,
    pub(super) dg_reader: DgRead,
    pub(super) dg_recv_wait: Option<WokenTask<Option<Bytes>>>,
    pub(super) dg_tickets: Vec<DgTicket>,
    /// Optional path-validation and sending-stopped waits (checked for R3 wakeup).
    pub(super) path_waits: Vec<WokenTask<()>>,
    /// Valid DATAGRAM payloads sent by the peer (for end-to-end payload integrity).
    pub(super) expected_dgs: Vec<Bytes>,
    /// Whether to verify stream bytes and DATAGRAM payloads against deterministic peer patterns.
    pub(super) verify_payload: bool,
    /// Statistics for diagnostics / memory bounds.
    pub total_bytes_read: usize,
    pub total_dgs_read: usize,
}

pub(super) struct TrackedReader<R> {
    pub(super) reader: R,
    pub(super) stream_id: u64,
    pub(super) read_offset: u64,
}

pub(super) enum WriterSlot<W> {
    Idle(W),
    /// Suspended write holding the writer until flow control opens or connection ends.
    Writing(WokenTask<(W, bool)>),
    /// Suspended `all_acknowledged` or `reliable_acknowledged` wait.
    AwaitingAck(WokenTask<(W, bool)>),
}

pub(super) enum ReaderSlot<R> {
    Idle(TrackedReader<R>),
    /// Suspended `read_chunk_unpin` holding the reader until data/EOF/reset/close.
    Reading(WokenTask<(TrackedReader<R>, Option<usize>)>),
}

pub(super) type ServerLayer = EstablishedLayerHandle<SharedConn<ServerComp>>;
pub(super) type ClientLayer = EstablishedLayerHandle<SharedConn<ClientComp>>;

pub(super) type ServerWriter = sakuya_connection::v1::application_handles::stream::StreamWriter<
    <ServerLayer as OpenStreams>::SendStream,
>;
pub(super) type ServerReader = <ServerLayer as OpenStreams>::ReceiveStream;
pub(super) type ServerDgWriter = sakuya_connection_datagram::application::DatagramWriter<
    <ServerLayer as Datagrams>::SendCapability,
>;
pub(super) type ServerDgReader = <ServerLayer as Datagrams>::Reader;
pub(super) type ServerDgTicket = <<ServerLayer as Datagrams>::SendCapability as sakuya_connection_datagram::application::DatagramSend>::Ticket;

pub(super) type ClientWriter = sakuya_connection::v1::application_handles::stream::StreamWriter<
    <ClientLayer as OpenStreams>::SendStream,
>;
pub(super) type ClientReader = <ClientLayer as OpenStreams>::ReceiveStream;
pub(super) type ClientDgWriter = sakuya_connection_datagram::application::DatagramWriter<
    <ClientLayer as Datagrams>::SendCapability,
>;
pub(super) type ClientDgReader = <ClientLayer as Datagrams>::Reader;
pub(super) type ClientDgTicket = <<ClientLayer as Datagrams>::SendCapability as sakuya_connection_datagram::application::DatagramSend>::Ticket;

/// Concrete macro generating the identical RoleApp methods for both Server and
/// Client without fighting associated-type projection noise on `nitori_io` traits.
macro_rules! impl_role_app {
    ($layer:ty, $writer:ty, $reader:ty, $dg_writer:ty, $dg_reader:ty, $dg_ticket:ty) => {
        impl RoleApp<$layer, $writer, $reader, $dg_writer, $dg_reader, $dg_ticket> {
            pub(super) fn arm_acceptors(&mut self) {
                if self.accept_bi.is_none() {
                    let fut = memory::running(|| self.layer.accept_bi());
                    let mut task = WokenTask::new(async move { fut.await.ok() });
                    match task.poll_if_woken() {
                        Some(Some((w, r))) => {
                            self.push_writer(w);
                            self.push_reader(r);
                        }
                        Some(None) => {}
                        None => self.accept_bi = Some(task),
                    }
                }
                if self.accept_uni.is_none() {
                    let fut = memory::running(|| self.layer.accept_uni());
                    let mut task = WokenTask::new(async move { fut.await.ok() });
                    match task.poll_if_woken() {
                        Some(Some(r)) => self.push_reader(r),
                        Some(None) => {}
                        None => self.accept_uni = Some(task),
                    }
                }
            }

            fn push_writer(&mut self, w: $writer) {
                if self.writers.len() < MAX_WRITERS {
                    memory::paused(|| self.writers.push(WriterSlot::Idle(w)));
                } else {
                    drop(w);
                }
            }

            fn push_reader(&mut self, r: $reader) {
                if self.readers.len() < MAX_READERS {
                    let stream_id = r.stream_id().get().get();
                    memory::paused(|| {
                        self.readers.push(ReaderSlot::Idle(TrackedReader {
                            reader: r,
                            stream_id,
                            read_offset: 0,
                        }));
                    });
                } else {
                    drop(r);
                }
            }

            pub(super) fn poll_woken(&mut self) {
                // Acceptors: re-arm if a stream was accepted.
                for _ in 0..4 {
                    let mut accepted = false;
                    if let Some(task) = self.accept_bi.as_mut()
                        && let Some(res) = task.poll_if_woken()
                    {
                        self.accept_bi = None;
                        if let Some((w, r)) = res {
                            self.push_writer(w);
                            self.push_reader(r);
                            accepted = true;
                            let fut = memory::running(|| self.layer.accept_bi());
                            let mut next = WokenTask::new(async move { fut.await.ok() });
                            match next.poll_if_woken() {
                                Some(Some((w2, r2))) => {
                                    self.push_writer(w2);
                                    self.push_reader(r2);
                                }
                                Some(None) => {}
                                None => self.accept_bi = Some(next),
                            }
                        }
                    }
                    if let Some(task) = self.accept_uni.as_mut()
                        && let Some(res) = task.poll_if_woken()
                    {
                        self.accept_uni = None;
                        if let Some(r) = res {
                            self.push_reader(r);
                            accepted = true;
                            let fut = memory::running(|| self.layer.accept_uni());
                            let mut next = WokenTask::new(async move { fut.await.ok() });
                            match next.poll_if_woken() {
                                Some(Some(r2)) => self.push_reader(r2),
                                Some(None) => {}
                                None => self.accept_uni = Some(next),
                            }
                        }
                    }
                    if !accepted {
                        break;
                    }
                }

                // Pending open waits.
                let mut i = 0;
                while i < self.pending_open_bi.len() {
                    if let Some(res) = self.pending_open_bi[i].poll_if_woken() {
                        self.pending_open_bi.swap_remove(i);
                        if let Some((w, r)) = res {
                            self.push_writer(w);
                            self.push_reader(r);
                        }
                    } else {
                        i += 1;
                    }
                }
                let mut i = 0;
                while i < self.pending_open_uni.len() {
                    if let Some(res) = self.pending_open_uni[i].poll_if_woken() {
                        self.pending_open_uni.swap_remove(i);
                        if let Some(w) = res {
                            self.push_writer(w);
                        }
                    } else {
                        i += 1;
                    }
                }

                // Suspended writes & ack waits.
                for slot in &mut self.writers {
                    match slot {
                        WriterSlot::Idle(_) => {}
                        WriterSlot::Writing(task) => {
                            if let Some((w, _ok)) = task.poll_if_woken() {
                                *slot = WriterSlot::Idle(w);
                            }
                        }
                        WriterSlot::AwaitingAck(task) => {
                            if let Some((w, _ok)) = task.poll_if_woken() {
                                *slot = WriterSlot::Idle(w);
                            }
                        }
                    }
                }

                // Suspended reads.
                for slot in &mut self.readers {
                    if let ReaderSlot::Reading(task) = slot
                        && let Some((r, got)) = task.poll_if_woken()
                    {
                        if let Some(n) = got {
                            self.total_bytes_read = self.total_bytes_read.saturating_add(n);
                        }
                        *slot = ReaderSlot::Idle(r);
                    }
                }

                // Suspended datagram recv.
                if let Some(task) = self.dg_recv_wait.as_mut()
                    && let Some(got) = task.poll_if_woken()
                {
                    self.dg_recv_wait = None;
                    if let Some(payload) = got {
                        self.verify_received_datagram(&payload);
                        self.total_dgs_read = self.total_dgs_read.saturating_add(1);
                    }
                }

                // Path waits.
                let mut i = 0;
                while i < self.path_waits.len() {
                    if self.path_waits[i].poll_if_woken().is_some() {
                        self.path_waits.swap_remove(i);
                    } else {
                        i += 1;
                    }
                }
            }

            pub(super) fn try_open_stream(&mut self, bidi: bool) {
                if bidi {
                    if let Ok((w, r)) = memory::running(|| self.layer.try_open_bi()) {
                        self.push_writer(w);
                        self.push_reader(r);
                    }
                } else if let Ok(w) = memory::running(|| self.layer.try_open_uni()) {
                    self.push_writer(w);
                }
            }

            pub(super) fn start_open_stream_wait(&mut self, bidi: bool) {
                if bidi {
                    if self.pending_open_bi.len() >= MAX_PENDING_OPENS {
                        return;
                    }
                    let fut = memory::running(|| self.layer.open_bi());
                    let mut task = WokenTask::new(async move { fut.await.ok() });
                    if let Some(res) = task.poll_if_woken() {
                        if let Some((w, r)) = res {
                            self.push_writer(w);
                            self.push_reader(r);
                        }
                    } else {
                        memory::paused(|| self.pending_open_bi.push(task));
                    }
                } else {
                    if self.pending_open_uni.len() >= MAX_PENDING_OPENS {
                        return;
                    }
                    let fut = memory::running(|| self.layer.open_uni());
                    let mut task = WokenTask::new(async move { fut.await.ok() });
                    if let Some(res) = task.poll_if_woken() {
                        if let Some(w) = res {
                            self.push_writer(w);
                        }
                    } else {
                        memory::paused(|| self.pending_open_uni.push(task));
                    }
                }
            }

            pub(super) fn cancel_open_stream_wait(&mut self, bidi: bool) {
                if bidi {
                    let _ = self.pending_open_bi.pop();
                } else {
                    let _ = self.pending_open_uni.pop();
                }
            }

            pub(super) fn write_stream(&mut self, idx: usize, len: usize, fill: u8) {
                if self.writers.is_empty() {
                    return;
                }
                let i = idx % self.writers.len();
                if !matches!(self.writers[i], WriterSlot::Idle(_)) {
                    return;
                }
                let WriterSlot::Idle(mut w) = self.writers.swap_remove(i) else {
                    unreachable!();
                };
                let data = memory::paused(|| Bytes::from(vec![fill; len]));
                let mut task = WokenTask::new(async move {
                    let mut buf = data;
                    let res = poll_fn(|cx| Pin::new(&mut w).poll_write(cx, &mut buf, &())).await;
                    (w, res.is_ok())
                });
                if let Some((w, _)) = task.poll_if_woken() {
                    memory::paused(|| self.writers.push(WriterSlot::Idle(w)));
                } else {
                    memory::paused(|| self.writers.push(WriterSlot::Writing(task)));
                }
            }

            pub(super) fn cancel_write(&mut self, idx: usize) {
                if self.writers.is_empty() {
                    return;
                }
                let i = idx % self.writers.len();
                if !matches!(self.writers[i], WriterSlot::Idle(_)) {
                    // Dropping a suspended write/ack future tests waker withdrawal.
                    let slot = self.writers.swap_remove(i);
                    drop(slot);
                }
            }

            pub(super) fn close_or_reset_writer(
                &mut self,
                idx: usize,
                kind: u8,
                code: u32,
                reliable_size: u64,
            ) {
                if self.writers.is_empty() {
                    return;
                }
                let i = idx % self.writers.len();
                let app_code = ApplicationErrorCode::new(VarInt::from_u32(code));
                match kind % 5 {
                    0 => {
                        if let WriterSlot::Idle(w) = &mut self.writers[i] {
                            let _ = memory::running(|| w.close());
                        }
                    }
                    1 => {
                        if let WriterSlot::Idle(w) = &mut self.writers[i] {
                            let _ = memory::running(|| w.reset(app_code));
                        }
                    }
                    2 => {
                        if let WriterSlot::Idle(w) = &mut self.writers[i]
                            && let Ok(rs) = VarInt::try_from(reliable_size)
                        {
                            let _ = memory::running(|| w.reset_at(app_code, rs));
                        }
                    }
                    3 => {
                        if matches!(self.writers[i], WriterSlot::Idle(_)) {
                            let WriterSlot::Idle(mut w) = self.writers.swap_remove(i) else {
                                unreachable!();
                            };
                            let mut task = WokenTask::new(async move {
                                let ok = w.all_acknowledged().await.is_ok();
                                (w, ok)
                            });
                            if let Some((w, _)) = task.poll_if_woken() {
                                memory::paused(|| self.writers.push(WriterSlot::Idle(w)));
                            } else {
                                memory::paused(|| self.writers.push(WriterSlot::AwaitingAck(task)));
                            }
                        }
                    }
                    _ => {
                        if matches!(self.writers[i], WriterSlot::Idle(_)) {
                            let WriterSlot::Idle(mut w) = self.writers.swap_remove(i) else {
                                unreachable!();
                            };
                            let mut task = WokenTask::new(async move {
                                let ok = w.reliable_acknowledged().await.is_ok();
                                (w, ok)
                            });
                            if let Some((w, _)) = task.poll_if_woken() {
                                memory::paused(|| self.writers.push(WriterSlot::Idle(w)));
                            } else {
                                memory::paused(|| self.writers.push(WriterSlot::AwaitingAck(task)));
                            }
                        }
                    }
                }
            }

            pub(super) fn drop_writer(&mut self, idx: usize) {
                if !self.writers.is_empty() {
                    let i = idx % self.writers.len();
                    let w = self.writers.swap_remove(i);
                    drop(w);
                }
            }

            pub(super) fn read_stream(&mut self, idx: usize, max_bytes: usize) {
                if self.readers.is_empty() {
                    return;
                }
                let i = idx % self.readers.len();
                if !matches!(self.readers[i], ReaderSlot::Idle(_)) {
                    return;
                }
                let ReaderSlot::Idle(mut tr) = self.readers.swap_remove(i) else {
                    unreachable!();
                };
                let verify = self.verify_payload;
                let max = NonZeroUsize::new(max_bytes.max(1)).expect("non-zero");
                let mut task = WokenTask::new(async move {
                    let got = match tr.reader.read_chunk_unpin(max).await {
                        Ok(Some(ChunkSegment { mut chunk, .. })) => {
                            let n = chunk.remaining();
                            while chunk.has_remaining() {
                                let slice = chunk.chunk();
                                if verify {
                                    for (k, &b) in slice.iter().enumerate() {
                                        let off = tr.read_offset + (k as u64);
                                        let exp = stream_pattern_byte(tr.stream_id, off);
                                        assert_eq!(
                                            b, exp,
                                            "R5 integrity violation: stream {} byte mismatch at offset {off}",
                                            tr.stream_id
                                        );
                                    }
                                }
                                let step = slice.len();
                                tr.read_offset = tr.read_offset.saturating_add(step as u64);
                                chunk.advance(step);
                            }
                            Some(n)
                        }
                        _ => None,
                    };
                    (tr, got)
                });
                if let Some((tr, got)) = task.poll_if_woken() {
                    if let Some(n) = got {
                        self.total_bytes_read = self.total_bytes_read.saturating_add(n);
                    }
                    memory::paused(|| self.readers.push(ReaderSlot::Idle(tr)));
                } else {
                    memory::paused(|| self.readers.push(ReaderSlot::Reading(task)));
                }
            }

            pub(super) fn stop_or_abort_reader(&mut self, idx: usize, abort: bool, code: u32) {
                if self.readers.is_empty() {
                    return;
                }
                let i = idx % self.readers.len();
                let app_code = ApplicationErrorCode::new(VarInt::from_u32(code));
                if let ReaderSlot::Idle(tr) = &mut self.readers[i] {
                    memory::running(|| {
                        if abort {
                            tr.reader.abort_reading(app_code);
                        } else {
                            let _ = tr.reader.stop(app_code);
                        }
                    });
                }
            }

            pub(super) fn drop_reader(&mut self, idx: usize) {
                if !self.readers.is_empty() {
                    let i = idx % self.readers.len();
                    let r = self.readers.swap_remove(i);
                    drop(r);
                }
            }

            pub(super) fn send_datagram(&mut self, payload: Bytes, keep_ticket: bool) {
                let sent = memory::running(|| self.dg_writer.sync_send_unpin(payload, ()));
                if let Ok(ticket) = sent
                    && keep_ticket
                    && self.dg_tickets.len() < MAX_DG_TICKETS
                {
                    memory::paused(|| self.dg_tickets.push(ticket));
                }
            }

            pub(super) fn act_datagram_ticket(&mut self, idx: usize, withdraw: bool) {
                if self.dg_tickets.is_empty() {
                    return;
                }
                let i = idx % self.dg_tickets.len();
                let ticket = self.dg_tickets.swap_remove(i);
                memory::running(|| {
                    if withdraw {
                        let _ = ticket.withdraw();
                    } else {
                        // The datagram is still sent.
                        drop(ticket);
                    }
                });
            }

            fn verify_received_datagram(&self, payload: &Bytes) {
                if self.verify_payload {
                    assert!(
                        self.expected_dgs.iter().any(|p| p == payload),
                        "R5 integrity violation: SUT delivered DATAGRAM payload (len={}) never sent by peer",
                        payload.len()
                    );
                }
            }

            pub(super) fn arm_dg_recv(&mut self) {
                if self.dg_recv_wait.is_some() {
                    return;
                }
                // Drain queued datagrams immediately and verify queue bounds (<= 16 items, <= 8192 B).
                let mut drained = 0usize;
                let mut drained_bytes = 0usize;
                loop {
                    let mut reader = self.dg_reader.clone();
                    let mut task = WokenTask::new(async move {
                        let received = reader.receive_item_unpin().await.ok()?;
                        Some(received.expect("a datagram reader never ends").value)
                    });
                    if let Some(got) = task.poll_if_woken() {
                        if let Some(payload) = got {
                            self.verify_received_datagram(&payload);
                            drained += 1;
                            drained_bytes += payload.len();
                            self.total_dgs_read = self.total_dgs_read.saturating_add(1);
                            assert!(
                                drained <= 16 && drained_bytes <= 8 * 1024,
                                "R6 violation: DATAGRAM receive queue exceeded configured bounds ({drained} items, {drained_bytes} B)"
                            );
                            continue;
                        }
                        break;
                    } else {
                        self.dg_recv_wait = Some(task);
                        break;
                    }
                }
            }

            pub(super) fn verify_all_tasks_finish_and_drop(mut self) {
                if let Some(t) = self.accept_bi.take() {
                    let _ = t.assert_finishes_on_close("accept_bi");
                }
                if let Some(t) = self.accept_uni.take() {
                    let _ = t.assert_finishes_on_close("accept_uni");
                }
                for t in self.pending_open_bi.drain(..) {
                    let _ = t.assert_finishes_on_close("open_bi");
                }
                for t in self.pending_open_uni.drain(..) {
                    let _ = t.assert_finishes_on_close("open_uni");
                }
                for slot in self.writers.drain(..) {
                    match slot {
                        WriterSlot::Idle(w) => drop(w),
                        WriterSlot::Writing(t) => {
                            let (w, _) = t.assert_finishes_on_close("stream_write");
                            drop(w);
                        }
                        WriterSlot::AwaitingAck(t) => {
                            let (w, _) = t.assert_finishes_on_close("stream_ack_wait");
                            drop(w);
                        }
                    }
                }
                for slot in self.readers.drain(..) {
                    match slot {
                        ReaderSlot::Idle(r) => drop(r),
                        ReaderSlot::Reading(t) => {
                            let (r, _) = t.assert_finishes_on_close("stream_read");
                            drop(r);
                        }
                    }
                }
                if let Some(t) = self.dg_recv_wait.take() {
                    let _ = t.assert_finishes_on_close("datagram_recv");
                }
                for t in self.path_waits.drain(..) {
                    t.assert_finishes_on_close("path_wait");
                }
                drop(self.dg_tickets);
                drop(self.dg_writer);
                drop(self.dg_reader);
                drop(self.layer);
            }
        }
    };
}

impl_role_app!(
    ServerLayer,
    ServerWriter,
    ServerReader,
    ServerDgWriter,
    ServerDgReader,
    ServerDgTicket
);
impl_role_app!(
    ClientLayer,
    ClientWriter,
    ClientReader,
    ClientDgWriter,
    ClientDgReader,
    ClientDgTicket
);
