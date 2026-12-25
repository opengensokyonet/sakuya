//! Per-role application state machines.

use core::{future::poll_fn, num::NonZeroUsize, pin::Pin};

use bytes::{Buf as _, Bytes};
use nitori_io::{
    ChunkSegment, PollWriteExt as _, ReadChunkHostExt as _, ReceiveItemHostExt as _,
    calls::{SendError, SendHostExt as _},
};
use sakuya_connection::{
    prelude::*, v1::application_handles::established_layer::EstablishedLayerHandle,
};
use sakuya_connection_datagram::application::Datagrams;
use sakuya_connection_reset_stream_at::ResetStreamAt as _;
use sakuya_var_int::VarInt;
use sakuya_wire_v1::application_error::ApplicationErrorCode;

use super::{
    super::{
        frames::stream_pattern_byte,
        harness::{ClientComp, QUEUED_DATAGRAMS, ServerComp, SharedConn},
        memory,
        model::OpenedStreams,
    },
    datagrams::{TakenDatagrams, Ticketed},
    woken::WokenTask,
};

pub(super) const MAX_WRITERS: usize = 10;
pub(super) const MAX_READERS: usize = 10;
pub(super) const MAX_PENDING_OPENS: usize = 4;
pub(super) const MAX_DG_TICKETS: usize = 12;
pub(super) const MAX_PATH_WAITS: usize = 4;

/// Generic per-role application state (instantiated for `ServerComp` and `ClientComp`).
pub(super) struct RoleApp<L, W, R, DgSend, DgRead, DgTicket> {
    pub(super) layer: L,
    pub(super) accept_bi: Option<WokenTask<Option<(W, R)>>>,
    pub(super) accept_uni: Option<WokenTask<Option<R>>>,
    pub(super) pending_open_bi: Vec<WokenTask<Option<(W, R)>>>,
    /// The most streams that the application can have opened.
    pub(super) opened: OpenedStreams,
    pub(super) pending_open_uni: Vec<WokenTask<Option<W>>>,
    pub(super) writers: Vec<WriterSlot<W>>,
    pub(super) readers: Vec<ReaderSlot<R>>,
    pub(super) dg_writer: DgSend,
    pub(super) dg_reader: DgRead,
    pub(super) dg_recv_wait: Option<WokenTask<Option<Bytes>>>,
    pub(super) dg_tickets: Vec<Ticketed<DgTicket>>,
    /// The datagrams of the application that wait in the endpoint.
    pub(super) taken_dgs: TakenDatagrams,
    /// Optional path-validation and sending-stopped waits (checked for R3 wakeup).
    pub(super) path_waits: Vec<WokenTask<()>>,
    /// Valid DATAGRAM payloads sent by the peer (for end-to-end payload integrity).
    pub(super) expected_dgs: Vec<Bytes>,
    /// Whether to verify stream bytes and DATAGRAM payloads against deterministic peer patterns.
    pub(super) verify_payload: bool,
    /// The streams that a reader read to their end, and where it was.
    pub(super) ended: Vec<(u64, u64)>,
    /// The streams whose reader stopped reading, or was dropped.
    pub(super) let_go: Vec<u64>,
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
    /// Suspended `read_chunk_unpin` holding the reader until data/EOF/reset/close,
    /// and its stream.
    Reading(u64, WokenTask<(TrackedReader<R>, bool)>),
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
                let stream_id = r.stream_id().get().get();
                if self.readers.len() < MAX_READERS {
                    memory::paused(|| {
                        self.readers.push(ReaderSlot::Idle(TrackedReader {
                            reader: r,
                            stream_id,
                            read_offset: 0,
                        }));
                    });
                } else {
                    memory::paused(|| self.let_go.push(stream_id));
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
                    if let ReaderSlot::Reading(_, task) = slot
                        && let Some((r, ended)) = task.poll_if_woken()
                    {
                        if ended {
                            memory::paused(|| self.ended.push((r.stream_id, r.read_offset)));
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
                    }
                }
                if self.dg_recv_wait.is_some() {
                    assert!(
                        self.next_datagram().poll_if_woken().is_none(),
                        "R3 missed wakeup: the wait for a DATAGRAM was NOT woken when one came or the layer ended"
                    );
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
                    self.opened.bidirectional += 1;
                    if let Ok((w, r)) = memory::running(|| self.layer.try_open_bi()) {
                        self.push_writer(w);
                        self.push_reader(r);
                    }
                } else {
                    self.opened.unidirectional += 1;
                    if let Ok(w) = memory::running(|| self.layer.try_open_uni()) {
                        self.push_writer(w);
                    }
                }
            }

            pub(super) fn start_open_stream_wait(&mut self, bidi: bool) {
                if bidi {
                    if self.pending_open_bi.len() >= MAX_PENDING_OPENS {
                        return;
                    }
                    self.opened.bidirectional += 1;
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
                    self.opened.unidirectional += 1;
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
                let stream_id = tr.stream_id;
                let max = NonZeroUsize::new(max_bytes.max(1)).expect("non-zero");
                let mut task = WokenTask::new(async move {
                    let ended = match tr.reader.read_chunk_unpin(max).await {
                        Ok(Some(ChunkSegment { mut chunk, .. })) => {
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
                            false
                        }
                        Ok(None) => true,
                        Err(_) => false,
                    };
                    (tr, ended)
                });
                if let Some((tr, ended)) = task.poll_if_woken() {
                    if ended {
                        memory::paused(|| self.ended.push((tr.stream_id, tr.read_offset)));
                    }
                    memory::paused(|| self.readers.push(ReaderSlot::Idle(tr)));
                } else {
                    memory::paused(|| self.readers.push(ReaderSlot::Reading(stream_id, task)));
                }
            }

            pub(super) fn stop_or_abort_reader(&mut self, idx: usize, abort: bool, code: u32) {
                if self.readers.is_empty() {
                    return;
                }
                let i = idx % self.readers.len();
                let app_code = ApplicationErrorCode::new(VarInt::from_u32(code));
                if let ReaderSlot::Idle(tr) = &mut self.readers[i] {
                    memory::paused(|| self.let_go.push(tr.stream_id));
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
                    let (ReaderSlot::Idle(TrackedReader { stream_id, .. })
                    | ReaderSlot::Reading(stream_id, _)) = &r;
                    memory::paused(|| self.let_go.push(*stream_id));
                    drop(r);
                }
            }

            pub(super) fn send_datagram(&mut self, len: usize, fill: u8, keep_ticket: bool) {
                let payload = memory::paused(|| self.taken_dgs.payload(len, fill));
                let copy = memory::paused(|| Bytes::copy_from_slice(&payload));
                match memory::running(|| self.dg_writer.sync_send_unpin(copy, ())) {
                    Ok(ticket) => {
                        memory::paused(|| self.taken_dgs.take(payload.clone()));
                        if keep_ticket && self.dg_tickets.len() < MAX_DG_TICKETS {
                            memory::paused(|| self.dg_tickets.push(Ticketed { payload, ticket }));
                        } else {
                            // The datagram is still sent.
                            memory::running(|| drop(ticket));
                        }
                    }
                    Err(SendError::Receiver { source }) => {
                        self.taken_dgs.refused(payload.len(), &source);
                    }
                    Err(SendError::SendZero) => {
                        panic!("R5 violation: SUT neither took a DATAGRAM nor refused it")
                    }
                }
            }

            pub(super) fn act_datagram_ticket(&mut self, idx: usize, withdraw: bool) {
                if self.dg_tickets.is_empty() {
                    return;
                }
                let i = idx % self.dg_tickets.len();
                let Ticketed { payload, ticket } = self.dg_tickets.swap_remove(i);
                if withdraw {
                    let report = memory::running(|| ticket.withdraw());
                    memory::paused(|| self.taken_dgs.withdrawn(&payload, report));
                } else {
                    // The datagram is still sent.
                    memory::running(|| drop(ticket));
                }
            }

            /// Each datagram is delivered once at most.
            fn verify_received_datagram(&mut self, payload: &Bytes) {
                if self.verify_payload {
                    let sent = self.expected_dgs.iter().position(|p| p == payload);
                    let sent = sent.unwrap_or_else(|| {
                        panic!(
                            "R5 integrity violation: SUT delivered DATAGRAM payload (len={}) more often than the peer sent it",
                            payload.len()
                        )
                    });
                    memory::paused(|| drop(self.expected_dgs.swap_remove(sent)));
                }
            }

            fn next_datagram(&self) -> WokenTask<Option<Bytes>> {
                let mut reader = self.dg_reader.clone();
                WokenTask::new(async move {
                    let received = reader.receive_item_unpin().await.ok()?;
                    Some(received.expect("a datagram reader never ends").value)
                })
            }

            /// Compares the tickets with what the endpoint sent until now.
            pub(super) fn check_datagram_tickets(&self) {
                for Ticketed { payload, ticket } in &self.dg_tickets {
                    self.taken_dgs.reported(payload, ticket.state());
                }
            }

            pub(super) fn arm_dg_recv(&mut self) {
                if self.dg_recv_wait.is_some() {
                    return;
                }
                // Drain queued datagrams immediately and verify queue bounds
                // (QUEUED_DATAGRAMS items, 8192 B).
                let mut drained = 0usize;
                let mut drained_bytes = 0usize;
                loop {
                    let mut task = self.next_datagram();
                    if let Some(got) = task.poll_if_woken() {
                        if let Some(payload) = got {
                            self.verify_received_datagram(&payload);
                            drained += 1;
                            drained_bytes += payload.len();
                            assert!(
                                drained <= QUEUED_DATAGRAMS && drained_bytes <= 8 * 1024,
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
                        ReaderSlot::Reading(_, t) => {
                            let (r, _) = t.assert_finishes_on_close("stream_read");
                            drop(r);
                        }
                    }
                }
                if let Some(t) = self.dg_recv_wait.take() {
                    if let Some(payload) = t.assert_finishes_on_close("datagram_recv") {
                        self.verify_received_datagram(&payload);
                    }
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
