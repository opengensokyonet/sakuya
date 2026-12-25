//! Fuzz-driven local application tasks with genuine per-task `Waker` discipline.

mod datagrams;
mod tasks;
mod woken;

use bytes::Bytes;
use core::task::{Context, Poll};
use sakuya_connection::prelude::*;
use sakuya_connection_datagram::application::Datagrams as _;
use sakuya_connection_multipath::{
    application::{
        AbandonPaths as _, OpenPaths as _, PathHandle, PathValidated as _, SetPathStatuses as _,
    },
    paths::PathStatus,
};
use sakuya_var_int::VarInt;
use sakuya_wire_multipath::path_id::PathId;

use super::{
    harness::{ClientConnHandle, FuzzLink, ServerConnHandle, SutDriver, WakeFlag},
    memory,
    model::OpenedStreams,
};
use datagrams::TakenDatagrams;
use tasks::*;
use woken::WokenTask;

/// Role-erased local application driver attached to a live SUT session.
pub struct SutApplication(SutAppInner);

enum SutAppInner {
    Server {
        conn: ServerConnHandle,
        app: RoleApp<
            ServerLayer,
            ServerWriter,
            ServerReader,
            ServerDgWriter,
            ServerDgReader,
            ServerDgTicket,
        >,
    },
    Client {
        conn: ClientConnHandle,
        app: RoleApp<
            ClientLayer,
            ClientWriter,
            ClientReader,
            ClientDgWriter,
            ClientDgReader,
            ClientDgTicket,
        >,
        /// With the index of the link.
        open_path_waits: Vec<(usize, WokenTask<Option<PathHandle<ClientConnHandle>>>)>,
        opened_paths: Vec<(PathId, usize)>,
        path_handles: Vec<PathHandle<ClientConnHandle>>,
    },
}

fn keep_path(
    handle: PathHandle<ClientConnHandle>,
    link_idx: usize,
    handles: &mut Vec<PathHandle<ClientConnHandle>>,
    opened: &mut Vec<(PathId, usize)>,
) {
    memory::paused(|| {
        opened.push((handle.id(), link_idx));
        if handles.len() < 8 {
            handles.push(handle);
        }
    });
}

fn take_established_now<H: TakeEstablishedLayers>(handle: &H) -> H::Layer {
    let waker = WakeFlag::new(true).waker();
    let mut cx = Context::from_waker(&waker);
    let mut fut = core::pin::pin!(handle.established());
    match memory::running(|| fut.as_mut().poll(&mut cx)) {
        Poll::Ready(Ok(layer)) => layer,
        Poll::Ready(Err(_)) => panic!("established layer closed right after handshake"),
        Poll::Pending => panic!("established layer not ready after handshake confirmation"),
    }
}

impl SutApplication {
    pub fn attach(sut: &SutDriver, peer_datagram_limit: Option<u16>) -> Self {
        match sut {
            SutDriver::Server { handle, .. } => {
                let conn = handle.clone();
                let layer = take_established_now(&conn);
                let (dg_writer, dg_reader) =
                    memory::running(|| (layer.datagram_writer(), layer.datagram_reader()));
                let mut app = RoleApp {
                    layer,
                    accept_bi: None,
                    accept_uni: None,
                    pending_open_bi: Vec::new(),
                    opened: OpenedStreams::default(),
                    pending_open_uni: Vec::new(),
                    writers: Vec::new(),
                    readers: Vec::new(),
                    dg_writer,
                    dg_reader,
                    dg_recv_wait: None,
                    dg_tickets: Vec::new(),
                    taken_dgs: TakenDatagrams::new(peer_datagram_limit),
                    path_waits: Vec::new(),
                    expected_dgs: Vec::new(),
                    verify_payload: true,
                    ended: Vec::new(),
                    let_go: Vec::new(),
                };
                app.arm_acceptors();
                Self(SutAppInner::Server { conn, app })
            }
            SutDriver::Client { handle, .. } => {
                let conn = handle.clone();
                let layer = take_established_now(&conn);
                let (dg_writer, dg_reader) =
                    memory::running(|| (layer.datagram_writer(), layer.datagram_reader()));
                let mut app = RoleApp {
                    layer,
                    accept_bi: None,
                    accept_uni: None,
                    pending_open_bi: Vec::new(),
                    opened: OpenedStreams::default(),
                    pending_open_uni: Vec::new(),
                    writers: Vec::new(),
                    readers: Vec::new(),
                    dg_writer,
                    dg_reader,
                    dg_recv_wait: None,
                    dg_tickets: Vec::new(),
                    taken_dgs: TakenDatagrams::new(peer_datagram_limit),
                    path_waits: Vec::new(),
                    expected_dgs: Vec::new(),
                    verify_payload: true,
                    ended: Vec::new(),
                    let_go: Vec::new(),
                };
                app.arm_acceptors();
                Self(SutAppInner::Client {
                    conn,
                    app,
                    open_path_waits: Vec::new(),
                    opened_paths: Vec::new(),
                    path_handles: Vec::new(),
                })
            }
        }
    }

    pub fn disable_payload_verification(&mut self) {
        match &mut self.0 {
            SutAppInner::Server { app, .. } => app.verify_payload = false,
            SutAppInner::Client { app, .. } => app.verify_payload = false,
        }
    }

    pub fn record_valid_datagram(&mut self, payload: Bytes) {
        match &mut self.0 {
            SutAppInner::Server { app, .. } => memory::paused(|| app.expected_dgs.push(payload)),
            SutAppInner::Client { app, .. } => memory::paused(|| app.expected_dgs.push(payload)),
        }
    }

    pub fn active_stream_handles(&self) -> usize {
        match &self.0 {
            SutAppInner::Server { app, .. } => app.writers.len() + app.readers.len(),
            SutAppInner::Client { app, .. } => app.writers.len() + app.readers.len(),
        }
    }

    /// The streams that were read to their end since the last call, and where
    /// it was.
    pub fn take_ended(&mut self) -> Vec<(u64, u64)> {
        match &mut self.0 {
            SutAppInner::Server { app, .. } => core::mem::take(&mut app.ended),
            SutAppInner::Client { app, .. } => core::mem::take(&mut app.ended),
        }
    }

    /// The streams whose reader stopped reading, or was dropped, since the last
    /// call.
    pub fn take_let_go(&mut self) -> Vec<u64> {
        match &mut self.0 {
            SutAppInner::Server { app, .. } => core::mem::take(&mut app.let_go),
            SutAppInner::Client { app, .. } => core::mem::take(&mut app.let_go),
        }
    }

    /// The most streams that the application can have opened.
    pub fn opened_streams(&self) -> OpenedStreams {
        match &self.0 {
            SutAppInner::Server { app, .. } => app.opened,
            SutAppInner::Client { app, .. } => app.opened,
        }
    }

    /// The paths that the application opened since the last call, and their
    /// links.
    pub fn take_opened_paths(&mut self) -> Vec<(PathId, usize)> {
        match &mut self.0 {
            SutAppInner::Server { .. } => Vec::new(),
            SutAppInner::Client { opened_paths, .. } => core::mem::take(opened_paths),
        }
    }

    /// Polls ONLY application tasks whose `WakeFlag` was genuinely set by the SUT.
    pub fn poll_woken(&mut self) {
        match &mut self.0 {
            SutAppInner::Server { app, .. } => app.poll_woken(),
            SutAppInner::Client {
                app,
                open_path_waits,
                opened_paths,
                path_handles,
                ..
            } => {
                app.poll_woken();
                let mut i = 0;
                while i < open_path_waits.len() {
                    if let Some(res) = open_path_waits[i].1.poll_if_woken() {
                        let (link_idx, _) = open_path_waits.swap_remove(i);
                        if let Some(ph) = res {
                            keep_path(ph, link_idx, path_handles, opened_paths);
                        }
                    } else {
                        i += 1;
                    }
                }
            }
        }
    }

    pub fn try_open_stream(&mut self, bidi: bool) {
        match &mut self.0 {
            SutAppInner::Server { app, .. } => app.try_open_stream(bidi),
            SutAppInner::Client { app, .. } => app.try_open_stream(bidi),
        }
    }

    pub fn start_open_stream_wait(&mut self, bidi: bool) {
        match &mut self.0 {
            SutAppInner::Server { app, .. } => app.start_open_stream_wait(bidi),
            SutAppInner::Client { app, .. } => app.start_open_stream_wait(bidi),
        }
    }

    pub fn cancel_open_stream_wait(&mut self, bidi: bool) {
        match &mut self.0 {
            SutAppInner::Server { app, .. } => app.cancel_open_stream_wait(bidi),
            SutAppInner::Client { app, .. } => app.cancel_open_stream_wait(bidi),
        }
    }

    pub fn write_stream(&mut self, idx: usize, len: usize, fill: u8) {
        match &mut self.0 {
            SutAppInner::Server { app, .. } => app.write_stream(idx, len, fill),
            SutAppInner::Client { app, .. } => app.write_stream(idx, len, fill),
        }
    }

    pub fn cancel_write(&mut self, idx: usize) {
        match &mut self.0 {
            SutAppInner::Server { app, .. } => app.cancel_write(idx),
            SutAppInner::Client { app, .. } => app.cancel_write(idx),
        }
    }

    pub fn close_or_reset_writer(&mut self, idx: usize, kind: u8, code: u32, reliable_size: u64) {
        match &mut self.0 {
            SutAppInner::Server { app, .. } => {
                app.close_or_reset_writer(idx, kind, code, reliable_size)
            }
            SutAppInner::Client { app, .. } => {
                app.close_or_reset_writer(idx, kind, code, reliable_size)
            }
        }
    }

    pub fn drop_writer(&mut self, idx: usize) {
        match &mut self.0 {
            SutAppInner::Server { app, .. } => app.drop_writer(idx),
            SutAppInner::Client { app, .. } => app.drop_writer(idx),
        }
    }

    pub fn read_stream(&mut self, idx: usize, max_bytes: usize) {
        match &mut self.0 {
            SutAppInner::Server { app, .. } => app.read_stream(idx, max_bytes),
            SutAppInner::Client { app, .. } => app.read_stream(idx, max_bytes),
        }
    }

    pub fn stop_or_abort_reader(&mut self, idx: usize, abort: bool, code: u32) {
        match &mut self.0 {
            SutAppInner::Server { app, .. } => app.stop_or_abort_reader(idx, abort, code),
            SutAppInner::Client { app, .. } => app.stop_or_abort_reader(idx, abort, code),
        }
    }

    pub fn drop_reader(&mut self, idx: usize) {
        match &mut self.0 {
            SutAppInner::Server { app, .. } => app.drop_reader(idx),
            SutAppInner::Client { app, .. } => app.drop_reader(idx),
        }
    }

    pub fn send_datagram(&mut self, len: usize, fill: u8, keep_ticket: bool) {
        match &mut self.0 {
            SutAppInner::Server { app, .. } => app.send_datagram(len, fill, keep_ticket),
            SutAppInner::Client { app, .. } => app.send_datagram(len, fill, keep_ticket),
        }
    }

    /// The endpoint sent the payload in a packet.
    pub fn sent_datagram(&mut self, payload: &[u8]) {
        memory::paused(|| self.taken_datagrams().sent(payload));
    }

    /// All that the endpoint sent in this step was seen.
    pub fn check_datagram_tickets(&self) {
        match &self.0 {
            SutAppInner::Server { app, .. } => app.check_datagram_tickets(),
            SutAppInner::Client { app, .. } => app.check_datagram_tickets(),
        }
    }

    /// The endpoint sent a packet that the peer cannot open.
    pub fn missed_a_packet(&mut self) {
        self.taken_datagrams().missed_a_packet();
    }

    fn taken_datagrams(&mut self) -> &mut TakenDatagrams {
        match &mut self.0 {
            SutAppInner::Server { app, .. } => &mut app.taken_dgs,
            SutAppInner::Client { app, .. } => &mut app.taken_dgs,
        }
    }

    pub fn act_datagram_ticket(&mut self, idx: usize, withdraw: bool) {
        match &mut self.0 {
            SutAppInner::Server { app, .. } => app.act_datagram_ticket(idx, withdraw),
            SutAppInner::Client { app, .. } => app.act_datagram_ticket(idx, withdraw),
        }
    }

    pub fn recv_datagram(&mut self) {
        match &mut self.0 {
            SutAppInner::Server { app, .. } => app.arm_dg_recv(),
            SutAppInner::Client { app, .. } => app.arm_dg_recv(),
        }
    }

    pub fn try_open_path(&mut self, link: FuzzLink, link_idx: usize, wait_async: bool) {
        let SutAppInner::Client {
            conn,
            open_path_waits,
            opened_paths,
            path_handles,
            ..
        } = &mut self.0
        else {
            return;
        };
        if wait_async {
            if open_path_waits.len() < MAX_PATH_WAITS {
                let h = conn.clone();
                let mut task = WokenTask::new(async move { h.open_path(link).await.ok() });
                match task.poll_if_woken() {
                    Some(Some(ph)) => keep_path(ph, link_idx, path_handles, opened_paths),
                    Some(None) => {}
                    None => memory::paused(|| open_path_waits.push((link_idx, task))),
                }
            }
        } else if let Ok(ph) = memory::running(|| conn.try_open_path(link)) {
            keep_path(ph, link_idx, path_handles, opened_paths);
        }
    }

    pub fn set_path_status(&mut self, path_id: PathId, backup: bool) {
        let status = if backup {
            PathStatus::Backup
        } else {
            PathStatus::Available
        };
        memory::running(|| match &mut self.0 {
            SutAppInner::Server { conn, .. } => {
                let _ = conn.set_path_status(path_id, status);
            }
            SutAppInner::Client { conn, .. } => {
                let _ = conn.set_path_status(path_id, status);
            }
        });
    }

    pub fn abandon_path(&mut self, path_id: PathId, code: u32) {
        let err = sakuya_wire_v1::transport_error::TransportErrorCode::new(VarInt::from_u32(code));
        match &mut self.0 {
            SutAppInner::Server { conn, app } => {
                memory::running(|| conn.abandon_path(path_id, err));
                if app.path_waits.len() < MAX_PATH_WAITS {
                    let h = conn.clone();
                    let mut t = WokenTask::new(async move {
                        h.path_sending_stopped(path_id).await;
                    });
                    if t.poll_if_woken().is_none() {
                        memory::paused(|| app.path_waits.push(t));
                    }
                }
            }
            SutAppInner::Client { conn, app, .. } => {
                memory::running(|| conn.abandon_path(path_id, err));
                if app.path_waits.len() < MAX_PATH_WAITS {
                    let h = conn.clone();
                    let mut t = WokenTask::new(async move {
                        h.path_sending_stopped(path_id).await;
                    });
                    if t.poll_if_woken().is_none() {
                        memory::paused(|| app.path_waits.push(t));
                    }
                }
            }
        }
    }

    pub fn await_path_validation(&mut self, path_id: PathId) {
        match &mut self.0 {
            SutAppInner::Server { conn, app } => {
                if app.path_waits.len() < MAX_PATH_WAITS {
                    let h = conn.clone();
                    let mut t = WokenTask::new(async move {
                        let _ = h.path_validated(path_id).await;
                    });
                    if t.poll_if_woken().is_none() {
                        memory::paused(|| app.path_waits.push(t));
                    }
                }
            }
            SutAppInner::Client { conn, app, .. } => {
                if app.path_waits.len() < MAX_PATH_WAITS {
                    let h = conn.clone();
                    let mut t = WokenTask::new(async move {
                        let _ = h.path_validated(path_id).await;
                    });
                    if t.poll_if_woken().is_none() {
                        memory::paused(|| app.path_waits.push(t));
                    }
                }
            }
        }
    }

    /// Called after the SUT connection has closed and finished draining:
    /// verifies every parked task received a genuine wakeup and resolves to
    /// `Poll::Ready` (R3), then drops all handles so R7 can verify zero leaks.
    pub fn verify_all_tasks_finish_and_drop(self) {
        match self.0 {
            SutAppInner::Server { conn, app } => {
                app.verify_all_tasks_finish_and_drop();
                drop(conn);
            }
            SutAppInner::Client {
                conn,
                app,
                open_path_waits,
                path_handles,
                ..
            } => {
                app.verify_all_tasks_finish_and_drop();
                for (_, t) in open_path_waits {
                    let _ = t.assert_finishes_on_close("open_path");
                }
                drop(path_handles);
                drop(conn);
            }
        }
    }
}
