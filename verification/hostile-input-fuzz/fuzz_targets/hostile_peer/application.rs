//! Fuzz-driven local application tasks with genuine per-task `Waker` discipline.

mod tasks;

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
};
use tasks::*;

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
        open_path_waits: Vec<WokenTask<Option<PathHandle<ClientConnHandle>>>>,
        path_handles: Vec<PathHandle<ClientConnHandle>>,
    },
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
    pub fn attach(sut: &SutDriver) -> Self {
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
                    pending_open_uni: Vec::new(),
                    writers: Vec::new(),
                    readers: Vec::new(),
                    dg_writer,
                    dg_reader,
                    dg_recv_wait: None,
                    dg_tickets: Vec::new(),
                    path_waits: Vec::new(),
                    expected_dgs: Vec::new(),
                    verify_payload: true,
                    total_bytes_read: 0,
                    total_dgs_read: 0,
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
                    pending_open_uni: Vec::new(),
                    writers: Vec::new(),
                    readers: Vec::new(),
                    dg_writer,
                    dg_reader,
                    dg_recv_wait: None,
                    dg_tickets: Vec::new(),
                    path_waits: Vec::new(),
                    expected_dgs: Vec::new(),
                    verify_payload: true,
                    total_bytes_read: 0,
                    total_dgs_read: 0,
                };
                app.arm_acceptors();
                Self(SutAppInner::Client {
                    conn,
                    app,
                    open_path_waits: Vec::new(),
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

    /// Polls ONLY application tasks whose `WakeFlag` was genuinely set by the SUT.
    pub fn poll_woken(&mut self) {
        match &mut self.0 {
            SutAppInner::Server { app, .. } => app.poll_woken(),
            SutAppInner::Client {
                app,
                open_path_waits,
                path_handles,
                ..
            } => {
                app.poll_woken();
                let mut i = 0;
                while i < open_path_waits.len() {
                    if let Some(res) = open_path_waits[i].poll_if_woken() {
                        open_path_waits.swap_remove(i);
                        if let Some(ph) = res
                            && path_handles.len() < 8
                        {
                            memory::paused(|| path_handles.push(ph));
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

    pub fn send_datagram(&mut self, payload: Bytes, keep_ticket: bool) {
        match &mut self.0 {
            SutAppInner::Server { app, .. } => app.send_datagram(payload, keep_ticket),
            SutAppInner::Client { app, .. } => app.send_datagram(payload, keep_ticket),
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

    pub fn try_open_path(&mut self, link: FuzzLink, wait_async: bool) -> Option<PathId> {
        let SutAppInner::Client {
            conn,
            open_path_waits,
            path_handles,
            ..
        } = &mut self.0
        else {
            return None;
        };
        if wait_async {
            if open_path_waits.len() < MAX_PATH_WAITS {
                let h = conn.clone();
                let mut task = WokenTask::new(async move { h.open_path(link).await.ok() });
                match task.poll_if_woken() {
                    Some(Some(ph)) => {
                        let id = ph.id();
                        if path_handles.len() < 8 {
                            memory::paused(|| path_handles.push(ph));
                        }
                        return Some(id);
                    }
                    Some(None) => {}
                    None => memory::paused(|| open_path_waits.push(task)),
                }
            }
            return None;
        }
        let res = memory::running(|| conn.try_open_path(link));
        if let Ok(ph) = res {
            let id = ph.id();
            if path_handles.len() < 8 {
                memory::paused(|| path_handles.push(ph));
            }
            Some(id)
        } else {
            None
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
            } => {
                app.verify_all_tasks_finish_and_drop();
                for t in open_path_waits {
                    let _ = t.assert_finishes_on_close("open_path");
                }
                drop(path_handles);
                drop(conn);
            }
        }
    }
}
