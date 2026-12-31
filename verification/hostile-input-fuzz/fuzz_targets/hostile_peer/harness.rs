//! Established session handoff, real TLS 1.3 handshake establishment,
//! real-Waker driving, and R3/R7 teardown verification.

pub mod composition;
pub mod env;

pub use composition::*;
pub use env::*;

use core::{task::Poll, time::Duration};
use std::{cell::RefCell, rc::Rc};

use bytes::{Bytes, BytesMut};
use sakuya_connection::{
    connection_driver::ConnectionComposition,
    v1::{
        amplification::AddressValidation, application_handles::connection::ConnectionHandle,
        first_flight::FirstFlight, handshake_done::ClientOnlyStart, new_token::ServerOnlyStart,
        retry::ContinueOnRetry,
    },
};
use sakuya_datagram_routing_v1::claim::queue::DatagramDeliveryQueue as _;
use sakuya_link::{ArrivalFacts, BindingId, ReceivedDatagram};
use sakuya_test_support::driving::{self, SharedStart};
use sakuya_wire::parts::list;
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::{
    connection_id::{ConnectionId, NonEmptyCid},
    role::Role,
};

use super::{
    crypto::{FixedCrypto, OneRttDirection, SecretCapture, client_tls_config, server_tls_config},
    memory,
};

// ---- Established session returned after helper-peer handoff ----

pub struct EstablishedSession {
    pub cfg: SessionConfig,
    pub clock: FuzzClock,
    pub sut_outbox: FuzzOutbox,
    pub sut_routing: FuzzRouting,
    pub sut_binding: BindingId,
    pub sut_initial_link: FuzzLink,
    pub sut: SutDriver,
    pub sut_wake: WakeFlag,
    pub sut_closed: Option<ObservedClose>,
    /// 1-RTT packet protection for the hostile peer sending to the SUT.
    pub peer_send: OneRttDirection,
    /// 1-RTT packet protection for decrypting 1-RTT packets sent by the SUT.
    pub peer_recv: OneRttDirection,
    /// Initial peer CID (SUT's initial DCID on Path 0).
    pub peer_initial_cid: ConnectionId,
    /// Initial SUT CID (hostile peer's initial DCID on Path 0).
    pub sut_initial_cid: ConnectionId,
    /// Largest 1-RTT packet number already sent by the helper peer on Path 0.
    pub helper_last_pn_path0: Option<u64>,
    /// Largest 1-RTT packet number already sent by the SUT on Path 0.
    pub sut_last_pn_path0: Option<u64>,
    /// Connection IDs issued by the SUT during handshake confirmation.
    pub sut_handshake_cids: Vec<(PathId, u64, ConnectionId)>,
    /// Connection IDs issued by the helper peer during handshake confirmation.
    pub helper_handshake_cids: Vec<(PathId, u64, ConnectionId)>,
    /// Memory baseline captured right before creating the SUT.
    pub mem_before: usize,
    /// Memory live right after handshake confirmation & helper drop.
    pub mem_after_handshake: usize,
}

impl EstablishedSession {
    /// Drives the SUT strictly when woken (real-Waker discipline, R2 bound).
    pub fn drive_sut(&mut self) -> Vec<SentDatagram> {
        if self.sut_closed.is_some() {
            return self.sut_outbox.drain_sent();
        }
        let waker = self.sut_wake.waker();
        let mut rounds = 0usize;
        while self.sut_wake.take() {
            rounds += 1;
            assert!(
                rounds <= MAX_POLL_ROUNDS,
                "R2 violation: SUT self-woke more than {MAX_POLL_ROUNDS} rounds in one step"
            );
            let poll = memory::running(|| self.sut.poll_once(&waker));
            if let Poll::Ready(reason) = poll {
                self.sut_closed = Some(reason);
                break;
            }
        }
        let sent = self.sut_outbox.drain_sent();
        assert!(
            sent.len() <= MAX_SENT_PER_STEP,
            "R2 violation: SUT emitted {} datagrams in one step (limit {MAX_SENT_PER_STEP})",
            sent.len()
        );
        sent
    }

    /// Why the connection closes, once it does.
    pub fn closing(&self) -> Option<ObservedClose> {
        self.sut_closed.clone().or_else(|| self.sut.closing())
    }

    /// Closes the connection as its application.
    pub fn app_close(&mut self) {
        memory::running(|| self.sut.app_close(0));
        self.sut_wake.mark();
    }

    /// Delivers a raw datagram from the hostile peer to the SUT over `link`.
    pub fn deliver_to_sut(&mut self, bytes: &[u8], link: &FuzzLink) {
        let now = self.clock.now();
        self.sut_routing.deliver(bytes, link, now, None);
        self.sut_wake.mark();
    }

    /// Advances the clock by `delta`, waking any expired timers.
    pub fn advance_time(&mut self, delta: Duration) {
        self.clock.advance_by(delta);
    }

    /// Cleanly shuts down the SUT and verifies R3 (termination), post-end silence
    /// (Draining / Ended), and R7 (zero leaked route registrations & zero leaked heap).
    ///
    /// Runs `on_closed` right after the SUT driver resolves (before dropping the
    /// session) so callers can verify parked application tasks finished via real
    /// `Waker` wakeups and drop all application handles before the R7 leak check.
    pub fn finish_and_check_teardown(
        mut self,
        draining_must_be_silent: bool,
        draining_probe: Option<Vec<u8>>,
        post_end_probe: Option<Vec<u8>>,
        on_closed: impl FnOnce(&EstablishedSession),
    ) {
        if self.sut_closed.is_none()
            && draining_must_be_silent
            && let Some(probe) = draining_probe
        {
            let link = self.sut_initial_link.clone();
            self.deliver_to_sut(&probe, &link);
            let sent = self.drive_sut();
            assert!(
                sent.is_empty(),
                "R5 violation: SUT emitted {} packet(s) while Draining after peer CONNECTION_CLOSE",
                sent.len()
            );
        }
        // Advance clock through closing/draining/idle until driver resolves.
        for _ in 0..64 {
            if self.sut_closed.is_some() {
                break;
            }
            let step = match self.clock.next_deadline() {
                Some(dl) => dl
                    .saturating_sub(self.clock.now())
                    .max(Duration::from_millis(1)),
                None => Duration::from_secs(1),
            };
            self.clock.advance_by(step);
            let sent = self.drive_sut();
            if draining_must_be_silent {
                assert!(
                    sent.is_empty(),
                    "R5 violation: SUT emitted {} packet(s) while draining timer advanced",
                    sent.len()
                );
            }
        }
        assert!(
            self.sut_closed.is_some(),
            "R3 violation: SUT driver did not finish after close and timer drain"
        );

        // Post-end silence check: once the driver returned Poll::Ready, delivering
        // another 1-RTT packet, advancing time by 10s, and calling app_close must
        // neither emit packets nor wake the ended driver.
        let _ = self.sut_wake.take();
        let _ = self.sut_outbox.drain_sent();
        if let Some(probe) = post_end_probe {
            let now = self.clock.now();
            self.sut_routing
                .deliver(&probe, &self.sut_initial_link, now, None);
        }
        self.clock.advance_by(Duration::from_secs(10));
        memory::running(|| self.sut.app_close(0));
        let post_sent = self.sut_outbox.drain_sent();
        assert!(
            post_sent.is_empty(),
            "R5 violation: SUT emitted {} packet(s) after driver ended",
            post_sent.len()
        );
        assert!(
            !self.sut_wake.is_set(),
            "R3 violation: SUT driver was woken after returning Poll::Ready"
        );

        on_closed(&self);
        let mem_before = self.mem_before;
        let active_regs = Rc::clone(&self.sut_routing.active_registrations);
        let clock = self.clock.clone();
        let outbox = self.sut_outbox.clone();
        // Drop SUT, routing, and everything inside the session.
        drop(self);
        clock.clear_sleepers();
        outbox.clear_ended();
        drop(outbox);
        drop(clock);
        assert_eq!(
            active_regs.get(),
            0,
            "R7 violation: SUT leaked {} local CID route registration(s) on drop",
            active_regs.get()
        );
        let live_after = memory::live();
        if live_after != mem_before {
            memory::trace::report();
        }
        assert_eq!(
            live_after,
            mem_before,
            "R7 violation: SUT leaked {} bytes on drop (before={mem_before}, after={live_after})",
            live_after.saturating_sub(mem_before)
        );
    }
}

/// Runs a real TLS 1.3 QUIC handshake between the SUT and a temporary helper peer,
/// captures 1-RTT secrets and packet numbers, then drops the helper peer completely.
pub fn establish(cfg: SessionConfig) -> EstablishedSession {
    let mem_before = memory::live();
    let clock = FuzzClock::new();
    let tls_clk = clock.tls();
    let secrets = SecretCapture::new();

    let sut_is_server = cfg.sut_role == Role::Server;
    let sut_outbox = FuzzOutbox::new(clock.clone());
    let helper_outbox = FuzzOutbox::new(clock.clone());
    let sut_binding = memory::paused(BindingId::new);
    let helper_binding = memory::paused(BindingId::new);

    let c_addr = client_addr(0);
    let s_addr = server_addr(0);
    let (client_outbox, server_outbox, client_binding, server_binding) = if sut_is_server {
        (&helper_outbox, &sut_outbox, &helper_binding, &sut_binding)
    } else {
        (&sut_outbox, &helper_outbox, &sut_binding, &helper_binding)
    };
    let client_link = client_outbox.make_link(c_addr, s_addr, client_binding);
    let server_link = server_outbox.make_link(s_addr, c_addr, server_binding);

    let client_zero = !sut_is_server && cfg.sut_zero_len_cid;
    let server_zero = sut_is_server && cfg.sut_zero_len_cid;
    let client_cid = (!client_zero).then(|| NonEmptyCid::new(cid8(&CLIENT_INITIAL_CID)).unwrap());
    let server_cid = (!server_zero).then(|| NonEmptyCid::new(cid8(&SERVER_INITIAL_CID)).unwrap());

    // `client_cid` / `server_cid` are registered once (and RAII-tracked) by
    // `FuzzIssuer::new`; do not duplicate them in `_initial_regs`, or
    // `DatagramRouter` would fan-out every packet for the initial CID twice.
    let (client_routing, client_queue) = FuzzRouting::new(&[], client_zero.then_some(c_addr));
    let (server_routing, server_queue) =
        FuzzRouting::new(&[cid8(&CLIENT_DCID)], server_zero.then_some(s_addr));

    let client_crypto = FixedCrypto::new(cfg.seed ^ 0x1111, [0x11; 32]);
    let server_crypto = FixedCrypto::new(cfg.seed ^ 0x2222, [0x22; 32]);

    // Helper key_log captures traffic secrets; SUT gets an empty SecretCapture.
    let (client_key_log, server_key_log) = if sut_is_server {
        (secrets.clone(), SecretCapture::new())
    } else {
        (SecretCapture::new(), secrets.clone())
    };

    // 1. Construct client and produce first flight.
    let client_is_sut = !sut_is_server;
    let client_mp = if client_is_sut {
        cfg.sut_multipath
    } else {
        cfg.peer_multipath
    };
    let client_dg = if client_is_sut {
        cfg.sut_datagram_limit
    } else {
        cfg.peer_datagram_limit
    };
    let client_rsa = if client_is_sut {
        cfg.sut_reset_stream_at
    } else {
        cfg.peer_reset_stream_at
    };

    let mut client_sut = if client_is_sut {
        memory::running(|| {
            let issuer = FuzzIssuer::new(&client_routing, client_queue.poster(), 0xc1, client_cid);
            let v1_args = make_client_v1_args(
                ClientOnlyStart::new(Bytes::new(), FuzzTokenSink, ContinueOnRetry),
                AddressValidation::Validated,
                client_crypto.clone(),
                client_capacities(),
                FirstFlight::Datagrams(Vec::new()),
                client_queue,
                &client_routing,
                issuer,
                client_cid,
                0xc1,
                &cfg,
                true,
            );
            let started = <ClientComp as ConnectionComposition>::connection(
                clock.clone(),
                list![
                    v1_args,
                    make_multipath_args(client_mp),
                    make_datagram_args(client_dg),
                    make_reset_at_args(client_rsa)
                ],
                PathId::ZERO,
                client_link.clone(),
            );
            let SharedStart { connection, driver } = driving::share(
                started,
                client_tls_config(client_crypto, &tls_clk, client_key_log),
                |d| Rc::new(RefCell::new(d)),
            );
            let handle = ConnectionHandle::new(Rc::clone(&connection)).unwrap();
            SutDriver::Client {
                driver,
                conn: connection,
                handle,
            }
        })
    } else {
        memory::paused(|| {
            let issuer = FuzzIssuer::new(&client_routing, client_queue.poster(), 0xc1, client_cid);
            let v1_args = make_client_v1_args(
                ClientOnlyStart::new(Bytes::new(), FuzzTokenSink, ContinueOnRetry),
                AddressValidation::Validated,
                client_crypto.clone(),
                client_capacities(),
                FirstFlight::Datagrams(Vec::new()),
                client_queue,
                &client_routing,
                issuer,
                client_cid,
                0xc1,
                &cfg,
                false,
            );
            let started = <ClientComp as ConnectionComposition>::connection(
                clock.clone(),
                list![
                    v1_args,
                    make_multipath_args(client_mp),
                    make_datagram_args(client_dg),
                    make_reset_at_args(client_rsa)
                ],
                PathId::ZERO,
                client_link.clone(),
            );
            let SharedStart { connection, driver } = driving::share(
                started,
                client_tls_config(client_crypto, &tls_clk, client_key_log),
                |d| Rc::new(RefCell::new(d)),
            );
            let handle = ConnectionHandle::new(Rc::clone(&connection)).unwrap();
            SutDriver::Client {
                driver,
                conn: connection,
                handle,
            }
        })
    };

    let client_wake = WakeFlag::new(true);
    let cw = client_wake.waker();
    let _ = if client_is_sut {
        memory::running(|| client_sut.poll_once(&cw))
    } else {
        memory::paused(|| client_sut.poll_once(&cw))
    };
    let first_flight: Vec<FuzzDatagram> = memory::paused(|| {
        client_outbox
            .drain_sent()
            .into_iter()
            .map(|dg| {
                ReceivedDatagram::new(
                    BytesMut::from(&dg.bytes[..]),
                    ArrivalFacts::new(server_link.clone(), dg.at, None),
                )
            })
            .collect()
    });
    assert!(!first_flight.is_empty(), "client produced no first flight");

    // 2. Construct server with client's first flight.
    let server_mp = if sut_is_server {
        cfg.sut_multipath
    } else {
        cfg.peer_multipath
    };
    let server_dg = if sut_is_server {
        cfg.sut_datagram_limit
    } else {
        cfg.peer_datagram_limit
    };
    let server_rsa = if sut_is_server {
        cfg.sut_reset_stream_at
    } else {
        cfg.peer_reset_stream_at
    };

    let mut server_sut = if sut_is_server {
        memory::running(|| {
            let issuer = FuzzIssuer::new(&server_routing, server_queue.poster(), 0x5e, server_cid);
            let v1_args = make_server_v1_args(
                ServerOnlyStart::new(FuzzNewTokenIssuer::default()),
                AddressValidation::NotValidated,
                server_crypto.clone(),
                server_capacities(),
                FirstFlight::Datagrams(first_flight),
                server_queue,
                &server_routing,
                issuer,
                server_cid,
                0x5e,
                &cfg,
                true,
            );
            let started = <ServerComp as ConnectionComposition>::connection(
                clock.clone(),
                list![
                    v1_args,
                    make_multipath_args(server_mp),
                    make_datagram_args(server_dg),
                    make_reset_at_args(server_rsa)
                ],
                PathId::ZERO,
                server_link.clone(),
            );
            let SharedStart { connection, driver } = driving::share(
                started,
                server_tls_config(server_crypto, &tls_clk, server_key_log),
                |d| Rc::new(RefCell::new(d)),
            );
            let handle = ConnectionHandle::new(Rc::clone(&connection)).unwrap();
            SutDriver::Server {
                driver,
                conn: connection,
                handle,
            }
        })
    } else {
        memory::paused(|| {
            let issuer = FuzzIssuer::new(&server_routing, server_queue.poster(), 0x5e, server_cid);
            let v1_args = make_server_v1_args(
                ServerOnlyStart::new(FuzzNewTokenIssuer::default()),
                AddressValidation::NotValidated,
                server_crypto.clone(),
                server_capacities(),
                FirstFlight::Datagrams(first_flight),
                server_queue,
                &server_routing,
                issuer,
                server_cid,
                0x5e,
                &cfg,
                false,
            );
            let started = <ServerComp as ConnectionComposition>::connection(
                clock.clone(),
                list![
                    v1_args,
                    make_multipath_args(server_mp),
                    make_datagram_args(server_dg),
                    make_reset_at_args(server_rsa)
                ],
                PathId::ZERO,
                server_link.clone(),
            );
            let SharedStart { connection, driver } = driving::share(
                started,
                server_tls_config(server_crypto, &tls_clk, server_key_log),
                |d| Rc::new(RefCell::new(d)),
            );
            let handle = ConnectionHandle::new(Rc::clone(&connection)).unwrap();
            SutDriver::Server {
                driver,
                conn: connection,
                handle,
            }
        })
    };

    // 3. Drive real handshake until both sides are Confirmed & post-confirm ACKs settle.
    let server_wake = WakeFlag::new(true);
    let sw = server_wake.waker();
    let mut client_wire_1rtt: Vec<Bytes> = Vec::new();
    let mut server_wire_1rtt: Vec<Bytes> = Vec::new();
    let mut both_confirmed_ticks = 0u32;

    for _ in 0..500 {
        let mut progressed = false;
        while server_wake.take() {
            progressed = true;
            let res = if sut_is_server {
                memory::running(|| server_sut.poll_once(&sw))
            } else {
                memory::paused(|| server_sut.poll_once(&sw))
            };
            assert!(res.is_pending(), "server closed during handshake: {res:?}");
        }
        for dg in server_outbox.drain_sent() {
            progressed = true;
            if dg.bytes.first().is_some_and(|b| b & 0x80 == 0) {
                memory::paused(|| server_wire_1rtt.push(dg.bytes.clone()));
            }
            client_routing.deliver(&dg.bytes, &client_link, clock.now(), None);
            client_wake.mark();
        }
        while client_wake.take() {
            progressed = true;
            let res = if client_is_sut {
                memory::running(|| client_sut.poll_once(&cw))
            } else {
                memory::paused(|| client_sut.poll_once(&cw))
            };
            assert!(res.is_pending(), "client closed during handshake: {res:?}");
        }
        for dg in client_outbox.drain_sent() {
            progressed = true;
            if dg.bytes.first().is_some_and(|b| b & 0x80 == 0) {
                memory::paused(|| client_wire_1rtt.push(dg.bytes.clone()));
            }
            server_routing.deliver(&dg.bytes, &server_link, clock.now(), None);
            server_wake.mark();
        }
        if client_sut.is_confirmed() && server_sut.is_confirmed() {
            both_confirmed_ticks += 1;
            if both_confirmed_ticks >= 3 && !progressed {
                break;
            }
        }
        clock.advance_by(Duration::from_millis(5));
    }

    assert!(
        client_sut.is_confirmed() && server_sut.is_confirmed(),
        "real handshake did not confirm within budget"
    );

    // 4. Extract 1-RTT traffic secrets and drop helper peer completely.
    let (client_secret, server_secret) = secrets
        .take_secrets()
        .expect("KeyLog must capture 1-RTT traffic secrets");
    let mp = cfg.multipath_negotiated();
    let (mut peer_send, mut peer_recv, helper_wire, sut_wire) = if sut_is_server {
        (
            OneRttDirection::new(client_secret, mp),
            OneRttDirection::new(server_secret, mp),
            client_wire_1rtt,
            server_wire_1rtt,
        )
    } else {
        (
            OneRttDirection::new(server_secret, mp),
            OneRttDirection::new(client_secret, mp),
            server_wire_1rtt,
            client_wire_1rtt,
        )
    };

    // Recover exact largest 1-RTT packet numbers and issued CIDs from handshake confirmation.
    let sut_dcid_len = cfg.sut_cid_len();
    let mut helper_last_pn_path0: Option<u64> = None;
    let mut helper_handshake_cids: Vec<(PathId, u64, ConnectionId)> = Vec::new();
    for raw in &helper_wire {
        if let Some(pkt) =
            peer_send.open_short(raw, sut_dcid_len, PathId::ZERO, helper_last_pn_path0, 0, 1)
        {
            helper_last_pn_path0 =
                Some(helper_last_pn_path0.map_or(pkt.packet_number, |p| p.max(pkt.packet_number)));
            collect_handshake_cids(&pkt.payload, &mut helper_handshake_cids);
        }
    }
    let mut sut_last_pn_path0: Option<u64> = None;
    let mut sut_handshake_cids: Vec<(PathId, u64, ConnectionId)> = Vec::new();
    for raw in &sut_wire {
        if let Some(pkt) = peer_recv.open_short(raw, CID_LEN, PathId::ZERO, sut_last_pn_path0, 0, 1)
        {
            sut_last_pn_path0 =
                Some(sut_last_pn_path0.map_or(pkt.packet_number, |p| p.max(pkt.packet_number)));
            collect_handshake_cids(&pkt.payload, &mut sut_handshake_cids);
        }
    }

    let (sut, sut_routing, sut_initial_link, sut_wake, peer_initial_cid, sut_initial_cid) =
        if sut_is_server {
            // Drop helper client completely before recording baseline.
            drop(client_sut);
            drop(client_routing);
            drop(client_link);
            let sut_cid = if cfg.sut_zero_len_cid {
                ConnectionId::EMPTY
            } else {
                cid8(&SERVER_INITIAL_CID)
            };
            (
                server_sut,
                server_routing,
                server_link,
                server_wake,
                cid8(&CLIENT_INITIAL_CID),
                sut_cid,
            )
        } else {
            // Drop helper server completely before recording baseline.
            drop(server_sut);
            drop(server_routing);
            drop(server_link);
            let sut_cid = if cfg.sut_zero_len_cid {
                ConnectionId::EMPTY
            } else {
                cid8(&CLIENT_INITIAL_CID)
            };
            (
                client_sut,
                client_routing,
                client_link,
                client_wake,
                cid8(&SERVER_INITIAL_CID),
                sut_cid,
            )
        };
    drop(helper_outbox);
    let _ = helper_binding;

    if cfg.near_aead_limit {
        memory::running(|| sut.inject_near_aead_limit());
    }

    let mem_after_handshake = memory::live();

    EstablishedSession {
        cfg,
        clock,
        sut_outbox,
        sut_routing,
        sut_binding,
        sut_initial_link,
        sut,
        sut_wake,
        sut_closed: None,
        peer_send,
        peer_recv,
        peer_initial_cid,
        sut_initial_cid,
        helper_last_pn_path0,
        sut_last_pn_path0,
        sut_handshake_cids,
        helper_handshake_cids,
        mem_before,
        mem_after_handshake,
    }
}

fn collect_handshake_cids(payload: &[u8], out: &mut Vec<(PathId, u64, ConnectionId)>) {
    use core::marker::PhantomData;
    use nitori_driver::nitori_hetero::sum::Sum4;
    use sakuya_wire_multipath::frame::Frame as MpFrame;
    use sakuya_wire_v1::frame::{FrameRun, set::Frames};

    for item in Frames::new(payload, PhantomData::<Parts>) {
        let Ok(frame) = item else { break };
        match frame {
            Sum4::V0(FrameRun::NewConnectionId(nci)) => {
                out.push((
                    PathId::ZERO,
                    nci.sequence_number().get().get(),
                    nci.connection_id().get(),
                ));
            }
            Sum4::V1(MpFrame::PathNewConnectionId(nci)) => {
                out.push((
                    nci.path_id().get(),
                    nci.sequence_number().get().get(),
                    nci.connection_id().get(),
                ));
            }
            _ => {}
        }
    }
}
