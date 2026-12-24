//! Post-handshake hostile-peer fuzz target for `sakuya`.
//!
//! Establishes a real QUIC v1 connection (full 4-part composition: `v1`,
//! `multipath`, `datagram`, `reset_stream_at`) over deterministic in-memory
//! links, hands over the real 1-RTT secrets to a hostile peer, drives both
//! hostile wire traffic and local application tasks under strict real-`Waker`
//! discipline, and verifies:
//!
//! - R1: Zero panics (`-O -a`)
//! - R2: Bounded poll rounds per step (no spin / self-wake loop)
//! - R3: End-of-run liveness probe + full wakeup & termination of driver and
//!   all parked application tasks
//! - R4: RFC-compliant close error codes (never `INTERNAL_ERROR`)
//! - R5: Outgoing SUT 1-RTT wire invariants (monotonic PN, zero reserved bits,
//!   no unadvertised extensions, flow-control limits, no sends after abandon)
//! - R6: Bounded per-step single allocation and live heap bytes
//! - R7: Zero leaked route registrations and zero leaked SUT heap bytes on drop

#![no_main]
#![recursion_limit = "2048"]

mod hostile_peer {
    /// Whether to print each action and each packet of the endpoint.
    pub static TRACE: std::sync::LazyLock<bool> =
        std::sync::LazyLock::new(|| std::env::var_os("TRACE").is_some());

    pub mod application;
    pub mod crypto;
    pub mod frames;
    pub mod harness;
    pub mod memory;
    pub mod model;
    pub mod peer;
}

use hostile_input_fuzz::Input;
use hostile_peer::{
    TRACE,
    application::SutApplication,
    harness::{SessionConfig, establish},
    memory,
    model::ProtocolModel,
    peer::{Action, HostilePeer, MAX_TOTAL_STEPS, decode_action},
};
use libfuzzer_sys::fuzz_target;
use sakuya_wire_multipath::path_id::PathId;

#[global_allocator]
static ALLOC: memory::Marking = memory::Marking;

// R6 memory ceilings, for a connection that sent no packets: measured over the
// seeds and the corpus of a long run (`STATS=1`), then rounded up.
const BASE_LIVE_LIMIT: usize = 192 * 1024;
const PER_STREAM_HANDLE_LIMIT: usize = 16 * 1024;
const PER_PATH_LIMIT: usize = 24 * 1024;
const MAX_SINGLE_ALLOC: usize = 128 * 1024;
/// A packet that the peer did not acknowledge yet: its records in the send journal
/// (256 octets) and in loss detection (64), in lists that double. The endpoint
/// keeps 8000 of them at most that do not elicit an acknowledgment, which is
/// more than an input can bring about.
const PER_SENT_PACKET: usize = 2 * (256 + 64);

fuzz_target!(|data: &[u8]| {
    let stats_on = std::env::var_os("STATS").is_some();
    if std::env::var_os("LIVEMAP").is_some() {
        memory::trace::ON.set(true);
        memory::trace::clear();
    }

    let mut input = Input(data);
    let header = [input.byte(), input.byte(), input.byte(), input.byte()];
    let cfg = SessionConfig::from_header(header);

    let mut session = establish(cfg);
    let mut app = SutApplication::attach(&session.sut);
    let mut model = ProtocolModel::new(
        cfg,
        session.sut_last_pn_path0,
        core::iter::once((PathId::ZERO, 0)).chain(
            session
                .helper_handshake_cids
                .iter()
                .map(|(path, seq, _)| (*path, *seq)),
        ),
    );
    let mut peer = HostilePeer::new(&session);

    let mut history: Vec<Action> = Vec::new();
    let mut steps = 0usize;
    let mut peak_live = session
        .mem_after_handshake
        .saturating_sub(session.mem_before);
    let mut max_single_alloc = 0usize;

    while steps < MAX_TOTAL_STEPS {
        let Some(action) = decode_action(&mut input) else {
            break;
        };
        if let Action::RepeatLast { back, times } = action {
            if !history.is_empty() {
                let n = usize::from(back).min(history.len());
                let slice: Vec<Action> = history[history.len() - n..].to_vec();
                'repeat: for _ in 0..usize::from(times) {
                    for repeated in &slice {
                        if steps >= MAX_TOTAL_STEPS || session.sut_closed.is_some() {
                            break 'repeat;
                        }
                        memory::reset_largest();
                        trace(&session, steps, repeated);
                        peer.execute_action(repeated, &mut session, &mut app, &mut model);
                        steps += 1;
                        check_r6(
                            &session,
                            &app,
                            &peer,
                            &model,
                            steps,
                            &mut peak_live,
                            &mut max_single_alloc,
                        );
                    }
                }
            }
            continue;
        }

        memory::reset_largest();
        trace(&session, steps, &action);
        peer.execute_action(&action, &mut session, &mut app, &mut model);
        steps += 1;
        check_r6(
            &session,
            &app,
            &peer,
            &model,
            steps,
            &mut peak_live,
            &mut max_single_alloc,
        );

        if history.len() >= 16 {
            history.remove(0);
        }
        history.push(action);

        if session.sut_closed.is_some() {
            break;
        }
    }

    // Deliver any remaining delayed packets so pending violations / ACKs take effect.
    if session.sut_closed.is_none() {
        session.advance_time(core::time::Duration::from_millis(200));
        peer.step_and_process(&mut session, &mut app, &mut model);
        peer.flush_delayed(&mut session, &mut app, &mut model);
    }

    // R3 liveness probe while connection is still open (skipped when closing/draining).
    peer.liveness_probe(&mut session, &mut app, &mut model);

    // Close as the application, unless the connection closes already.
    let initiate_app_close = session.sut_closed.is_none() && !model.is_closing();
    if initiate_app_close {
        model.note_local_app_close();
        session.app_close();
        peer.step_and_process(&mut session, &mut app, &mut model);
    }

    // Build silent-period / post-end probes, then drop `peer` so no harness
    // `FuzzLink` / `FuzzOutbox` clone outlives the R7 teardown check.
    let draining_probe = peer.build_probe_packet(&mut session);
    let post_end_probe = peer.build_probe_packet(&mut session);
    let draining_silent = model.is_draining();
    drop(peer);

    let mem_after_hs = session
        .mem_after_handshake
        .saturating_sub(session.mem_before);
    // R3 termination + post-end silence + all parked tasks woken + R4 verify + R7 zero leak.
    session.finish_and_check_teardown(draining_silent, draining_probe, post_end_probe, |sess| {
        let closed = sess.sut_closed.as_ref().expect("the driver ended");
        model.verify_close(closed);
        if stats_on {
            eprintln!("STATS broken={} closed={closed:?}", model.broken);
        }
        app.verify_all_tasks_finish_and_drop();
    });

    if stats_on {
        eprintln!(
            "STATS role={:?} mp={} steps={steps} hs_live={mem_after_hs} peak_live={peak_live} max_alloc={max_single_alloc}",
            cfg.sut_role,
            cfg.multipath_negotiated(),
        );
    }
});

fn trace(session: &hostile_peer::harness::EstablishedSession, step: usize, action: &Action) {
    if *TRACE {
        eprintln!(
            "TRACE {step} at {:?} with {} octets allocated: {action:?}",
            session.clock.now(),
            memory::live().saturating_sub(session.mem_before)
        );
    }
}

fn check_r6(
    session: &hostile_peer::harness::EstablishedSession,
    app: &SutApplication,
    peer: &HostilePeer,
    model: &ProtocolModel,
    step: usize,
    peak_live: &mut usize,
    max_single_alloc: &mut usize,
) {
    let packets_budget = model.sent.most_unacknowledged() * PER_SENT_PACKET;
    let largest = memory::largest();
    let live = memory::live().saturating_sub(session.mem_before);
    if live > *peak_live {
        *peak_live = live;
    }
    if largest > *max_single_alloc {
        *max_single_alloc = largest;
    }
    let largest_limit = MAX_SINGLE_ALLOC + packets_budget;
    assert!(
        largest <= largest_limit,
        "R6 violation at step {step}: single SUT allocation {largest} exceeds limit {largest_limit}"
    );
    let stream_budget = app.active_stream_handles() * PER_STREAM_HANDLE_LIMIT;
    let path_budget = peer.active_path_count() * PER_PATH_LIMIT;
    let data_budget = usize::try_from(session.cfg.initial_max_data).unwrap_or(65_536) * 2;
    let limit = BASE_LIVE_LIMIT + stream_budget + path_budget + data_budget + packets_budget;
    if live > limit {
        memory::trace::report();
    }
    assert!(
        live <= limit,
        "R6 violation at step {step}: SUT live heap {live} B exceeds limit {limit} B \
         (streams={}, paths={}, hs_live={})",
        app.active_stream_handles(),
        peer.active_path_count(),
        session
            .mem_after_handshake
            .saturating_sub(session.mem_before),
    );
}
