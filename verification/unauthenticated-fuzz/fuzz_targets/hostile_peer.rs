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
    pub mod application;
    pub mod crypto;
    pub mod frames;
    pub mod harness;
    pub mod memory;
    pub mod model;
    pub mod peer;
}

use hostile_peer::{
    application::SutApplication,
    harness::{SessionConfig, establish},
    memory,
    model::ProtocolModel,
    peer::{Action, HostilePeer, MAX_TOTAL_STEPS, decode_action},
};
use libfuzzer_sys::fuzz_target;
use unauthenticated_fuzz::Input;

#[global_allocator]
static ALLOC: memory::Marking = memory::Marking;

// R6 memory ceilings (calibrated against STATS=1 over 1,333 corpus inputs:
// max_hs_live = 69,262 B, max_peak_live = 222,040 B, max_single_alloc = 131,072 B).
const BASE_LIVE_LIMIT: usize = 192 * 1024;
const PER_STREAM_HANDLE_LIMIT: usize = 16 * 1024;
const PER_PATH_LIMIT: usize = 24 * 1024;
const MAX_SINGLE_ALLOC: usize = 128 * 1024;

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
    let mut model = ProtocolModel::new(cfg, session.sut_last_pn_path0);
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
                        peer.execute_action(repeated, &mut session, &mut app, &mut model);
                        steps += 1;
                        check_r6(
                            &session,
                            &app,
                            &peer,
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
        peer.execute_action(&action, &mut session, &mut app, &mut model);
        steps += 1;
        check_r6(
            &session,
            &app,
            &peer,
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
        peer.flush_delayed(&mut session, &mut app, &mut model);
        peer.step_and_process(&mut session, &mut app, &mut model);
    }

    // R3 liveness probe while connection is still open (skipped when closing/draining).
    peer.liveness_probe(&mut session, &mut app, &mut model);

    // Initiate clean application close ONLY when no mandatory-close violation
    // and no clean peer Draining is already pending; otherwise let the SUT finish
    // its own Closing/Draining timer naturally so missed violations still fail R4.
    let initiate_app_close = session.sut_closed.is_none()
        && !model.draining_must_be_silent()
        && !model.has_pending_must_close();
    if initiate_app_close {
        model.note_local_app_close();
    }

    // Build silent-period / post-end probes, then drop `peer` so no harness
    // `FuzzLink` / `FuzzOutbox` clone outlives the R7 teardown check.
    let draining_probe = peer.build_probe_packet(&mut session);
    let post_end_probe = peer.build_probe_packet(&mut session);
    let draining_silent = model.draining_must_be_silent();
    drop(peer);

    let mem_after_hs = session
        .mem_after_handshake
        .saturating_sub(session.mem_before);
    // R3 termination + post-end silence + all parked tasks woken + R4 verify + R7 zero leak.
    session.finish_and_check_teardown(
        initiate_app_close,
        draining_silent,
        draining_probe,
        post_end_probe,
        |sess| {
            model.verify_close(sess.sut_closed.as_ref());
            app.verify_all_tasks_finish_and_drop();
        },
    );

    if stats_on {
        eprintln!(
            "STATS role={:?} mp={} steps={steps} hs_live={mem_after_hs} peak_live={peak_live} max_alloc={max_single_alloc}",
            cfg.sut_role,
            cfg.multipath_negotiated(),
        );
    }
});

fn check_r6(
    session: &hostile_peer::harness::EstablishedSession,
    app: &SutApplication,
    peer: &HostilePeer,
    step: usize,
    peak_live: &mut usize,
    max_single_alloc: &mut usize,
) {
    let largest = memory::largest();
    let live = memory::live().saturating_sub(session.mem_before);
    if live > *peak_live {
        *peak_live = live;
    }
    if largest > *max_single_alloc {
        *max_single_alloc = largest;
    }
    assert!(
        largest <= MAX_SINGLE_ALLOC,
        "R6 violation at step {step}: single SUT allocation {largest} exceeds limit {MAX_SINGLE_ALLOC}"
    );
    let stream_budget = app.active_stream_handles() * PER_STREAM_HANDLE_LIMIT;
    let path_budget = peer.active_path_count() * PER_PATH_LIMIT;
    let data_budget = usize::try_from(session.cfg.initial_max_data).unwrap_or(65_536) * 2;
    let limit = BASE_LIVE_LIMIT + stream_budget + path_budget + data_budget;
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
