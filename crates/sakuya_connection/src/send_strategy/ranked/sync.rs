//! The locks and atomics the strategy shares with the application's threads,
//! but for the two atomics of [`held_wakes`](super::held_wakes). Under
//! `cfg(sakuya_loom)` they are loom's, so that a loom model explores their
//! interleavings and memory orderings; nothing else changes.
//!
//! Those two stay the standard library's, which loom does not see: they rely on
//! the one order of all `SeqCst` operations, while loom takes `SeqCst` loads
//! and stores for acquire and release ones, and would report wakes as lost that
//! are not.

#[cfg(not(sakuya_loom))]
pub(super) use core::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize};
#[cfg(sakuya_loom)]
pub(super) use loom::sync::{
    Mutex, MutexGuard,
    atomic::{AtomicBool, AtomicU8, AtomicUsize},
};
#[cfg(not(sakuya_loom))]
pub(super) use std::sync::{Mutex, MutexGuard};
