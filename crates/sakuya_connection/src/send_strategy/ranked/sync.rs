//! The locks and atomics the strategy shares with the application's threads.
//! Under `cfg(sakuya_loom)` they are loom's, so that a loom model explores
//! their interleavings and memory orderings; nothing else changes.

#[cfg(not(sakuya_loom))]
pub(super) use core::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize};
#[cfg(sakuya_loom)]
pub(super) use loom::sync::{
    Mutex, MutexGuard,
    atomic::{AtomicBool, AtomicU8, AtomicUsize},
};
#[cfg(not(sakuya_loom))]
pub(super) use std::sync::{Mutex, MutexGuard};
