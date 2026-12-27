//! The send budget and its waiters use these primitives. The independent
//! send-buffer-loom models compile the same modules with loom's in their place.

pub(crate) use core::sync::atomic::AtomicUsize;
pub(crate) use std::sync::{Mutex, MutexGuard};
