//! Loom models of the ranked send strategy of `sakuya_connection`; see the
//! tests and the README.

#[cfg(not(sakuya_loom))]
compile_error!(
    "build with RUSTFLAGS=\"--cfg sakuya_loom\", so that the strategy takes loom's locks and atomics"
);
