//! Loom models of the send buffer budget of `sakuya_stream_v1`; see the tests
//! and the README.

extern crate alloc;

#[cfg(not(sakuya_loom))]
compile_error!(
    "build with RUSTFLAGS=\"--cfg sakuya_loom\", so that the budget takes loom's lock and atomics"
);

mod sync {
    pub(crate) use loom::sync::{Mutex, MutexGuard, atomic::AtomicUsize};
}

// Compile the production modules here so only this workspace needs loom.
#[path = "../../../crates/sakuya_stream_v1/src"]
mod stream {
    use sakuya_stream_v1::send::{
        flow_control::{
            AdmissionGuard, FullCeilingAdmission, SendFlowContext, SendFlowControlPolicy,
            StreamCreditEvent, WriteAttempt,
        },
        local_reset::LocalResetTarget,
    };

    #[path = "send/flow_control/budget.rs"]
    pub mod budget;
    pub mod waker_registration;
}

pub use stream::{budget, waker_registration};
