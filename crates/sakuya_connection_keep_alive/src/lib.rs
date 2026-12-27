//! Keeping a connection from its idle timeout (RFC 9000 §10.1.2).
//!
//! Run [`keep_alive`] alongside the connection driver to request a PING on
//! each active path at regular intervals. The peer's acknowledgments keep
//! both ends active even when the application is silent. This needs no
//! extra protocol part. Dropping the future stops the requests.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

mod interval;
mod pinging;

pub use interval::{KeepAliveInterval, ZeroKeepAliveIntervalError};
pub use pinging::{KeepAliveAccess, keep_alive};
