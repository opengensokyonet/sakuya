//! What sakuya's UDP links read of the interfaces of macOS that takes unsafe
//! code.
//!
//! - `open_network_events` opens a socket on which the kernel tells that an
//!   interface was disconnected or connected, appeared or went away, and that
//!   an address was added or removed. The routing socket does not tell the
//!   first two, and leaves out some addresses.
//! - `interface_mtus` reads the MTU of every interface.
//!
//! It is a crate of its own so that the one with the links can forbid unsafe
//! code; reading the events is left to that one. On other systems than macOS
//! this crate is empty.

#[cfg(target_os = "macos")]
mod interface_mtus;
#[cfg(target_os = "macos")]
mod network_events;

#[cfg(target_os = "macos")]
pub use interface_mtus::{InterfaceMtu, interface_mtus};
#[cfg(target_os = "macos")]
pub use network_events::{OpenNetworkEventsError, open_network_events};
