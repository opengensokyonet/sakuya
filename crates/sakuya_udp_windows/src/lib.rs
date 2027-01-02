//! System calls of Windows for UDP sockets, as safe functions: socket options, a
//! receive with its control messages, the interfaces and their addresses, and
//! the reports of changes.
//!
//! The oldest systems it is for are Windows 10 version 2004 and Windows Server
//! 2022. On other systems than Windows the crate is empty.

#[cfg(windows)]
mod address;
#[cfg(any(windows, test))]
mod control;
#[cfg(any(windows, test))]
mod delivery;
#[cfg(windows)]
mod interfaces;
#[cfg(windows)]
mod options;
#[cfg(windows)]
mod receive;
#[cfg(windows)]
mod subscription;

#[cfg(windows)]
pub use self::{
    control::Arrival,
    interfaces::{
        Adapter, DadState, InterfaceLuid, IpInterface, IpVersion, UnicastAddress, adapter,
        ip_interfaces, unicast_addresses,
    },
    options::{
        ignore_icmp_errors, segments_sends, set_exclusive_address_use, set_path_mtu_probe,
        set_receive_ecn, set_receive_packet_info,
    },
    receive::{AdoptSocketError, MessageSocket, Received},
    subscription::{ChangeHandler, ChangeKind, ChangeSubscription, NetworkChange, SubscribeError},
};
