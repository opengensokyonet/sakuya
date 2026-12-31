use std::net::{IpAddr, SocketAddr};

use nitori_clock_tokio::TokioClock;
use sakuya_udp_tokio::{
    BindError, IpVersions, ReadInterfacesError, UdpBinding, UdpBindingConfig, UdpBindingRequest,
    UdpLinkDriver,
};
use snafu::Snafu;

/// A UDP binding cannot be made.
#[derive(Debug, Snafu)]
pub(crate) enum OpenBindingError {
    /// The network of this host cannot be read.
    #[snafu(transparent)]
    ReadInterfaces {
        /// Why.
        source: ReadInterfacesError,
    },
    /// The address cannot be bound.
    #[snafu(transparent)]
    Bind {
        /// Why.
        source: BindError,
    },
}

/// Bind the outbound client socket.
pub(crate) fn bind_client(address: SocketAddr) -> Result<UdpBinding<TokioClock>, OpenBindingError> {
    bind(address, UdpBindingConfig::client())
}

/// Bind a listening socket, including a server's preferred address.
pub(crate) fn bind_server(address: SocketAddr) -> Result<UdpBinding<TokioClock>, OpenBindingError> {
    bind(address, UdpBindingConfig::server())
}

/// A UDP binding on `address`: on every address of the host for the
/// unspecified one, IPv4 too for that of IPv6.
fn bind(
    address: SocketAddr,
    config: UdpBindingConfig,
) -> Result<UdpBinding<TokioClock>, OpenBindingError> {
    let request = match address.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            UdpBindingRequest::host(IpVersions::V4, address.port())
        }
        IpAddr::V6(ip) if ip.is_unspecified() => {
            UdpBindingRequest::host(IpVersions::Both, address.port())
        }
        ip => UdpBindingRequest::address(ip, address.port()),
    };
    let driver = UdpLinkDriver::new(TokioClock)?;
    Ok(driver.bind(&request, config)?)
}
