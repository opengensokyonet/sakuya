//! What the tests set up and check with.

use core::{
    future::Future,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll, Waker},
    time::Duration,
};
use std::process::{Child, Command, Stdio};

use nitori_clock_tokio::TokioClock;
use sakuya_link::{ConnectingLinkBinding, EcnMarking, Link, OutgoingDatagram};
use sakuya_udp_tokio::{
    BindError, InterfaceIndex, InterfaceSelector, LinkEndedError, SendDatagramError, UdpBinding,
    UdpBindingConfig, UdpBindingRequest, UdpBindingScope, UdpLink, UdpLinkDriver,
};

/// `EMSGSIZE`.
pub(crate) const MESSAGE_TOO_LONG: i32 = 90;

pub(crate) type Driver = UdpLinkDriver<TokioClock>;
pub(crate) type Binding = UdpBinding<TokioClock>;

pub(crate) fn run(test: impl Future<Output = ()>) {
    assert!(
        std::env::var_os("SAKUYA_NETWORK_NAMESPACE").is_some(),
        "run these tests with scripts/test_network_namespace.sh"
    );
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime builds")
        .block_on(test);
}

/// Runs `ip` with the words of `arguments`.
pub(crate) fn ip(arguments: &str) {
    let status = Command::new("ip")
        .args(arguments.split_whitespace())
        .status()
        .expect("ip runs");
    assert!(status.success(), "ip {arguments}");
}

/// An interface, removed when the test is done.
pub(crate) struct Interface(pub(crate) &'static str);

impl Interface {
    /// One without another end: what it sends is gone.
    pub(crate) fn dummy(name: &'static str, addresses: &[&str]) -> Self {
        ip(&format!("link add {name} type dummy"));
        Self(name).with(addresses)
    }

    /// One with another end, named `peer`.
    pub(crate) fn pair(name: &'static str, peer: &str, addresses: &[&str]) -> Self {
        ip(&format!("link add {name} type veth peer name {peer}"));
        ip(&format!("link set {peer} up"));
        Self(name).with(addresses)
    }

    pub(crate) fn with(self, addresses: &[&str]) -> Self {
        ip(&format!("link set {} up", self.0));
        for address in addresses {
            self.add(address);
        }
        self
    }

    pub(crate) fn add(&self, address: &str) {
        let nodad = if address.contains(':') { "nodad" } else { "" };
        ip(&format!("address add {address} dev {} {nodad}", self.0));
    }

    pub(crate) fn remove(&self, address: &str) {
        ip(&format!("address del {address} dev {}", self.0));
    }

    pub(crate) fn set(&self, what: &str) {
        ip(&format!("link set {} {what}", self.0));
    }

    pub(crate) fn index(&self) -> InterfaceIndex {
        InterfaceIndex::new(nix::net::if_::if_nametoindex(self.0).unwrap()).unwrap()
    }

    /// How many bytes it has sent.
    pub(crate) fn sent(&self) -> u64 {
        let table = std::fs::read_to_string("/proc/thread-self/net/dev").unwrap();
        let prefix = format!("{}:", self.0);
        table
            .lines()
            .find_map(|line| line.trim_start().strip_prefix(&prefix))
            .and_then(|counters| counters.split_whitespace().nth(8)?.parse().ok())
            .expect("the interface has a counter of bytes sent")
    }
}

impl Drop for Interface {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["link", "del", self.0])
            .stderr(Stdio::null())
            .status();
    }
}

/// A host behind an interface: another network namespace.
pub(crate) struct Host(pub(crate) &'static str);

impl Host {
    pub(crate) fn new(name: &'static str) -> Self {
        ip(&format!("netns add {name}"));
        let host = Self(name);
        // Its addresses can be used at once.
        host.run("for f in /proc/sys/net/ipv6/conf/{all,default}/accept_dad; do echo 0 >$f; done");
        host
    }

    /// Runs `script` with bash.
    pub(crate) fn run(&self, script: &str) {
        let status = Command::new("ip")
            .args(["netns", "exec", self.0, "bash", "-ec", script])
            .status()
            .expect("ip runs");
        assert!(status.success(), "{script}");
    }

    pub(crate) fn ip(&self, arguments: &str) {
        ip(&format!("-n {} {arguments}", self.0));
    }

    /// Has it send "ping" to `to` and print the four bytes of the reply.
    pub(crate) fn ping(&self, to: SocketAddr) -> Child {
        let script = "exec 3<>/dev/udp/$0/$1; printf ping >&3; timeout 3 head -c 4 <&3";
        Command::new("ip")
            .args(["netns", "exec", self.0, "bash", "-c", script])
            .args([to.ip().to_string(), to.port().to_string()])
            .stdout(Stdio::piped())
            .spawn()
            .expect("ip runs")
    }
}

/// A setting of the kernel, as it was again when the test is done.
pub(crate) struct Setting {
    path: &'static str,
    before: String,
}

impl Setting {
    pub(crate) fn new(path: &'static str, value: &str) -> Self {
        let before = std::fs::read_to_string(path).unwrap();
        std::fs::write(path, value).unwrap();
        Self { path, before }
    }
}

impl Drop for Setting {
    fn drop(&mut self) {
        let _ = std::fs::write(self.path, &self.before);
    }
}

/// Undoes something with `ip` and these words when the test is done.
pub(crate) struct Undo(pub(crate) &'static str);

impl Drop for Undo {
    fn drop(&mut self) {
        let _ = Command::new("ip").args(self.0.split_whitespace()).status();
    }
}

/// How many UDP sockets are on `port` that take IPv6.
pub(crate) fn sockets_on(port: u16) -> usize {
    let table = std::fs::read_to_string("/proc/thread-self/net/udp6").unwrap();
    let port = format!(":{port:04X}");
    table
        .lines()
        .filter_map(|line| line.split_whitespace().nth(1))
        .filter(|local| local.ends_with(&port))
        .count()
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = Command::new("ip").args(["netns", "del", self.0]).status();
    }
}

pub(crate) async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .expect("finishes in time")
}

pub(crate) fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

/// Lets the runtime see the reports of the changes made before.
pub(crate) async fn settle() {
    tokio::time::sleep(Duration::from_millis(50)).await;
}

pub(crate) fn driver() -> Driver {
    UdpLinkDriver::new(TokioClock).expect("the interfaces are read")
}

pub(crate) fn bind(driver: &Driver, request: &UdpBindingRequest) -> Binding {
    driver
        .bind(request, UdpBindingConfig::server())
        .unwrap_or_else(|error| panic!("{request:?}: {error}"))
}

pub(crate) fn refused(driver: &Driver, request: &UdpBindingRequest) -> BindError {
    match driver.bind(request, UdpBindingConfig::server()) {
        Ok(_) => panic!("{request:?} is not refused"),
        Err(error) => error,
    }
}

pub(crate) fn address(text: &str, port: u16) -> UdpBindingRequest {
    UdpBindingRequest::address(text.parse().unwrap(), port)
}

pub(crate) fn address_on(text: &str, interface: &str, port: u16) -> UdpBindingRequest {
    UdpBindingRequest {
        scope: UdpBindingScope::Address {
            address: text.parse().unwrap(),
            interface: Some(named(interface)),
        },
        port,
    }
}

pub(crate) fn named(name: &str) -> InterfaceSelector {
    InterfaceSelector::Name(name.to_owned())
}

pub(crate) async fn connect(binding: &Binding, peer: &str) -> UdpLink<TokioClock> {
    within(binding.connect(peer.parse().unwrap()))
        .await
        .unwrap_or_else(|error| panic!("{peer}: {error:?}"))
}

/// Whether the system takes one datagram of `size` bytes; `false` when it is too
/// large.
pub(crate) async fn takes(link: &UdpLink<TokioClock>, size: usize) -> bool {
    let payload = vec![0; size];
    let batch = [OutgoingDatagram {
        payload: &payload,
        ecn: EcnMarking::NotEct,
    }];
    match within(link.send(&batch)).await {
        Ok(_) => true,
        Err(SendDatagramError::Refused { source }) => {
            assert_eq!(source.raw_os_error(), Some(MESSAGE_TOO_LONG));
            false
        }
        Err(error) => panic!("{error}"),
    }
}

/// The size limit of `link`, which is exactly what the system takes.
pub(crate) async fn limit(link: &UdpLink<TokioClock>) -> usize {
    let limit = link.max_datagram_size().unwrap();
    assert!(takes(link, limit).await, "{limit} bytes are sent");
    assert!(!takes(link, limit + 1).await, "{limit} + 1 bytes are not");
    limit
}

pub(crate) fn disconnected(interface: InterfaceIndex) -> LinkEndedError {
    LinkEndedError::Disconnected { interface }
}
