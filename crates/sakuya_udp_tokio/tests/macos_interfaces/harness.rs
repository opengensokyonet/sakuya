//! What the tests set up and check with.

use core::{
    fmt::Debug,
    future::Future,
    net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6},
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
    time::Duration,
};
use std::{
    net::UdpSocket,
    process::{Command, Stdio},
    sync::OnceLock,
    thread::sleep,
    time::Instant,
};

use nitori_clock_tokio::TokioClock;
use sakuya_link::{
    AcceptingLinkBinding, ConnectingLinkBinding, EcnMarking, Link, LinkBinding, OutgoingDatagram,
};
use sakuya_udp_tokio::{
    BindError, InterfaceIndex, InterfaceSelector, LinkEndedError, SendDatagramError, UdpBinding,
    UdpBindingConfig, UdpBindingRequest, UdpBindingScope, UdpLink, UdpLinkDriver,
};

use crate::host::{Host, unused_number};

/// `EMSGSIZE`.
const MESSAGE_TOO_LONG: i32 = 40;

/// How long a program that is run may take.
const COMMAND_LIMIT: Duration = Duration::from_secs(10);

/// How long the system may check a new IPv6 address for duplicates.
const CHECK_LIMIT: Duration = Duration::from_secs(10);

pub(crate) type Driver = UdpLinkDriver<TokioClock>;
pub(crate) type Binding = UdpBinding<TokioClock>;
pub(crate) type Connection = UdpLink<TokioClock>;

/// Runs a test that takes root.
pub(crate) fn run(test: impl Future<Output = ()>) {
    assert!(is_root(), "{HOW_TO_RUN}");
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime builds")
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(120), test)
                .await
                .expect("the test ends within two minutes");
        });
}

pub(crate) const HOW_TO_RUN: &str = "run these tests with scripts/test_macos_interfaces.sh";

pub(crate) fn is_root() -> bool {
    static IS_ROOT: OnceLock<bool> = OnceLock::new();
    *IS_ROOT.get_or_init(|| run_program("/usr/bin/id", &["-u"]).trim() == "0")
}

/// Runs `program` to its end, and gives what it printed, or how it failed.
pub(crate) fn try_run(program: &str, arguments: &[&str]) -> Result<String, String> {
    let shown = format!("{program} {}", arguments.join(" "));
    let mut child = Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("{shown}: {error}"))?;
    let deadline = Instant::now() + COMMAND_LIMIT;
    while child
        .try_wait()
        .map_err(|error| format!("{shown}: {error}"))?
        .is_none()
    {
        if Instant::now() > deadline {
            if child.kill().is_ok() {
                let _ = child.wait();
            }
            return Err(format!("{shown}: not done after {COMMAND_LIMIT:?}"));
        }
        sleep(Duration::from_millis(5));
    }
    let output = child
        .wait_with_output()
        .map_err(|error| format!("{shown}: {error}"))?;
    let told = String::from_utf8_lossy(&output.stdout).into_owned();
    if output.status.success() {
        return Ok(told);
    }
    let error = String::from_utf8_lossy(&output.stderr);
    Err(format!(
        "{shown}: {}: {told}{}",
        output.status,
        error.trim()
    ))
}

fn run_program(program: &str, arguments: &[&str]) -> String {
    try_run(program, arguments).unwrap_or_else(|error| panic!("{error}"))
}

/// Runs `program` as root with the words of `arguments`.
pub(crate) fn try_as_root(program: &str, arguments: &str) -> Result<String, String> {
    println!("$ {program} {arguments}");
    let words = arguments.split_whitespace();
    if is_root() {
        try_run(program, &words.collect::<Vec<_>>())
    } else {
        let words: Vec<_> = ["-n", program].into_iter().chain(words).collect();
        try_run("/usr/bin/sudo", &words)
    }
}

pub(crate) fn as_root(program: &str, arguments: &str) {
    try_as_root(program, arguments).unwrap_or_else(|error| panic!("{error}"));
}

pub(crate) fn ifconfig(arguments: &str) {
    as_root("/sbin/ifconfig", arguments);
}

/// A virtual Ethernet interface and the one at its other end, both removed when the
/// test is done. The script that runs the tests knows the names too.
pub(crate) struct Interface {
    pub(crate) name: &'static str,
    /// The other end.
    pub(crate) far: &'static str,
}

impl Interface {
    /// The first of the two a test can have, with `addresses`, which can be used at
    /// once.
    pub(crate) fn first(addresses: &[&str]) -> Self {
        Self::new("feth770", "feth771", addresses)
    }

    /// The second.
    pub(crate) fn second(addresses: &[&str]) -> Self {
        Self::new("feth772", "feth773", addresses)
    }

    fn new(name: &'static str, far: &'static str, addresses: &[&str]) -> Self {
        for left_over in [name, far] {
            if exists(left_over) {
                ifconfig(&format!("{left_over} destroy"));
            }
        }
        let interface = Self { name, far };
        create(far);
        ifconfig(&format!("{far} up"));
        interface.create(addresses);
        interface
    }

    /// Makes this end, which is not there, with `addresses`.
    pub(crate) fn create(&self, addresses: &[&str]) {
        create(self.name);
        self.connect();
        self.set("up");
        for address in addresses {
            self.add(address);
        }
        for address in addresses {
            self.wait_for(without_length(address));
        }
    }

    /// Removes this end alone.
    pub(crate) fn destroy(&self) {
        self.set("destroy");
    }

    /// Takes the other end away, as if a cable was pulled.
    pub(crate) fn disconnect(&self) {
        self.set("-peer");
    }

    pub(crate) fn connect(&self) {
        self.set(&format!("peer {}", self.far));
    }

    pub(crate) fn set(&self, what: &str) {
        ifconfig(&format!("{} {what}", self.name));
    }

    /// Adds `address`, given with the length of its prefix.
    pub(crate) fn add(&self, address: &str) {
        let (ip, length) = address.split_once('/').expect("a prefix length is given");
        if ip.contains(':') {
            self.set(&format!("inet6 {ip} prefixlen {length} alias"));
        } else {
            self.set(&format!("inet {address} alias"));
        }
    }

    pub(crate) fn remove(&self, address: &str) {
        let ip = without_length(address);
        if link_local(parsed(ip)) {
            self.set(&format!("inet6 {ip}%{} -alias", self.name));
        } else if ip.contains(':') {
            self.set(&format!("inet6 {ip} -alias"));
        } else {
            self.set(&format!("inet {ip} -alias"));
        }
    }

    /// Waits until the system lets a socket have `ip`: it checks an IPv6 address for
    /// duplicates before.
    pub(crate) fn wait_for(&self, ip: &str) {
        let started = Instant::now();
        while let Err(error) = UdpSocket::bind(self.at(ip, 0)) {
            assert!(
                started.elapsed() < CHECK_LIMIT,
                "{ip} cannot be used on {} after {CHECK_LIMIT:?}: {error}\n{}",
                self.name,
                describe(self.name)
            );
            sleep(Duration::from_millis(20));
        }
        println!("{ip} can be used after {:?}", started.elapsed());
    }

    pub(crate) fn index(&self) -> InterfaceIndex {
        let index = nix::net::if_::if_nametoindex(self.name)
            .unwrap_or_else(|error| panic!("{}: {error}", self.name));
        InterfaceIndex::new(index).expect("no interface has the number 0")
    }

    /// `ip` and `port` on this interface.
    pub(crate) fn at(&self, ip: &str, port: u16) -> SocketAddr {
        match parsed(ip) {
            IpAddr::V6(v6) if v6.is_unicast_link_local() => {
                SocketAddrV6::new(v6, port, 0, self.index().get()).into()
            }
            ip => SocketAddr::new(ip, port),
        }
    }
}

impl Drop for Interface {
    fn drop(&mut self) {
        if std::thread::panicking() {
            println!("when the test failed:\n{}", describe(self.name));
        }
        for name in [self.name, self.far] {
            if exists(name)
                && let Err(error) = try_as_root("/sbin/ifconfig", &format!("{name} destroy"))
            {
                println!("{error}");
            }
        }
    }
}

fn exists(name: &str) -> bool {
    nix::net::if_::if_nametoindex(name).is_ok()
}

/// One that was just removed can be in the way for a moment.
fn create(name: &str) {
    let started = Instant::now();
    while let Err(error) = try_as_root("/sbin/ifconfig", &format!("{name} create")) {
        assert!(started.elapsed() < Duration::from_secs(5), "{error}");
        sleep(Duration::from_millis(50));
    }
}

/// What the system says of the interface `name`, its routes, and the UDP sockets of
/// this process. It does not panic.
fn describe(name: &str) -> String {
    let told = |program, arguments: &[&str]| {
        try_run(program, arguments).unwrap_or_else(|error| format!("{error}\n"))
    };
    let routes = told("/usr/sbin/netstat", &["-rn"]);
    let routes: Vec<_> = routes.lines().filter(|line| line.contains(name)).collect();
    let process = std::process::id().to_string();
    format!(
        "{}{}\n{}",
        told("/sbin/ifconfig", &[name]),
        routes.join("\n"),
        told(
            "/usr/sbin/lsof",
            &["-n", "-P", "-a", "-p", &process, "-i", "UDP"]
        )
    )
}

pub(crate) fn without_length(address: &str) -> &str {
    address.split('/').next().expect("a split gives something")
}

pub(crate) fn parsed(ip: &str) -> IpAddr {
    ip.parse().unwrap_or_else(|error| panic!("{ip}: {error}"))
}

fn link_local(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local())
}

/// The addresses at which this process has a UDP socket on `port`.
pub(crate) fn sockets_on(port: u16) -> Vec<IpAddr> {
    let (process, port) = (std::process::id().to_string(), format!("UDP:{port}"));
    let arguments = ["-n", "-P", "-a", "-p", &process, "-i", &port, "-F", "n"];
    // It fails when it finds none, without a word.
    let told = try_run("/usr/sbin/lsof", &arguments).unwrap_or_default();
    told.lines()
        .filter_map(|line| {
            let (ip, _) = line.strip_prefix('n')?.rsplit_once(':')?;
            let ip = ip.trim_matches(['[', ']']).split('%').next()?;
            Some(match ip.parse().ok()? {
                IpAddr::V6(v6) if v6.is_unicast_link_local() => without_scope(v6).into(),
                ip => ip,
            })
        })
        .collect()
}

/// `ip` as everyone else writes it: the kernel keeps the number of the interface in
/// the second group of a link-local address.
fn without_scope(ip: Ipv6Addr) -> Ipv6Addr {
    let mut segments = ip.segments();
    segments[1] = 0;
    segments.into()
}

/// Waits for `future`, which is `what`.
pub(crate) async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    let limit = Duration::from_secs(5);
    match tokio::time::timeout(limit, future).await {
        Ok(output) => output,
        Err(_) => panic!("{what}: nothing after {limit:?}"),
    }
}

pub(crate) fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

/// Checks that `future`, which is `what`, does not end while the reports of the
/// changes made before are taken in.
pub(crate) async fn lasts<T: Debug>(what: &str, future: impl Future<Output = T>) {
    if let Ok(output) = tokio::time::timeout(Duration::from_millis(300), future).await {
        panic!("{what}: {output:?}");
    }
}

/// A driver that hears of nothing that was done before.
pub(crate) fn driver() -> Driver {
    sleep(Duration::from_millis(500));
    UdpLinkDriver::new(TokioClock).expect("the interfaces are read")
}

pub(crate) fn bind(driver: &Driver, request: &UdpBindingRequest) -> Binding {
    driver
        .bind(request, UdpBindingConfig::server())
        .unwrap_or_else(|error| panic!("{request:?}: {error:?}"))
}

pub(crate) fn refused(driver: &Driver, request: &UdpBindingRequest) -> BindError {
    match driver.bind(request, UdpBindingConfig::server()) {
        Ok(binding) => panic!("{request:?} gives {}", binding.local_address()),
        Err(error) => error,
    }
}

pub(crate) fn address_on(ip: &str, interface: &Interface, port: u16) -> UdpBindingRequest {
    UdpBindingRequest {
        scope: UdpBindingScope::Address {
            address: parsed(ip),
            interface: Some(named(interface)),
        },
        port,
    }
}

pub(crate) fn named(interface: &Interface) -> InterfaceSelector {
    InterfaceSelector::Name(interface.name.to_owned())
}

pub(crate) async fn connect(binding: &Binding, peer: SocketAddr) -> Connection {
    within("a link", binding.connect(peer))
        .await
        .unwrap_or_else(|error| panic!("{peer}: {error:?}"))
}

pub(crate) async fn try_send(link: &Connection, payload: &[u8]) -> Result<(), SendDatagramError> {
    let batch = [OutgoingDatagram {
        payload,
        ecn: EcnMarking::NotEct,
    }];
    within("a send", link.send(&batch)).await.map(|_| ())
}

pub(crate) async fn send(link: &Connection, text: &str) {
    try_send(link, text.as_bytes())
        .await
        .unwrap_or_else(|error| panic!("{text} on {:?}: {error:?}", link.id()));
}

/// Whether the system takes one datagram of `size` bytes; `false` when it is too
/// large.
pub(crate) async fn takes(link: &Connection, size: usize) -> bool {
    match try_send(link, &vec![0; size]).await {
        Ok(()) => true,
        Err(SendDatagramError::Refused { source })
            if source.raw_os_error() == Some(MESSAGE_TOO_LONG) =>
        {
            false
        }
        Err(error) => panic!("{size} bytes on {:?}: {error:?}", link.id()),
    }
}

/// Has `host` send from `peer` to `own`, takes the link that this makes on
/// `binding`, and answers on it.
pub(crate) async fn exchange(
    binding: &Binding,
    host: &mut Host,
    peer: &str,
    own: &str,
) -> Connection {
    let link = arrives(binding, host, peer, own).await;
    let answer = format!("answer-{}", link.id().peer.port());
    send(&link, &answer).await;
    let got = host.receives(&answer);
    let own = SocketAddr::new(parsed(own), binding.local_address().port());
    assert_eq!((got.from, got.to.ip()), (own, parsed(peer)));
    link
}

/// Has `host` send from `peer` to `own`, and takes the link that this makes on
/// `binding`.
pub(crate) async fn arrives(
    binding: &Binding,
    host: &mut Host,
    peer: &str,
    own: &str,
) -> Connection {
    let number = unused_number();
    let port = binding.local_address().port();
    let text = format!("question-{number}");
    host.send(
        SocketAddr::new(parsed(peer), number),
        SocketAddr::new(parsed(own), port),
        &text,
    );
    let limit = Duration::from_secs(5);
    let link = match tokio::time::timeout(limit, binding.accept()).await {
        Ok(link) => link.unwrap_or_else(|end| panic!("{text}: {end:?}")),
        Err(_) => panic!(
            "{text} to {own} port {port} makes no link within {limit:?}; there are sockets at {:?}",
            sockets_on(port)
        ),
    };
    let ends = (
        link.id().local.ip(),
        link.id().peer.ip(),
        link.id().peer.port(),
    );
    assert_eq!(
        ends,
        (parsed(own), parsed(peer), number),
        "{text} makes its link"
    );
    let payload = within("the first datagram of a link", link.recv())
        .await
        .unwrap_or_else(|end| panic!("{text}: {end:?}"));
    assert_eq!(&payload.payload()[..], text.as_bytes());
    drop(payload);
    link
}

/// Makes `change` while something waits to accept on `binding`, and lets that wait
/// alone go on until `binding` has a socket at `ip`.
pub(crate) async fn opens_after(
    change: impl FnOnce(),
    binding: &Binding,
    ip: &str,
    limit: Duration,
) {
    let port = binding.local_address().port();
    let mut accept = pin!(binding.accept());
    lasts("nobody sends", accept.as_mut()).await;
    change();
    let started = Instant::now();
    loop {
        let sockets = sockets_on(port);
        if sockets.contains(&parsed(ip)) {
            println!("a socket at {ip} after {:?}", started.elapsed());
            return;
        }
        assert!(
            started.elapsed() < limit,
            "no socket at {ip} port {port} after {limit:?}, only at {sockets:?}"
        );
        let waited = tokio::time::timeout(Duration::from_millis(50), accept.as_mut()).await;
        if let Ok(link) = waited {
            panic!("nobody sends: {:?}", link.map(|link| link.id().clone()));
        }
    }
}

/// Why `link` ended, which it has or is about to.
pub(crate) async fn end_of(link: &Connection) -> LinkEndedError {
    within(
        &format!("the end of the link {:?}", link.id()),
        link.ended(),
    )
    .await
}

/// Checks that `binding` goes on.
pub(crate) async fn goes_on(binding: &Binding) {
    let what = format!("the binding of {}", binding.local_address());
    lasts(&what, binding.ended()).await;
}
