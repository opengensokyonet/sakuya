//! What the tests check with.

use core::{
    fmt::Debug,
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
    time::Duration,
};
use std::{io, net::UdpSocket, time::Instant};

use futures_util::future::{Either, select};
use nitori_clock_tokio::TokioClock;
use sakuya_link::{
    AcceptingLinkBinding, ConnectingLinkBinding, EcnMarking, Link, LinkBinding, OutgoingDatagram,
};
use sakuya_udp_tokio::{
    BindError, BindingEndedError, InterfaceSelector, LinkEndedError, SendDatagramError, UdpBinding,
    UdpBindingConfig, UdpBindingRequest, UdpBindingScope, UdpLink, UdpLinkDriver,
};

use crate::interface::{Interface, parsed, powershell};

/// `WSAEMSGSIZE`.
const MESSAGE_TOO_LONG: i32 = 10040;

/// How long what follows from a change that is done may take.
const LIMIT: Duration = Duration::from_secs(5);

/// How long it may take until a binding has a socket at a new address. The system
/// checks it for duplicates for more than three seconds first.
pub(crate) const OPENS_WITHIN: Duration = Duration::from_secs(10);

pub(crate) type Driver = UdpLinkDriver<TokioClock>;
pub(crate) type Binding = UdpBinding<TokioClock>;
pub(crate) type Connection = UdpLink<TokioClock>;

/// Runs a test on a runtime of one thread: nothing of a binding or a link goes on
/// while the test waits for the system.
pub(crate) fn run(test: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime builds")
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(240), test)
                .await
                .expect("the test ends within four minutes");
        });
}

/// Waits for `future`, which is `what`.
pub(crate) async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    match tokio::time::timeout(LIMIT, future).await {
        Ok(output) => output,
        Err(_) => panic!("{what}: nothing after {LIMIT:?}"),
    }
}

/// Runs `script` in PowerShell while `future`, which is `what`, is waited for.
pub(crate) async fn while_running<T>(
    script: String,
    what: &str,
    future: impl Future<Output = T>,
) -> T {
    let script = tokio::task::spawn_blocking(move || powershell(&script));
    match select(script, pin!(future)).await {
        Either::Left((done, future)) => {
            done.expect("the script succeeds");
            within(what, future).await
        }
        Either::Right((output, script)) => {
            script.await.expect("the script succeeds");
            output
        }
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

pub(crate) fn driver() -> Driver {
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

/// Checks that the system refuses what is sent on `link`, and gives its error.
pub(crate) async fn is_refused(link: &Connection) -> io::Error {
    match try_send(link, b"nobody gets this").await {
        Err(SendDatagramError::Refused { source }) => source,
        other => panic!("a send on {:?}: {other:?}", link.id()),
    }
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

fn with_port(mut address: SocketAddr, port: u16) -> SocketAddr {
    address.set_port(port);
    address
}

/// Sends from `own` to the port of `binding` there, takes the link that this makes,
/// and has it answer.
///
/// The binding may have no socket there yet: this sends again and again, for
/// `limit`, and meanwhile does nothing with the binding but wait to accept.
pub(crate) async fn exchange_within(
    limit: Duration,
    binding: &Binding,
    own: SocketAddr,
) -> Connection {
    let to = with_port(own, binding.local_address().port());
    let started = Instant::now();
    let mut accept = pin!(binding.accept());
    let mut sender = None;
    let mut trouble = None;
    let link = loop {
        if sender.is_none() {
            // Nobody can have an address that is still checked for duplicates.
            match UdpSocket::bind(own) {
                Ok(socket) => sender = Some(socket),
                Err(error) => trouble = Some(error),
            }
        }
        if let Some(sender) = &sender
            && let Err(error) = sender.send_to(b"question", to)
        {
            trouble = Some(error);
        }
        if let Ok(link) = tokio::time::timeout(Duration::from_millis(100), accept.as_mut()).await {
            break link.unwrap_or_else(|end| panic!("what is sent to {to}: {end:?}"));
        }
        assert!(
            started.elapsed() < limit,
            "what is sent to {to} makes no link within {limit:?}; the last trouble with sending \
             it: {trouble:?}"
        );
    };
    println!("a link at {to} after {:?}", started.elapsed());
    let sender = sender.expect("something was sent");
    let from = sender.local_addr().expect("the socket has an address");
    let (local, peer) = (link.id().local, link.id().peer);
    assert_eq!(local, to, "the local end of the link");
    assert_eq!(
        (peer.ip(), peer.port()),
        (from.ip(), from.port()),
        "the other end of the link"
    );
    let payload = within("the first datagram of a link", link.recv())
        .await
        .unwrap_or_else(|end| panic!("what is sent to {to}: {end:?}"));
    assert_eq!(&payload.payload()[..], b"question");
    drop(payload);
    send(&link, "answer").await;
    receives(&sender, "answer", to);
    link
}

/// The same with a binding that has its socket at `own`, or is about to open it.
pub(crate) async fn exchange(binding: &Binding, own: SocketAddr) -> Connection {
    exchange_within(LIMIT, binding, own).await
}

/// Checks that `socket` gets `text` from `from`.
fn receives(socket: &UdpSocket, text: &str, from: SocketAddr) {
    socket
        .set_read_timeout(Some(LIMIT))
        .expect("a socket takes a timeout");
    let mut buffer = [0; 64];
    let (length, sender) = loop {
        match socket.recv_from(&mut buffer) {
            Ok(received) => break received,
            // What was sent before the binding had its socket was turned away.
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
            Err(error) => panic!("{text:?} from {from}: {error}"),
        }
    };
    let ends = (sender.ip(), sender.port());
    assert_eq!(ends, (from.ip(), from.port()), "who sends {text:?}");
    assert_eq!(&buffer[..length], text.as_bytes());
}

/// Why `link` ended, which it has or is about to.
pub(crate) async fn end_of(link: &Connection) -> LinkEndedError {
    let what = format!("the end of the link {:?}", link.id());
    within(&what, link.ended()).await
}

/// Why `binding` ended, which it has or is about to.
pub(crate) async fn end_of_binding(binding: &Binding) -> BindingEndedError {
    let what = format!("the end of the binding of {}", binding.local_address());
    within(&what, binding.ended()).await
}

/// Checks that `binding`, of the address `ip`, and `link` of it end because the
/// address is gone.
pub(crate) async fn ends_with_its_address(binding: &Binding, link: &Connection, ip: IpAddr) {
    let gone = BindingEndedError::AddressGone { address: ip };
    assert_eq!(end_of_binding(binding).await, gone);
    assert_eq!(
        end_of(link).await,
        LinkEndedError::BindingEnded { source: gone }
    );
}

/// Checks that `binding` goes on.
pub(crate) async fn goes_on(binding: &Binding) {
    let what = format!("the binding of {}", binding.local_address());
    lasts(&what, binding.ended()).await;
}

/// Checks that `link` goes on, and that something can be sent on it.
pub(crate) async fn link_goes_on(link: &Connection) {
    let what = format!("the link {:?}", link.id());
    lasts(&what, link.ended()).await;
    send(link, "still").await;
}
