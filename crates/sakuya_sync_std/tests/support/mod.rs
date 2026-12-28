//! A link and packets for the tests: only the link's identity takes part
//! in routing.

use std::future::Pending;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use sakuya_link::{
    ArrivalFacts, BindingId, Link, LinkId, MIN_DATAGRAM_SIZE, OutgoingDatagram, ReceivedDatagram,
    SendAcceptance,
};

/// This side's end of a test link.
pub type Local = u32;
/// The peer's end of a test link.
pub type Peer = u32;
/// A datagram of the tests.
pub type Datagram = ReceivedDatagram<Vec<u8>, TestLink>;

/// A link of the tests, which never receives and whose sends never
/// complete.
#[derive(Clone, Debug)]
pub struct TestLink(LinkId<Local, Peer>);

impl Link for TestLink {
    fn allows_any_first_byte(&self) -> bool {
        true
    }

    type Local = Local;
    type Peer = Peer;
    type LentPayload<'a> = Box<[u8]>;
    type Instant = Duration;
    type MaxDatagramSizeError = !;
    type SendError = !;
    type RecvError = !;
    type Recv<'a>
        = Pending<Result<ReceivedDatagram<Box<[u8]>, Self>, !>>
    where
        Self: 'a;
    type Ended = Pending<!>;
    type Send<'a> = Pending<Result<SendAcceptance<Duration>, !>>;
    type MaxDatagramSizeChanged = Pending<()>;

    fn id(&self) -> &LinkId<Local, Peer> {
        &self.0
    }

    fn may_mark_ecn(&self) -> bool {
        false
    }

    fn max_datagram_size(&self) -> Result<usize, !> {
        Ok(MIN_DATAGRAM_SIZE)
    }

    fn recv(&self) -> Self::Recv<'_> {
        std::future::pending()
    }

    fn ended(&self) -> Self::Ended {
        std::future::pending()
    }

    fn send<'a>(&self, _batch: &'a [OutgoingDatagram<'a>]) -> Self::Send<'a> {
        std::future::pending()
    }

    fn max_datagram_size_changed(&self) -> Pending<()> {
        std::future::pending()
    }
}

static NEXT_PEER: AtomicU32 = AtomicU32::new(1);

/// A new link from the local end `local`, with a peer end no other link of
/// this function has.
pub fn link(local: Local) -> TestLink {
    TestLink(LinkId::new::<TestLink>(
        local,
        NEXT_PEER.fetch_add(1, Ordering::Relaxed),
        &BindingId::new(),
    ))
}

/// `bytes` as they arrived on `link`, lent as a link lends them to routing.
pub fn datagram<'a>(bytes: &'a [u8], link: &TestLink) -> ReceivedDatagram<&'a [u8], TestLink> {
    ReceivedDatagram::new(bytes, ArrivalFacts::new(link.clone(), Duration::ZERO, None))
}

/// A version 1 0-RTT packet with the eight-byte connection IDs `dcid` and
/// `scid`, a two-byte packet number and `payload` protected bytes.
pub fn zero_rtt(dcid: [u8; 8], scid: [u8; 8], payload: u8) -> Vec<u8> {
    // long header, fixed bit, 0-RTT, a two-byte packet number
    let mut packet = vec![0x80 | 0x40 | (0b01 << 4) | 0x01];
    packet.extend(1_u32.to_be_bytes());
    packet.push(8);
    packet.extend(dcid);
    packet.push(8);
    packet.extend(scid);
    let length = 2 + payload;
    assert!(
        length < 64,
        "the length fits a one-byte variable-length integer"
    );
    packet.push(length);
    packet.extend(std::iter::repeat_n(0xa5, usize::from(length)));
    packet
}

/// Own every thread as soon as it is spawned, including during unwinding.
#[derive(Default)]
pub struct Workers {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handles: Vec<std::thread::JoinHandle<()>>,
}

impl Workers {
    pub fn spawn(&mut self, run: impl FnOnce(&std::sync::atomic::AtomicBool) + Send + 'static) {
        let stop = std::sync::Arc::clone(&self.stop);
        self.handles.push(std::thread::spawn(move || run(&stop)));
    }

    fn join_all(&mut self) -> std::thread::Result<()> {
        self.stop.store(true, Ordering::Relaxed);
        let mut first = Ok(());
        for handle in self.handles.drain(..) {
            first = first.and(handle.join());
        }
        first
    }

    pub fn finish(mut self) {
        if let Err(panic) = self.join_all() {
            std::panic::resume_unwind(panic);
        }
    }
}

impl Drop for Workers {
    fn drop(&mut self) {
        // Preserve the reader's original panic when cleanup itself finds
        // a failed worker. On normal completion finish reports worker errors.
        let _ = self.join_all();
    }
}
