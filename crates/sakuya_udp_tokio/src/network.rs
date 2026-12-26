//! The network of this host as the links need it: its interfaces, their MTUs
//! and their addresses, kept as the system reports changes.
//!
//! Nothing runs in the background. A [`Network`] takes in what the system has
//! reported whenever it is asked something, and a wait on a binding or a link
//! reads the reports that arrive meanwhile, for everyone.

#[cfg(target_os = "linux")]
use core::net::SocketAddr;
use core::{
    future::Future,
    net::IpAddr,
    pin::pin,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Duration,
};
use std::{
    io,
    sync::{Mutex, MutexGuard, Weak},
    time::Instant,
};

use futures_util::future::{Either, select};
use nitori_clock::MonotonicClock;
use tokio::sync::Notify;

#[cfg(any(test, not(target_os = "linux")))]
pub(crate) use self::interfaces::LocalAddress;
pub(crate) use self::interfaces::{
    Attachment, Change, InterfaceAddress, InterfaceFacts, Interfaces, Loss, Mtu, Tie, Update,
};
use crate::{request::InterfaceIndex, shared::lock, sys::NetworkWatch};

#[cfg(test)]
pub(crate) mod fixture;
mod interfaces;

/// How long after a read of everything that failed, or that may have come too early,
/// a wait reads again.
const READ_AGAIN_AFTER: Duration = Duration::from_secs(1);

/// What the system has reported since it was last asked.
pub(crate) enum Report {
    #[cfg_attr(
        windows,
        allow(dead_code, reason = "Windows has everything read again")
    )]
    Updates(Vec<Update>),
    /// Some reports were lost, or say only that something changed: a new read of
    /// everything tells what the interfaces are now.
    Missed,
}

/// Where the system sends datagrams for some peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Route {
    pub(crate) interface: InterfaceIndex,
    /// The local address they are sent from.
    pub(crate) source: IpAddr,
}

/// The MTU of one interface for one version of IP, with the generation of the
/// interfaces it was read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct KnownMtu {
    pub(crate) generation: u64,
    /// `None`: the interface is gone.
    pub(crate) mtu: Option<usize>,
}

/// What hears of the changes of the network. It is called without a lock of the
/// network held.
pub(crate) trait NetworkListener {
    /// An interface, a connection of one, or an address is gone. Every listener
    /// hears of it before any hears that the network
    /// [changed](Self::network_changed): what one lets go of here, another can
    /// take there, like the port on an address that moved to another interface.
    fn something_lost(&self);

    /// Something is new, different or gone.
    fn network_changed(&self);
}

/// The reads of everything, those that failed included.
#[derive(Clone, Copy)]
struct Reads {
    count: u64,
    /// When the last one was. A wait can be made anew for each datagram, so it is not
    /// for the waits to keep this.
    last: Instant,
    /// No report may tell when a new read finds something else, so the waits read
    /// again after a while.
    again: bool,
}

/// The interfaces of this host and the reports of their changes, with the
/// bindings that depend on them.
pub(crate) struct Network<L> {
    watch: NetworkWatch,
    /// Held while reports are taken, so that they are taken in in order.
    interfaces: Mutex<Interfaces>,
    /// How many times the interfaces have changed; written under their lock.
    generation: AtomicU64,
    /// The interfaces have to be read again and could not be yet;
    /// written under their lock.
    outdated: AtomicBool,
    /// Its lock is taken last.
    reads: Mutex<Reads>,
    /// Tells the waits that [`Reads::again`] was set.
    read_again_set: Notify,
    changed: Notify,
    listeners: Mutex<Vec<Weak<L>>>,
    /// Has every read fail.
    #[cfg(test)]
    reads_fail: AtomicBool,
}

impl<L: NetworkListener> Network<L> {
    /// Reads the interfaces, and has the system report their changes from
    /// then on.
    ///
    /// # Panics
    ///
    /// Panics outside a tokio runtime with its IO driver on.
    pub(crate) fn open() -> io::Result<Self> {
        let watch = NetworkWatch::open()?;
        let mut interfaces = Interfaces::default();
        interfaces.adopt(watch.read_all()?);
        let network = Self {
            watch,
            interfaces: Mutex::new(interfaces),
            generation: AtomicU64::new(0),
            outdated: AtomicBool::new(false),
            reads: Mutex::new(Reads {
                count: 0,
                last: Instant::now(),
                again: false,
            }),
            read_again_set: Notify::new(),
            changed: Notify::new(),
            listeners: Mutex::new(Vec::new()),
            #[cfg(test)]
            reads_fail: AtomicBool::new(false),
        };
        // What changed during the read, and whether to read again later.
        network.catch_up();
        Ok(network)
    }

    /// Has `listener` hear of changes for as long as it lives.
    pub(crate) fn listen(&self, listener: Weak<L>) {
        let mut listeners = lock(&self.listeners);
        listeners.retain(|listener| listener.strong_count() > 0);
        listeners.push(listener);
    }

    /// Takes in what the system has reported. It costs no system call while
    /// the runtime has seen no report arrive, unless reports were lost and
    /// the interfaces could not be read again: then it tries that.
    pub(crate) fn refresh(&self) {
        if self.watch.has_reports() || self.outdated.load(Ordering::Relaxed) {
            self.take_reports(NetworkWatch::take, None);
        }
    }

    /// Takes in what the system has reported, also what the runtime has not
    /// seen arrive yet.
    pub(crate) fn catch_up(&self) {
        self.take_reports(NetworkWatch::take_now, None);
    }

    /// Reads everything again, whether or not a report says that something
    /// changed: for when a call shows what no report has told.
    pub(crate) fn read_again(&self) {
        {
            let _interfaces = self.interfaces();
            self.outdated.store(true, Ordering::Relaxed);
        }
        self.catch_up();
    }

    /// Takes in what `take` gives, and reads everything again if that is needed. With
    /// `due`, it always reads, but does nothing at all if there have been more reads
    /// than that.
    fn take_reports(&self, take: fn(&NetworkWatch) -> Option<Report>, due: Option<u64>) {
        let (change, read_again_set) = {
            let mut interfaces = self.interfaces();
            // Looked at under the lock that is held through a read: of those who come
            // for the same one, the others find it done.
            if due.is_some_and(|count| lock(&self.reads).count != count) {
                return;
            }
            let mut missed = due.is_some() || self.outdated.load(Ordering::Relaxed);
            let mut change = Change::Nothing;
            let mut take = take;
            loop {
                while let Some(report) = take(&self.watch) {
                    match report {
                        Report::Updates(updates) => {
                            for update in updates {
                                change = change.max(interfaces.apply(update));
                            }
                        }
                        Report::Missed => missed = true,
                    }
                }
                if !missed {
                    break;
                }
                let read = self.read_all();
                {
                    let mut reads = lock(&self.reads);
                    reads.count += 1;
                    reads.last = Instant::now();
                }
                let Ok(read) = read else {
                    break;
                };
                change = change.max(interfaces.adopt(read));
                missed = false;
                // What changed during the read, before anything depends on it.
                take = NetworkWatch::take_now;
            }
            self.outdated.store(missed, Ordering::Relaxed);
            let read_again_set = self.set_read_again(missed || self.is_unsettled());
            if change != Change::Nothing {
                self.generation.fetch_add(1, Ordering::Release);
            }
            (change, read_again_set)
        };
        if read_again_set {
            self.read_again_set.notify_waiters();
        }
        if change != Change::Nothing {
            self.tell(change);
        }
    }

    /// Has the next one that takes reports find that some were lost.
    #[cfg(test)]
    pub(crate) fn lose_reports(&self) {
        self.outdated.store(true, Ordering::Relaxed);
    }

    fn read_all(&self) -> io::Result<Vec<Update>> {
        #[cfg(test)]
        if self.reads_fail.load(Ordering::Relaxed) {
            // As long as a read of many interfaces takes.
            std::thread::sleep(Duration::from_millis(50));
            return Err(io::ErrorKind::Other.into());
        }
        self.watch.read_all()
    }

    /// Whether the last read can have come too early without a report to follow.
    fn is_unsettled(&self) -> bool {
        #[cfg(windows)]
        return self.watch.is_unsettled();
        #[cfg(not(windows))]
        false
    }

    /// Whether it was not set before and is now. The caller then tells the waits,
    /// once it has released the interfaces: they may be looked at at once.
    fn set_read_again(&self, again: bool) -> bool {
        let was_set = core::mem::replace(&mut lock(&self.reads).again, again);
        again && !was_set
    }

    /// Has the listeners hear of `change`, and then wakes those who wait for
    /// one.
    fn tell(&self, change: Change) {
        let listeners = lock(&self.listeners).clone();
        // A listener is held only while it is called, so that a binding that is
        // dropped meanwhile frees its port as soon as it can.
        if change == Change::Loss {
            for listener in listeners.iter().filter_map(Weak::upgrade) {
                listener.something_lost();
            }
        }
        for listener in listeners.iter().filter_map(Weak::upgrade) {
            listener.network_changed();
        }
        self.changed.notify_waiters();
    }

    /// The interfaces as last taken in.
    pub(crate) fn interfaces(&self) -> MutexGuard<'_, Interfaces> {
        lock(&self.interfaces)
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// The MTU of `interface` for what it sends to `peer`.
    pub(crate) fn mtu(&self, interface: InterfaceIndex, peer: IpAddr) -> KnownMtu {
        let interfaces = self.interfaces();
        KnownMtu {
            generation: self.generation(),
            mtu: interfaces
                .get(interface)
                .map(|facts| facts.mtu.towards(peer)),
        }
    }

    /// Where the system sends datagrams from `port` to `peer`, given the local
    /// address or the interface they are sent from.
    #[cfg(target_os = "linux")]
    pub(crate) fn route(
        &self,
        port: u16,
        peer: SocketAddr,
        source: Option<IpAddr>,
        interface: Option<InterfaceIndex>,
    ) -> io::Result<Route> {
        self.watch.route(port, peer, source, interface)
    }

    /// Whether a route leads from `port` to `peer` through `interface`; also
    /// `true` when the system does not say.
    #[cfg(target_os = "linux")]
    pub(crate) fn leads(&self, port: u16, peer: SocketAddr, interface: InterfaceIndex) -> bool {
        self.watch.leads(port, peer, interface).unwrap_or(true)
    }

    /// Waits until the generation is no longer `seen`.
    pub(crate) async fn changed_from<C: MonotonicClock>(&self, clock: &C, seen: u64) {
        self.during(clock, async {
            loop {
                let mut changed = pin!(self.changed.notified());
                changed.as_mut().enable();
                self.refresh();
                if self.generation() != seen {
                    return;
                }
                changed.await;
            }
        })
        .await;
    }

    /// Waits for `wait`, and takes in what is reported meanwhile.
    ///
    /// Each report wakes every wait, and the first to run takes it in. Were it
    /// one wait's turn to read for all, one that is held without being polled
    /// would keep the end of a link from the waits on every binding.
    pub(crate) async fn during<C: MonotonicClock, T>(
        &self,
        clock: &C,
        wait: impl Future<Output = T>,
    ) -> T {
        match select(pin!(wait), pin!(self.read_reports(clock))).await {
            Either::Left((output, _)) => output,
            Either::Right((never, _)) => never,
        }
    }

    async fn read_reports<C: MonotonicClock>(&self, clock: &C) -> ! {
        loop {
            // Where the last read failed, this leaves the next one to its time: not
            // every wait is to do one.
            if self.watch.has_reports() {
                self.take_reports(NetworkWatch::take, None);
            }
            match select(pin!(self.watch.readable()), pin!(self.read_is_due(clock))).await {
                Either::Left(((), _)) => {}
                // Of the waits that slept for the same read, one does it.
                Either::Right((count, _)) => {
                    self.take_reports(NetworkWatch::take_now, Some(count));
                }
            }
        }
    }

    /// Waits until it is time to read everything again without a report, if that has
    /// to be done, and gives how many reads there were before.
    async fn read_is_due<C: MonotonicClock>(&self, clock: &C) -> u64 {
        loop {
            let mut set = pin!(self.read_again_set.notified());
            set.as_mut().enable();
            let reads = *lock(&self.reads);
            if reads.again {
                let left = READ_AGAIN_AFTER.saturating_sub(reads.last.elapsed());
                clock.sleep_until(clock.now() + left).await;
                return reads.count;
            }
            set.await;
        }
    }
}

#[cfg(test)]
mod tests;
