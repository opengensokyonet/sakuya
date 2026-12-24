//! Reading the adapters of Windows, and hearing of their changes from callbacks on
//! a thread of the system.
//!
//! A report names what changed and is unreliable in all else, so everything is
//! read again after any. Only that a connection was lost and is back has to be
//! noted at once, because a later read does not show it.

use core::sync::atomic::{AtomicBool, Ordering};
use std::{io, sync::Mutex, time::Instant};

use sakuya_udp_windows::{
    ChangeHandler, ChangeKind, ChangeSubscription, DadState, InterfaceLuid, IpVersion,
    NetworkChange, adapter, ip_interfaces, unicast_addresses,
};

use super::{
    change_signal::ChangeSignal,
    connection_counts::ConnectionCounts,
    known_adapters::{Adapter, Address, IpInterface, KnownAdapters, Tables},
};
use crate::{
    network::{Report, Update},
    request::InterfaceIndex,
    shared::lock,
};

/// The system's reports of the changes of adapters and addresses.
///
/// Of its locks, the one of `known` is taken before the one of the connections. A
/// callback takes only the latter, and waits for nothing else.
pub(crate) struct NetworkWatch {
    changes: ChangeSubscription<Changes>,
    known: Mutex<KnownAdapters<InterfaceLuid>>,
    /// See [`is_unsettled`](Self::is_unsettled); written under the lock of `known`.
    unsettled: AtomicBool,
}

/// What the callbacks note.
#[derive(Default)]
struct Changes {
    signal: ChangeSignal,
    connections: Mutex<ConnectionCounts<InterfaceLuid>>,
}

impl Changes {
    /// Looks at an adapter and counts its connection; `None` if it is not there.
    ///
    /// Both are done under one lock, held for this one adapter: with another look
    /// in between, an older state could be counted after a newer one, as a loss
    /// that never was.
    fn look_at(&self, luid: InterfaceLuid) -> io::Result<Option<Adapter<InterfaceLuid>>> {
        let mut connections = lock(&self.connections);
        let found = match adapter(luid) {
            Ok(found) => found,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                connections.observe(luid, false);
                return Ok(None);
            }
            // Nothing is known of it, so nothing is counted.
            Err(error) => return Err(error),
        };
        let times_connected = connections.observe(luid, found.running);
        let index = InterfaceIndex::new(found.index.get());
        Ok(index.map(|index| Adapter {
            id: luid,
            index,
            name: found.alias,
            loopback: found.loopback,
            connected: found.running,
            times_connected,
        }))
    }
}

impl ChangeHandler for Changes {
    fn network_changed(&self, change: NetworkChange) {
        match change {
            // The adapter can still say that it is connected.
            NetworkChange::IpInterface {
                luid,
                kind: ChangeKind::Removed,
                ..
            } => {
                lock(&self.connections).observe(luid, false);
            }
            NetworkChange::IpInterface { luid, .. } => {
                // The read that follows meets the error too.
                let _ = self.look_at(luid);
            }
            NetworkChange::UnicastAddress { .. } | NetworkChange::Unknown => {}
        }
        // After the count, which the read that follows takes.
        self.signal.raise();
    }
}

impl NetworkWatch {
    pub(crate) fn open() -> io::Result<Self> {
        let changes = ChangeSubscription::open(Changes::default()).map_err(io::Error::other)?;
        Ok(Self {
            changes,
            known: Mutex::default(),
            unsettled: AtomicBool::new(false),
        })
    }

    /// Whether something was reported that [`take`](Self::take) has not used up.
    pub(crate) fn has_reports(&self) -> bool {
        self.changes.handler().signal.is_raised()
    }

    /// Waits until [`has_reports`](Self::has_reports).
    pub(crate) async fn readable(&self) {
        self.changes.handler().signal.raised().await;
    }

    /// The next report, or `None` once there are no more.
    pub(crate) fn take(&self) -> Option<Report> {
        let changed = self.changes.handler().signal.take();
        changed.then_some(Report::Missed)
    }

    /// The same as [`take`](Self::take): the reports do not come through the
    /// runtime, so there are none it has not seen yet.
    pub(crate) fn take_now(&self) -> Option<Report> {
        self.take()
    }

    /// Reads every adapter and address, the adapters first.
    ///
    /// What changes during the read is also reported, so take the reports
    /// after it.
    ///
    /// An adapter that the system cannot tell of just now stays as it was, or is
    /// left out if it is new, so that the others do not go unread for it.
    pub(crate) fn read_all(&self) -> io::Result<Vec<Update>> {
        let tables = read_tables()?;
        let changes = self.changes.handler();
        let mut known = lock(&self.known);
        let mut adapters = Vec::new();
        let mut failed = Vec::new();
        for luid in known.to_look_at(&tables) {
            match changes.look_at(luid) {
                Ok(found) => adapters.extend(found),
                Err(_) => failed.push(luid),
            }
        }
        known.keep(&failed, &mut adapters);
        let reading = known.take_in(adapters, &tables, Instant::now());
        if reading.index_passed_on {
            // The caller takes the reports next.
            changes.signal.raise_quietly();
        }
        let unsettled = !failed.is_empty() || reading.may_be_leaving;
        self.unsettled.store(unsettled, Ordering::Relaxed);
        Ok(reading.updates)
    }

    /// Whether what the last read found can become something else without a report,
    /// so that it has to be read again after a while.
    pub(crate) fn is_unsettled(&self) -> bool {
        self.unsettled.load(Ordering::Relaxed)
    }
}

fn read_tables() -> io::Result<Tables<InterfaceLuid>> {
    let ip_interfaces = ip_interfaces()?.into_iter().map(|ip| IpInterface {
        adapter: ip.luid,
        v6: ip.version == IpVersion::V6,
        mtu: ip.mtu,
        connected: ip.connected,
    });
    let addresses = unicast_addresses()?.into_iter().map(|address| Address {
        adapter: address.luid,
        ip: address.address,
        prefix_length: address.prefix_length,
        usable: matches!(
            address.dad_state,
            DadState::Preferred | DadState::Deprecated
        ),
        created: address.created,
    });
    Ok(Tables {
        ip_interfaces: ip_interfaces.collect(),
        addresses: addresses.collect(),
    })
}

#[cfg(test)]
mod tests {
    use core::{net::IpAddr, time::Duration};
    use std::sync::Arc;

    use tokio::time::timeout;

    use super::*;
    use crate::{network::InterfaceFacts, sys::source_towards};

    fn run(test: impl Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime builds")
            .block_on(test);
    }

    /// The loopback interface in `found`.
    fn loopback(found: &[Update]) -> (InterfaceIndex, &InterfaceFacts) {
        found
            .iter()
            .find_map(|update| match update {
                Update::Interface(index, facts) if facts.loopback => Some((*index, facts)),
                _ => None,
            })
            .unwrap_or_else(|| panic!("there is a loopback interface: {found:?}"))
    }

    #[test]
    fn a_read_finds_the_loopback_interface_with_its_addresses() {
        let watch = NetworkWatch::open().unwrap();
        let found = watch.read_all().unwrap();
        let (index, facts) = loopback(&found);
        assert!(facts.running, "{facts:?}");
        assert_eq!(facts.times_connected, Some(1), "{facts:?}");
        assert!(!facts.name.is_empty(), "{facts:?}");
        assert!(facts.mtu.v4 >= 65_535, "{facts:?}");
        assert!(facts.mtu.v6 >= 65_535, "{facts:?}");
        for (local, length) in [("127.0.0.1", 8), ("::1", 128)] {
            let local: IpAddr = local.parse().unwrap();
            let has_it = found.iter().any(|update| {
                matches!(
                    update,
                    Update::Address { interface, address, created: Some(_) }
                        if *interface == index
                            && (address.local, address.prefix) == (local, local)
                            && address.prefix_length == length
                )
            });
            assert!(has_it, "{local} on {index} in {found:?}");
        }
    }

    #[test]
    fn a_report_wakes_who_waits_and_has_everything_read_again() {
        run(async {
            let watch = Arc::new(NetworkWatch::open().unwrap());
            // One it cannot make out counts as well.
            let report = |watch: &NetworkWatch| {
                watch
                    .changes
                    .handler()
                    .network_changed(NetworkChange::Unknown);
            };
            report(&watch);
            assert!(watch.has_reports());
            timeout(Duration::from_secs(5), watch.readable())
                .await
                .expect("a report from before the wait ends it");
            assert!(matches!(watch.take(), Some(Report::Missed)));

            let reporting = std::thread::spawn({
                let watch = Arc::clone(&watch);
                move || {
                    std::thread::sleep(Duration::from_millis(50));
                    report(&watch);
                }
            });
            timeout(Duration::from_secs(5), watch.readable())
                .await
                .expect("a report ends the wait");
            reporting.join().unwrap();
            assert!(matches!(watch.take_now(), Some(Report::Missed)));
        });
    }

    #[test]
    fn a_connection_that_was_lost_and_is_back_shows_in_the_next_read() {
        let watch = NetworkWatch::open().unwrap();
        let before = watch.read_all().unwrap();
        let (index, facts) = loopback(&before);
        let times = facts.times_connected.unwrap();
        let ip = ip_interfaces()
            .unwrap()
            .into_iter()
            .find(|ip| ip.index.get() == index.get())
            .expect("the loopback interface has IP");
        let report = |kind| {
            watch
                .changes
                .handler()
                .network_changed(NetworkChange::IpInterface {
                    luid: ip.luid,
                    index: ip.index,
                    version: ip.version,
                    kind,
                });
        };
        let times_now = || {
            let found = watch.read_all().unwrap();
            loopback(&found).1.times_connected
        };
        report(ChangeKind::Changed);
        assert_eq!(times_now(), Some(times));
        report(ChangeKind::Removed);
        report(ChangeKind::Added);
        assert_eq!(times_now(), Some(times + 1));
    }

    #[test]
    fn the_source_towards_a_link_local_address_of_this_host_has_its_interface() {
        let watch = NetworkWatch::open().unwrap();
        let found = watch.read_all().unwrap();
        // Without a connection, no route leads there.
        let is_running = |interface: &InterfaceIndex| {
            found.iter().any(|update| {
                matches!(update, Update::Interface(index, facts)
                    if index == interface && facts.running)
            })
        };
        for update in &found {
            let Update::Address {
                interface, address, ..
            } = update
            else {
                continue;
            };
            if !crate::driver::link_local(address.local) || !is_running(interface) {
                continue;
            }
            let peer = crate::driver::scoped(address.local, 443, *interface);
            let source = source_towards(peer);
            println!("towards {peer}: {source:?}");
            let source = source.unwrap_or_else(|error| panic!("{peer}: {error} in {found:?}"));
            assert_eq!(source.ip(), peer.ip());
            let std::net::SocketAddr::V6(source) = source else {
                panic!("the source has the family of the peer");
            };
            assert_eq!(source.scope_id(), interface.get());
        }
    }
}
