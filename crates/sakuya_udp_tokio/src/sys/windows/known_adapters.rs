//! What a read of the adapters comes to, held against the read before.
//!
//! The tables of the system leave out what is only switched off, and tell an
//! address that is being checked from one that can be used. Neither may look like
//! a loss to those who depend on it.

use core::{hash::Hash, net::IpAddr, time::Duration};
use std::{
    collections::{HashMap, HashSet},
    time::Instant,
};

use crate::{
    network::{InterfaceAddress, InterfaceFacts, Mtu, Update},
    request::InterfaceIndex,
};

/// The MTU for a version of IP that an adapter does not have: every one takes the
/// least of IPv6.
const LEAST_MTU: usize = 1280;

/// How long an adapter that lost its IP is watched for whether it is removed. It can
/// take more than a second.
const LEAVES_WITHIN: Duration = Duration::from_secs(10);

/// An adapter that is there. `K` names it for good, while its index can go to
/// another one.
#[derive(Clone)]
pub(super) struct Adapter<K> {
    pub(super) id: K,
    pub(super) index: InterfaceIndex,
    pub(super) name: String,
    pub(super) loopback: bool,
    pub(super) connected: bool,
    pub(super) times_connected: u32,
}

/// One version of IP on an adapter. One that is disabled has none.
pub(super) struct IpInterface<K> {
    pub(super) adapter: K,
    /// Whether it is IPv6.
    pub(super) v6: bool,
    pub(super) mtu: u32,
    pub(super) connected: bool,
}

/// An address in the table of the system.
pub(super) struct Address<K> {
    pub(super) adapter: K,
    pub(super) ip: IpAddr,
    pub(super) prefix_length: u8,
    /// Whether the system lets anyone use it.
    pub(super) usable: bool,
    pub(super) created: i64,
}

/// The tables of the system.
pub(super) struct Tables<K> {
    pub(super) ip_interfaces: Vec<IpInterface<K>>,
    pub(super) addresses: Vec<Address<K>>,
}

/// What a read comes to.
pub(super) struct Reading {
    pub(super) updates: Vec<Update>,
    /// Another adapter has the index of one that was there. It is left out, so that
    /// what depends on the old one ends, and the next read has it.
    pub(super) index_passed_on: bool,
    /// An adapter has lost its IP not long ago. One that is removed loses that first,
    /// and can still be there for seconds after the last report.
    pub(super) may_be_leaving: bool,
}

/// The adapters and addresses the last read gave.
pub(super) struct KnownAdapters<K> {
    adapters: HashMap<InterfaceIndex, KnownAdapter<K>>,
    /// Each with when it was created: one that was taken away and put back is
    /// another one.
    addresses: HashSet<(K, IpAddr, i64)>,
}

struct KnownAdapter<K> {
    adapter: Adapter<K>,
    /// Since when it is known to have no IP.
    without_ip: Option<Instant>,
}

impl<K> Default for KnownAdapters<K> {
    fn default() -> Self {
        Self {
            adapters: HashMap::new(),
            addresses: HashSet::new(),
        }
    }
}

impl<K: Copy + Eq + Hash> KnownAdapters<K> {
    /// The adapters to look at for a read of `tables`: those with IP, and those
    /// known from before, which can be there without it.
    pub(super) fn to_look_at(&self, tables: &Tables<K>) -> HashSet<K> {
        let with_ip = tables.ip_interfaces.iter().map(|ip| ip.adapter);
        let known = self.adapters.values().map(|known| known.adapter.id);
        with_ip.chain(known).collect()
    }

    /// Adds to `found` those of `failed`, which the system could not tell of, as the
    /// last read had them. One whose index another adapter has by now is not there.
    pub(super) fn keep(&self, failed: &[K], found: &mut Vec<Adapter<K>>) {
        for known in self.adapters.values() {
            let old = &known.adapter;
            if failed.contains(&old.id) && found.iter().all(|new| new.index != old.index) {
                found.push(old.clone());
            }
        }
    }

    /// Takes in a read: `adapters` are those of [`to_look_at`](Self::to_look_at)
    /// that are there `now`.
    pub(super) fn take_in(
        &mut self,
        adapters: Vec<Adapter<K>>,
        tables: &Tables<K>,
        now: Instant,
    ) -> Reading {
        let before = core::mem::take(self);
        let mut indexes = HashMap::new();
        let mut updates = Vec::new();
        let mut index_passed_on = false;
        let mut may_be_leaving = false;
        for adapter in adapters {
            let Adapter { id, index, .. } = adapter;
            let old = before.adapters.get(&index);
            if old.is_some_and(|old| old.adapter.id != id) {
                index_passed_on = true;
                continue;
            }
            indexes.insert(id, index);
            let ip_interfaces = || tables.ip_interfaces.iter().filter(|ip| ip.adapter == id);
            let mtu_of = |v6| {
                let mtu = ip_interfaces().find(|ip| ip.v6 == v6)?.mtu;
                Some(usize::try_from(mtu).unwrap_or(usize::MAX))
            };
            let without_ip = match ip_interfaces().next() {
                Some(_) => None,
                None => Some(old.and_then(|old| old.without_ip).unwrap_or(now)),
            };
            may_be_leaving |= without_ip
                .is_some_and(|since| now.saturating_duration_since(since) < LEAVES_WITHIN);
            let facts = InterfaceFacts {
                name: adapter.name.clone(),
                mtu: Mtu {
                    v4: mtu_of(false).unwrap_or(LEAST_MTU),
                    v6: mtu_of(true).unwrap_or(LEAST_MTU),
                },
                loopback: adapter.loopback,
                running: adapter.connected && ip_interfaces().any(|ip| ip.connected),
                times_connected: Some(adapter.times_connected),
            };
            updates.push(Update::Interface(index, facts));
            let known = KnownAdapter {
                adapter,
                without_ip,
            };
            self.adapters.insert(index, known);
        }
        for address in &tables.addresses {
            let Some(index) = indexes.get(&address.adapter) else {
                continue;
            };
            let known = (address.adapter, address.ip, address.created);
            // One that was usable stays for as long as it is there: that it is
            // checked again, as after the adapter was unplugged, is no loss.
            if !address.usable && !before.addresses.contains(&known) {
                continue;
            }
            self.addresses.insert(known);
            updates.push(Update::Address {
                interface: *index,
                address: InterfaceAddress {
                    local: address.ip,
                    prefix: address.ip,
                    prefix_length: address.prefix_length,
                },
                created: Some(address.created),
            });
        }
        Reading {
            updates,
            index_passed_on,
            may_be_leaving,
        }
    }
}

#[cfg(test)]
mod tests;
