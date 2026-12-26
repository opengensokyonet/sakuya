//! The table of the interfaces and their addresses.
//!
//! What a link or a binding depends on is numbered when it appears: an
//! interface, each connection of it, and each address on it. What is lost
//! and comes back has another number, so whoever kept the old one can tell,
//! even when both happened before anybody looked.

use core::net::IpAddr;
use std::collections::BTreeMap;

use crate::{
    request::{InterfaceIndex, InterfaceSelector},
    sys::LOOPBACK_TAKES_ITS_PREFIXES,
};

#[cfg(any(test, not(target_os = "linux")))]
pub(crate) use self::local_address::LocalAddress;

#[cfg(any(test, not(target_os = "linux")))]
mod local_address;

/// An address of an interface. The same local address can be on an interface
/// more than once, with other prefixes or other ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct InterfaceAddress {
    /// The address of this host.
    pub(crate) local: IpAddr,
    /// The address the prefix is of: the local one, or the other end of a
    /// point-to-point interface.
    pub(crate) prefix: IpAddr,
    pub(crate) prefix_length: u8,
}

/// The largest IP packets an interface sends, in bytes. Windows has a size for each
/// version of IP, the other systems one for both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Mtu {
    pub(crate) v4: usize,
    pub(crate) v6: usize,
}

impl Mtu {
    #[cfg(any(test, not(windows)))]
    pub(crate) fn of_both(size: usize) -> Self {
        Self { v4: size, v6: size }
    }

    /// The largest packet to `peer`.
    pub(crate) fn towards(self, peer: IpAddr) -> usize {
        match peer {
            IpAddr::V4(_) => self.v4,
            IpAddr::V6(_) => self.v6,
        }
    }
}

/// What the system says of an interface itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InterfaceFacts {
    pub(crate) name: String,
    pub(crate) mtu: Mtu,
    pub(crate) loopback: bool,
    /// Whether it is up and connected.
    pub(crate) running: bool,
    /// How many times it was connected, where the system counts that, or another
    /// count that goes up by more than one whenever it loses a connection.
    pub(crate) times_connected: Option<u32>,
}

/// A change the system reported, or one entry of a read of everything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Update {
    Interface(InterfaceIndex, InterfaceFacts),
    #[cfg_attr(
        windows,
        allow(dead_code, reason = "Windows has everything read again")
    )]
    InterfaceGone(InterfaceIndex),
    Address {
        interface: InterfaceIndex,
        address: InterfaceAddress,
        /// When the address was put on the interface, on a clock of the
        /// system: an address taken away and put back has another time.
        created: Option<i64>,
    },
    #[cfg_attr(
        windows,
        allow(dead_code, reason = "Windows has everything read again")
    )]
    AddressGone(InterfaceIndex, InterfaceAddress),
}

/// How much an update changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Change {
    Nothing,
    /// Something is new or different, and nothing was lost.
    Facts,
    /// An interface, a connection of one, or an address is gone.
    Loss,
}

/// The number of something that can be lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Appearance(u64);

/// What a link depends on: one connection of its interface, and its local
/// address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Attachment {
    pub(crate) interface: InterfaceIndex,
    connection: Appearance,
    /// `None` for an address that is local without being on an interface.
    address: Option<(InterfaceIndex, IpAddr, Appearance)>,
}

/// What a binding depends on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tie {
    /// Nothing: it covers the whole host.
    Host,
    Interface(InterfaceIndex, Appearance),
    Address(InterfaceIndex, IpAddr, Appearance),
}

/// Why a link no longer has what it depends on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Loss {
    Connection,
    Address,
}

#[derive(Debug)]
struct Interface {
    facts: InterfaceFacts,
    appearance: Appearance,
    /// The connection it has, or, while it has none, the next one.
    connection: Appearance,
    /// The addresses, each with when it was created.
    addresses: BTreeMap<InterfaceAddress, Option<i64>>,
    /// The local ones among them.
    local: BTreeMap<IpAddr, Appearance>,
}

/// The interfaces of this host.
#[derive(Debug, Default)]
pub(crate) struct Interfaces {
    interfaces: BTreeMap<InterfaceIndex, Interface>,
    appearances: u64,
}

impl Interfaces {
    /// Takes in `update`.
    pub(crate) fn apply(&mut self, update: Update) -> Change {
        match update {
            Update::Interface(index, facts) => self.apply_facts(index, facts),
            Update::InterfaceGone(index) => {
                let gone = self.interfaces.remove(&index);
                gone.map_or(Change::Nothing, |_| Change::Loss)
            }
            Update::Address {
                interface,
                address,
                created,
            } => {
                let appearance = self.appear();
                // An address of an interface that is not known is of one that
                // is gone again, whose removal follows.
                let Some(interface) = self.interfaces.get_mut(&interface) else {
                    return Change::Nothing;
                };
                interface.local.entry(address.local).or_insert(appearance);
                if address.local.is_ipv6() {
                    // An interface has it once: this one has another prefix
                    // length or other end now.
                    interface
                        .addresses
                        .retain(|old, _| old.local != address.local || *old == address);
                }
                match interface.addresses.insert(address, created) {
                    Some(_) => Change::Nothing,
                    None => Change::Facts,
                }
            }
            Update::AddressGone(interface, address) => {
                let Some(interface) = self.interfaces.get_mut(&interface) else {
                    return Change::Nothing;
                };
                if interface.addresses.remove(&address).is_none() {
                    return Change::Nothing;
                }
                if interface.has(address.local) {
                    return Change::Facts;
                }
                interface.local.remove(&address.local);
                Change::Loss
            }
        }
    }

    fn apply_facts(&mut self, index: InterfaceIndex, facts: InterfaceFacts) -> Change {
        let (appearance, connection) = (self.appear(), self.appear());
        let Some(interface) = self.interfaces.get_mut(&index) else {
            let interface = Interface {
                facts,
                appearance,
                connection,
                addresses: BTreeMap::new(),
                local: BTreeMap::new(),
            };
            self.interfaces.insert(index, interface);
            return Change::Facts;
        };
        if interface.facts == facts {
            return Change::Nothing;
        }
        let lasts = connection_lasts(&interface.facts, &facts);
        interface.facts = facts;
        if lasts {
            return Change::Facts;
        }
        interface.connection = connection;
        Change::Loss
    }

    /// Replaces everything with what a new read found. What is the same as
    /// before keeps its number.
    pub(crate) fn adopt(&mut self, read: Vec<Update>) -> Change {
        let mut found = Self {
            interfaces: BTreeMap::new(),
            appearances: self.appearances,
        };
        for update in read {
            found.apply(update);
        }
        let mut change = Change::Nothing;
        for (index, old) in &self.interfaces {
            let Some(new) = found.interfaces.get_mut(index) else {
                change = Change::Loss;
                continue;
            };
            new.appearance = old.appearance;
            if connection_lasts(&old.facts, &new.facts) {
                new.connection = old.connection;
            } else {
                change = Change::Loss;
            }
            for (local, appearance) in &old.local {
                let stayed = old.addresses.iter().any(|(address, created)| {
                    address.local == *local && new.still_has(address, *created)
                });
                match new.local.get_mut(local) {
                    Some(kept) if stayed => *kept = *appearance,
                    _ => change = Change::Loss,
                }
            }
            if new.facts != old.facts || !new.addresses.keys().eq(old.addresses.keys()) {
                change = change.max(Change::Facts);
            }
        }
        if found.interfaces.len() != self.interfaces.len() {
            change = change.max(Change::Facts);
        }
        *self = found;
        change
    }

    fn appear(&mut self) -> Appearance {
        self.appearances += 1;
        Appearance(self.appearances)
    }

    pub(crate) fn get(&self, index: InterfaceIndex) -> Option<&InterfaceFacts> {
        self.interfaces.get(&index).map(|found| &found.facts)
    }

    /// The interface `selector` names now.
    pub(crate) fn find(&self, selector: &InterfaceSelector) -> Option<InterfaceIndex> {
        match selector {
            InterfaceSelector::Index(index) => {
                self.interfaces.contains_key(index).then_some(*index)
            }
            InterfaceSelector::Name(name) => self
                .interfaces
                .iter()
                .find(|(_, interface)| interface.facts.name == *name)
                .map(|(index, _)| *index),
        }
    }

    /// The interfaces that have `local`. Where the system says so
    /// ([`LOOPBACK_TAKES_ITS_PREFIXES`]), a loopback interface has every address
    /// of its prefixes, unless another one has the address itself.
    pub(crate) fn holders(&self, local: IpAddr) -> Vec<InterfaceIndex> {
        let with = |has: fn(&Interface, IpAddr) -> bool| -> Vec<InterfaceIndex> {
            self.interfaces
                .iter()
                .filter(|(_, interface)| has(interface, local))
                .map(|(index, _)| *index)
                .collect()
        };
        let holders = with(Interface::has);
        if holders.is_empty() {
            with(|interface, local| interface.presence(local).is_some())
        } else {
            holders
        }
    }

    /// Every interface.
    #[cfg(target_os = "linux")]
    pub(crate) fn all(&self) -> Vec<InterfaceIndex> {
        self.interfaces.keys().copied().collect()
    }

    /// The interfaces that lead to other hosts: all but loopback ones.
    #[cfg(target_os = "linux")]
    pub(crate) fn outward(&self) -> Vec<InterfaceIndex> {
        self.interfaces
            .iter()
            .filter(|(_, interface)| !interface.facts.loopback)
            .map(|(index, _)| *index)
            .collect()
    }

    /// Whether `local` is an address of the interface `index`.
    pub(crate) fn has(&self, index: InterfaceIndex, local: IpAddr) -> bool {
        self.presence(index, local).is_some()
    }

    fn presence(&self, index: InterfaceIndex, local: IpAddr) -> Option<Appearance> {
        self.interfaces.get(&index)?.presence(local)
    }

    /// Whether an interface has the address `local`.
    pub(crate) fn has_anywhere(&self, local: IpAddr) -> bool {
        self.interfaces
            .values()
            .any(|interface| interface.presence(local).is_some())
    }

    /// What a link between `local` and its peer over the interface `index`
    /// depends on from now on; `None` when there is no such interface. The
    /// address can be on another interface: the host takes datagrams for any
    /// of its addresses on any interface.
    pub(crate) fn attach(&self, index: InterfaceIndex, local: IpAddr) -> Option<Attachment> {
        let holder = if self.has(index, local) {
            Some(index)
        } else {
            self.holders(local).first().copied()
        };
        match holder {
            Some(holder) => self.attach_from(index, holder, local),
            None => Some(Attachment {
                interface: index,
                connection: self.interfaces.get(&index)?.connection,
                address: None,
            }),
        }
    }

    /// As [`attach`](Self::attach), for a link that depends on `local` being on
    /// the interface `holder`, whichever others have it; also `None` when it is
    /// not there.
    pub(crate) fn attach_from(
        &self,
        index: InterfaceIndex,
        holder: InterfaceIndex,
        local: IpAddr,
    ) -> Option<Attachment> {
        Some(Attachment {
            interface: index,
            connection: self.interfaces.get(&index)?.connection,
            address: Some((holder, local, self.presence(holder, local)?)),
        })
    }

    /// What of `attachment` is gone.
    pub(crate) fn lost(&self, attachment: &Attachment) -> Option<Loss> {
        let connection = self
            .interfaces
            .get(&attachment.interface)
            .map(|interface| interface.connection);
        if connection != Some(attachment.connection) {
            return Some(Loss::Connection);
        }
        let (holder, local, appearance) = attachment.address?;
        (self.presence(holder, local) != Some(appearance)).then_some(Loss::Address)
    }

    pub(crate) fn tie_to_interface(&self, index: InterfaceIndex) -> Option<Tie> {
        let interface = self.interfaces.get(&index)?;
        Some(Tie::Interface(index, interface.appearance))
    }

    pub(crate) fn tie_to_address(&self, index: InterfaceIndex, local: IpAddr) -> Option<Tie> {
        Some(Tie::Address(index, local, self.presence(index, local)?))
    }

    /// Whether what `tie` depends on is still there.
    pub(crate) fn holds(&self, tie: &Tie) -> bool {
        match *tie {
            Tie::Host => true,
            Tie::Interface(index, appearance) => self
                .interfaces
                .get(&index)
                .is_some_and(|interface| interface.appearance == appearance),
            Tie::Address(index, local, appearance) => {
                self.presence(index, local) == Some(appearance)
            }
        }
    }
}

impl Interface {
    /// Whether it still has `address`, put on it at `created`. Another prefix length
    /// or other end makes it no other address. Where the system does not say when an
    /// address was put there, it tells of each that goes.
    fn still_has(&self, address: &InterfaceAddress, created: Option<i64>) -> bool {
        self.addresses
            .iter()
            .any(|(new, at)| new.local == address.local && *at == created)
    }

    fn has(&self, local: IpAddr) -> bool {
        self.addresses.keys().any(|address| address.local == local)
    }

    /// The number of `local` on this interface; on a loopback interface that
    /// takes its prefixes, of the address whose prefix has it.
    fn presence(&self, local: IpAddr) -> Option<Appearance> {
        let takes_prefixes = LOOPBACK_TAKES_ITS_PREFIXES && self.facts.loopback;
        self.local.get(&local).copied().or_else(|| {
            let covering = self
                .addresses
                .keys()
                .find(|address| takes_prefixes && address.covers(local))?;
            self.local.get(&covering.local).copied()
        })
    }
}

impl InterfaceAddress {
    fn covers(&self, ip: IpAddr) -> bool {
        let (same, width) = match (self.prefix, ip) {
            (IpAddr::V4(prefix), IpAddr::V4(ip)) => {
                ((prefix.to_bits() ^ ip.to_bits()).leading_zeros(), 32)
            }
            (IpAddr::V6(prefix), IpAddr::V6(ip)) => {
                ((prefix.to_bits() ^ ip.to_bits()).leading_zeros(), 128)
            }
            _ => return false,
        };
        same >= u32::from(self.prefix_length).min(width)
    }
}

/// Whether an interface has had the same connection from `old` to `new`: it
/// neither lost it nor, by the count, lost it and got another one unseen.
/// One that had none is still waiting for the same next one, or got it.
///
/// While reports are lost, two changes stay unseen: an interface without a
/// count was taken down and up, or another interface got the index.
fn connection_lasts(old: &InterfaceFacts, new: &InterfaceFacts) -> bool {
    let connected = match (old.times_connected, new.times_connected) {
        (Some(old), Some(new)) => new.wrapping_sub(old),
        _ => 0,
    };
    match (old.running, new.running) {
        (true, true) | (false, false) => connected == 0,
        (true, false) => false,
        (false, true) => connected <= 1,
    }
}

#[cfg(test)]
mod tests;
