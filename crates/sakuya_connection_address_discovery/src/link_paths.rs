//! What is reported on each link path: the peer's address, once, in the
//! order of the sequence numbers.
//!
//! A new candidate has a PATH_CHALLENGE to send, and its report goes in the
//! same packet if the anti-amplification limit has room for both.
//!
//! The active link path always has the newest report of its logical path. The
//! peer may receive a candidate's report on the link of the active one, as
//! when somebody sent a datagram on from another address, and it believes the
//! newer of the two; nobody can tell for sure whether a candidate's arrived.

use alloc::vec::Vec;
use core::net::SocketAddr;
use sakuya_connection::protocol::{Releases, Retired};

use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_address_discovery::ObservedAddressFrame;

/// Whether something became due that the planners do not know of.
#[must_use = "the planners are to be woken when a report became due"]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReportsDue {
    /// Nothing did.
    Unchanged,
    /// A report is to be sent.
    Due,
}

/// The connection's link paths, by logical path `K` and link `L`, with the
/// report each of them has.
#[derive(Debug)]
pub(crate) struct LinkPaths<K: 'static, L: 'static, Id: 'static> {
    /// Whether this side provides observations and the peer wants them.
    pub(crate) keys: Releases<K>,
    pub(crate) ids: Releases<L>,
    pub(crate) identifiers: Releases<Id>,
    reporting: bool,
    next_sequence: u64,
    paths: Vec<LogicalPathReports<K, L, Id>>,
}

#[derive(Debug)]
struct LogicalPathReports<K: 'static, L: 'static, Id: 'static> {
    path: Retired<K>,
    /// The newest sequence number given to one of its link paths, which may
    /// have ended.
    newest: Option<VarInt>,
    link_paths: Vec<LinkPathReport<L, Id>>,
}

#[derive(Debug)]
struct LinkPathReport<L: 'static, Id: 'static> {
    link: Retired<L>,
    // Build once per path. Even single-path identification clones both
    // endpoints, so computing this during a report lookup is not harmless.
    identifier: Retired<Id>,
    /// The peer's address on the link path, if it has one.
    address: Option<SocketAddr>,
    role: Role,
    report: Option<Report>,
}

/// What a link path is to its logical path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    /// It is being validated. Nobody tells when the network loses a packet it
    /// sent.
    Candidate,
    /// The logical path sends on it.
    Active,
    /// The logical path left it, and nothing is reported on it any more.
    Left,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Report {
    sequence_number: VarInt,
    delivery: Delivery,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Delivery {
    Due,
    Sent,
    Delivered,
}

impl<K, L, Id> Default for LinkPaths<K, L, Id> {
    fn default() -> Self {
        Self {
            keys: Releases::default(),
            ids: Releases::default(),
            identifiers: Releases::default(),
            reporting: false,
            next_sequence: 0,
            paths: Vec::new(),
        }
    }
}

impl<L, Id> LinkPathReport<L, Id> {
    /// Give the link path a report of its own, of the next sequence number.
    fn renew(&mut self, next_sequence: &mut u64, newest: &mut Option<VarInt>) -> ReportsDue {
        if self.address.is_none() {
            return ReportsDue::Unchanged;
        }
        // A connection does not live to use 2^62 sequence numbers. If one
        // did, the link path would keep the report it has.
        let Ok(sequence_number) = VarInt::try_from(*next_sequence) else {
            return ReportsDue::Unchanged;
        };
        *next_sequence += 1;
        *newest = Some(sequence_number);
        self.report = Some(Report {
            sequence_number,
            delivery: Delivery::Due,
        });
        ReportsDue::Due
    }

    fn frame(&self) -> Option<ObservedAddressFrame> {
        let address = self.address?;
        let report = self.report.filter(|_| self.role != Role::Left)?;
        (report.delivery == Delivery::Due).then(|| {
            ObservedAddressFrame::new(
                VarIntField::shortest(report.sequence_number),
                address.ip(),
                address.port(),
            )
        })
    }
}

impl<K: PartialEq, L: PartialEq, Id> LinkPaths<K, L, Id> {
    pub(crate) fn link_for(&self, id: &Id) -> Option<&L>
    where
        Id: PartialEq,
    {
        self.paths
            .iter()
            .flat_map(|path| &path.link_paths)
            .find(|entry| *entry.identifier == *id)
            .map(|entry| &*entry.link)
    }

    /// The peer turned out to want what this side provides: every link path
    /// gets its report. Later calls change nothing.
    pub(crate) fn start_reporting(&mut self) -> ReportsDue {
        if core::mem::replace(&mut self.reporting, true) {
            return ReportsDue::Unchanged;
        }
        let mut due = ReportsDue::Unchanged;
        for path in &mut self.paths {
            for link_path in &mut path.link_paths {
                due = due.or(link_path.renew(&mut self.next_sequence, &mut path.newest));
            }
            due = due.or(path.keep_active_newest(&mut self.next_sequence));
        }
        due
    }

    /// The logical path `path` got a link path over `link`, on which the
    /// peer is seen at `address`.
    pub(crate) fn started(
        &mut self,
        path: &K,
        link: &L,
        identifier: Id,
        address: Option<SocketAddr>,
        is_active: bool,
    ) -> ReportsDue
    where
        K: Clone,
        L: Clone,
    {
        let mut link_path = LinkPathReport {
            identifier: self.identifiers.protect(identifier),
            link: self.ids.protect(link.clone()),
            address,
            role: if is_active {
                Role::Active
            } else {
                Role::Candidate
            },
            report: None,
        };
        let index = match self.paths.iter().position(|known| *known.path == *path) {
            Some(index) => index,
            None => {
                self.paths.push(LogicalPathReports {
                    path: self.keys.protect(path.clone()),
                    newest: None,
                    link_paths: Vec::new(),
                });
                self.paths.len() - 1
            }
        };
        let path = &mut self.paths[index];
        let due = if self.reporting {
            link_path.renew(&mut self.next_sequence, &mut path.newest)
        } else {
            ReportsDue::Unchanged
        };
        path.link_paths.push(link_path);
        if !self.reporting {
            return ReportsDue::Unchanged;
        }
        due.or(path.keep_active_newest(&mut self.next_sequence))
    }

    /// The link path of `path` over `link` ended.
    pub(crate) fn ended(&mut self, path: &K, link: &L) {
        let Some(index) = self.paths.iter().position(|known| *known.path == *path) else {
            return;
        };
        let path = &mut self.paths[index];
        path.link_paths.retain(|link_path| *link_path.link != *link);
        if path.link_paths.is_empty() {
            self.paths.swap_remove(index);
        }
    }

    /// The logical path `path` now sends over `active`, or over no link.
    pub(crate) fn activated(&mut self, path: &K, active: Option<&L>) -> ReportsDue {
        let Some(path) = self.paths.iter_mut().find(|known| *known.path == *path) else {
            return ReportsDue::Unchanged;
        };
        let mut due = ReportsDue::Unchanged;
        for link_path in &mut path.link_paths {
            if active == Some(&*link_path.link) {
                if link_path.role == Role::Active {
                    continue;
                }
                link_path.role = Role::Active;
                // A packet it sent before may be lost without a word.
                if let Some(report) = &mut link_path.report
                    && report.delivery != Delivery::Delivered
                {
                    report.delivery = Delivery::Due;
                    due = ReportsDue::Due;
                }
            } else if link_path.role == Role::Active {
                link_path.role = Role::Left;
            }
        }
        if !self.reporting {
            return ReportsDue::Unchanged;
        }
        due.or(path.keep_active_newest(&mut self.next_sequence))
    }

    /// A PATH_CHALLENGE is due on the link path of `path` over `link`. If
    /// it is a candidate whose report is not known to have arrived, the
    /// report goes with the challenge again.
    pub(crate) fn challenge_due(&mut self, path: &K, link: &L) {
        let link_path = self
            .paths
            .iter_mut()
            .filter(|known| *known.path == *path)
            .flat_map(|known| &mut known.link_paths)
            .find(|link_path| *link_path.link == *link);
        if let Some(LinkPathReport {
            role: Role::Candidate,
            report: Some(report),
            ..
        }) = link_path
            && report.delivery == Delivery::Sent
        {
            report.delivery = Delivery::Due;
        }
    }

    /// The report to send on the link path over `link` of the logical path
    /// that `is` accepts.
    pub(crate) fn due(&self, is: impl Fn(&K) -> bool, link: &L) -> Option<ObservedAddressFrame> {
        self.paths
            .iter()
            .find(|known| is(&known.path))?
            .link_paths
            .iter()
            .find(|link_path| *link_path.link == *link)?
            .frame()
    }

    /// The report `sequence_number`, unless its link path ended, was left or
    /// has a newer one.
    fn report_mut(&mut self, sequence_number: VarInt) -> Option<&mut Report> {
        self.paths
            .iter_mut()
            .flat_map(|path| &mut path.link_paths)
            .filter(|link_path| link_path.role != Role::Left)
            .filter_map(|link_path| link_path.report.as_mut())
            .find(|report| report.sequence_number == sequence_number)
    }

    /// The report `sequence_number` was written into a packet.
    pub(crate) fn written(&mut self, sequence_number: VarInt) {
        if let Some(report) = self.report_mut(sequence_number) {
            report.delivery = Delivery::Sent;
        }
    }

    /// The peer acknowledged the report `sequence_number`.
    pub(crate) fn delivered(&mut self, sequence_number: VarInt) {
        if let Some(report) = self.report_mut(sequence_number) {
            report.delivery = Delivery::Delivered;
        }
    }

    /// The report `sequence_number` was lost. One whose link path ended, was
    /// left or has a newer report is not sent again.
    pub(crate) fn lost(&mut self, sequence_number: VarInt) -> ReportsDue {
        match self.report_mut(sequence_number) {
            Some(report) if report.delivery == Delivery::Sent => {
                report.delivery = Delivery::Due;
                ReportsDue::Due
            }
            _ => ReportsDue::Unchanged,
        }
    }
}

impl<K, L, Id> LogicalPathReports<K, L, Id> {
    /// Report the address of the active link path again if another link path
    /// got a newer report.
    fn keep_active_newest(&mut self, next_sequence: &mut u64) -> ReportsDue {
        let newest = self.newest;
        let Some(active) = self
            .link_paths
            .iter_mut()
            .find(|link_path| link_path.role == Role::Active)
        else {
            return ReportsDue::Unchanged;
        };
        if active.report.map(|report| report.sequence_number) == newest {
            return ReportsDue::Unchanged;
        }
        active.renew(next_sequence, &mut self.newest)
    }
}

impl ReportsDue {
    fn or(self, other: Self) -> Self {
        match self {
            Self::Unchanged => other,
            Self::Due => Self::Due,
        }
    }
}

#[cfg(test)]
mod tests;
