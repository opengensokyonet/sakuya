//! The local limit accounts for reserved path IDs as well as live nodes.

use core::num::NonZeroU64;

use sakuya_wire_multipath::{path_id::PathId, transport_parameter::InitialMaxPathId};
use snafu::Snafu;

/// The simultaneous path budget, including the initial path. The first
/// advertisement may reserve some of that budget for later increases.
///
/// The budget bounds the paths a fill loan walks. Version 1 borrows the
/// other paths' send sides once per fill loan, into a collection that holds
/// a few inline and allocates once for more; the stack depth does not grow
/// with the number of paths. Each datagram's walk over the other paths
/// looks every path up by key, which is linear for each, so it costs time
/// quadratic in the number of paths. Budgets of a few paths keep that
/// small; a large budget that the peer fills with paths makes it the cost
/// to watch.
///
/// Version 1 keeps 1024 of the packets each sending key may seal for closing
/// the connection, and each link path that closes takes one. Leave the budget
/// low enough that the link paths of all paths are no more than that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathBudget {
    capacity: NonZeroU64,
    initial: InitialMaxPathId,
}

/// A path budget cannot support the requested advertisement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
pub enum PathBudgetError {
    /// The configured number of paths exceeds the number of available IDs.
    #[snafu(display("path budget exceeds the path ID space"))]
    TooManyPaths,
    /// The initial limit, including path zero, would exceed the budget.
    #[snafu(display("initial path ID limit exceeds the simultaneous path budget"))]
    InitialLimit,
}

impl PathBudget {
    /// Configure a simultaneous path count and an optional lower initial limit.
    ///
    /// # Errors
    ///
    /// Returns [`PathBudgetError`] if either bound cannot be honored.
    pub fn new(
        capacity: NonZeroU64,
        initial: Option<InitialMaxPathId>,
    ) -> Result<Self, PathBudgetError> {
        let Ok(highest) = u32::try_from(capacity.get() - 1) else {
            return Err(PathBudgetError::TooManyPaths);
        };
        let initial = initial.unwrap_or_else(|| InitialMaxPathId::new(PathId::new(highest)));
        if initial.get().get() > highest {
            return Err(PathBudgetError::InitialLimit);
        }
        Ok(Self { capacity, initial })
    }

    /// The parameter to advertise in the handshake.
    pub const fn initial(self) -> InitialMaxPathId {
        self.initial
    }

    /// The largest limit reserving at most one slot per remaining ID.
    /// `held` counts the slots held at or below the preparation cursor
    /// `through`: a used ID holds its slot until its entry ends. An ID
    /// ahead of the cursor costs a slot by position, held or not, except
    /// the `released` ones: holes whose entries already ended.
    pub(super) fn ceiling(self, through: PathId, held: usize, released: usize) -> PathId {
        let free = self.capacity.get().saturating_sub(held as u64);
        let limit = u64::from(through.get()) + free + released as u64;
        PathId::new(u32::try_from(limit).unwrap_or(u32::MAX))
    }
}

/// Why the connection can consider an increase in MAX_PATH_ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Demand {
    /// The client needs another ID beyond the local limit.
    LocalOpen,
    /// The peer reported the currently advertised limit.
    PeerBlocked,
    /// A previously charged slot was actually released.
    Reclaimed,
}

/// A connection's decision about increasing its local path ID limit.
pub trait PathLimitPolicy {
    /// Choose a new limit between the latest decision and the budget ceiling.
    /// The connection enforces both bounds.
    fn increase(&mut self, demand: Demand, current: PathId, ceiling: PathId) -> PathId;
}

/// Grant one additional path per request or reclaimed slot.
#[derive(Debug, Default, Clone, Copy)]
pub struct OnePathAtATime;

impl PathLimitPolicy for OnePathAtATime {
    fn increase(&mut self, _: Demand, current: PathId, ceiling: PathId) -> PathId {
        PathId::new(current.get().saturating_add(1)).min(ceiling)
    }
}
