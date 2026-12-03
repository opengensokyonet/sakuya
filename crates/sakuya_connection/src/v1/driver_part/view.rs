//! Driver operations used by native fixtures.

/// Operations shared by the native driver and its fixtures.
#[doc(hidden)]
pub mod operations {
    pub use crate::role::driver::__nitori_Reaction_UpdateLinkPathExpiry;
    pub use crate::v1::connection_ids::timer::__nitori_Reaction_RefreshConnectionIdTimer;
    pub use crate::v1::input::driver::{
        __nitori_Reaction_WakeHeldInputs, __nitori_Reaction_WakeValidation, count_closing_arrival,
    };
    pub use crate::v1::link_ceiling::driver::{
        __nitori_CallKind_WatchLinkCeilingWithNeeds, WatchLinkCeilingWithNeeds,
    };
    pub use crate::v1::link_end::driver::{
        __nitori_CallKind_WatchLinkEndWithNeeds, WatchLinkEndWithNeeds,
    };
    pub use crate::v1::loss_detection::timer::{LossTimeChanged, RefreshLossTimer};
    pub use crate::v1::preferred_address::driver::{
        __nitori_CallKind_PreferredAddressMigrationWithNeeds,
        __nitori_Reaction_WakePreferredAddressMigration, PreferredAddressMigrationWithNeeds,
    };
    pub use crate::v1::send_planning::{
        core_driver::{__nitori_Reaction_WakeLinkEntryPlanners, WakeLinkPlanners},
        link_path_driver::SendIntentsUnfulfilled,
    };
}
