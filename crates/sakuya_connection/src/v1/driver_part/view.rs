//! Driver operations used by native fixtures.

/// Operations shared by the native driver and its fixtures.
#[doc(hidden)]
pub mod operations {
    #[nitori_driver::reexport_declarations(Reaction)]
    pub use crate::role::driver::UpdateLinkPathExpiry;
    #[nitori_driver::reexport_declarations(Reaction)]
    pub use crate::v1::connection_ids::timer::RefreshConnectionIdTimer;
    pub use crate::v1::input::driver::count_closing_arrival;
    #[nitori_driver::reexport_declarations(Reaction)]
    pub use crate::v1::input::driver::{WakeHeldInputs, WakeValidation};
    #[nitori_driver::reexport_declarations(CallKind)]
    pub use crate::v1::link_ceiling::driver::WatchLinkCeilingWithNeeds;
    #[nitori_driver::reexport_declarations(CallKind)]
    pub use crate::v1::link_end::driver::WatchLinkEndWithNeeds;
    pub use crate::v1::loss_detection::timer::{LossTimeChanged, RefreshLossTimer};
    #[nitori_driver::reexport_declarations(CallKind)]
    pub use crate::v1::preferred_address::driver::PreferredAddressMigrationWithNeeds;
    #[nitori_driver::reexport_declarations(Reaction)]
    pub use crate::v1::preferred_address::driver::WakePreferredAddressMigration;
    #[nitori_driver::reexport_declarations(Reaction)]
    pub use crate::v1::send_planning::core_driver::WakeLinkEntryPlanners;
    pub use crate::v1::send_planning::{
        core_driver::WakeLinkPlanners, link_path_driver::SendIntentsUnfulfilled,
    };
}
