//! Dispatch path validation frames to the right link path.

use sakuya_wire_v1::frame::PATH_DATA_LEN;

use crate::{clock::InstantOf, v1::Choices};

/// Record the data echoed by a PATH_CHALLENGE on this link.
#[doc(hidden)]
pub fn queue_path_echo(
    response: &mut crate::v1::path_response::PendingPathResponse,
    data: [u8; PATH_DATA_LEN],
) {
    let _ = response.challenged(data);
}

/// Record a response and indicate whether a minimum-size probe is now due.
#[doc(hidden)]
pub fn accept_path_echo<T: Choices>(
    validation: &mut crate::v1::path_validation::PathValidationOf<T>,
    data: [u8; PATH_DATA_LEN],
    here: bool,
    at: InstantOf<T>,
) -> Option<bool> {
    validation.responded(data, here, at)?;
    Some(validation.is_due())
}

/// Lift anti-amplification on the link whose challenge elicited a response.
#[doc(hidden)]
pub fn validate_path_response_link(
    credit: &mut crate::v1::amplification::AntiAmplification,
    facts: &mut crate::v1::link::LinkFacts,
) -> bool {
    crate::v1::input::driver::validate_received_link(credit, facts)
}
