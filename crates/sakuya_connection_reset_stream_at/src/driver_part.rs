//! Reliable stream reset's shares in the connection's driver.

use frunk_core::HList;
use nitori_driver::structure::Share;
use sakuya_connection::{
    kind,
    part::ConnectionPart,
    share::LogicalPathKeys,
    v1::{
        Choices,
        parameters::{LocalTransportParameters, PartResumedParametersPolicy},
    },
};

use super::{
    Part, ResetStreamAtChoices, ResetStreamAtConnectionArgs, ResetStreamAtResumedParametersPolicyOf,
};

impl<T, P, L> ConnectionPart<T, P, L> for Part
where
    T: Choices<Host: ResetStreamAtChoices>,
    P: LogicalPathKeys + 'static,
{
    type Args = ResetStreamAtConnectionArgs<ResetStreamAtResumedParametersPolicyOf<T>>;
    type Shares = HList![
        Share<
            kind::Connection<T, P>,
            HList![
                LocalTransportParameters<Part>,
                PartResumedParametersPolicy<Part, ResetStreamAtResumedParametersPolicyOf<T>>,
            ],
        >
    ];
}
