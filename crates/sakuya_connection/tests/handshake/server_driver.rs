use sakuya_connection::{
    kind::{Connection, ConnectionPriority},
    part::DriverPartsOf,
    v1,
};
use sakuya_wire::parts::HList;

use super::{ServerChoices, TestClock};

type ProtocolParts = HList![v1::Part];
type Root = Connection<ServerChoices, ProtocolParts>;
type Parts = DriverPartsOf<ServerChoices, ProtocolParts, ServerDriver>;

pub(super) struct ServerDriver;
nitori_driver::composition!(impl for ServerDriver: Root, Parts, TestClock, ConnectionPriority);
