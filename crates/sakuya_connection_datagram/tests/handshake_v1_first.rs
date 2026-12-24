//! DATAGRAM and bidirectional streams over an in-memory connection pair.
#![recursion_limit = "1024"]

include!("handshake/pair.rs");

use datagram::owned::{OwnedDatagramQueuesConfig, OwnedDatagramQueuesFamily};
type QueueConfig = OwnedDatagramQueuesConfig;
type QueueFamily = OwnedDatagramQueuesFamily;
/// A handle of the queues in the connection borrows it for each operation.
const BORROWS_FOR_AN_OPERATION: usize = 1;
type ClientStrategy<I> = panic_planner::PanicStrategy<I>;

pair!([v1::Part, datagram::Part]; |v1, datagram| list![v1, datagram]; ordinary);

#[path = "handshake/after_end.rs"]
mod after_end;
#[path = "handshake/datagram.rs"]
mod cases;
#[path = "handshake/continued.rs"]
mod continued;
#[path = "handshake/hooked.rs"]
mod hooked;
#[path = "handshake/panic_planner.rs"]
mod panic_planner;
#[path = "handshake/payload_size.rs"]
mod payload_size;
#[path = "handshake/readers.rs"]
mod readers;
#[path = "handshake/send_and_release.rs"]
mod send_and_release;
#[path = "handshake/unread.rs"]
mod unread;

#[test]
fn dispatch_requires_the_datagram_error_slot() {
    use datagram::driver::ReceiveDatagram;
    use nitori_driver::capability::DispatchRun;
    use sakuya_connection::{
        clock::InstantOf,
        dispatch::{DispatchFacts, FrameReceivers},
        error::{ConnectionErrorOf, ConnectionErrorPosition},
        share::LinkPathIdentifierOf,
    };
    struct CanDispatch;
    use sakuya_wire_datagram::DatagramFrame;

    type Packet =
        DispatchFacts<InstantOf<ClientChoices>, LinkPathIdentifierOf<ClientChoices, Parts>>;
    type Receiver<I> = ReceiveDatagram<ClientChoices, Parts, I>;
    type DatagramSlot = <Parts as ConnectionErrorPosition<datagram::Part>>::Index;
    type BaseSlot = <Parts as ConnectionErrorPosition<v1::Part>>::Index;

    trait Probe<Marker> {
        fn check() {}
    }
    impl<R> Probe<()> for R {}
    impl<R> Probe<CanDispatch> for R where
        R: DispatchRun<
                FrameReceivers,
                DatagramFrame<&'static [u8]>,
                (&'static Packet, bool),
                Result<(), ConnectionErrorOf<Parts>>,
            >
    {
    }

    <Receiver<DatagramSlot> as Probe<CanDispatch>>::check();
    // If the same receiver could dispatch into the base part's error slot,
    // both implementations would match and the marker would be ambiguous.
    <Receiver<BaseSlot> as Probe<_>>::check();
}
