//! The options a writer sends its datagrams with.

use core::cell::RefCell;

use nitori_io::prelude::*;

use super::*;

/// Where the tests' datagrams go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Destination {
    AnyActive,
    Backup,
}

impl From<AnyActiveLinkPath> for Destination {
    fn from(_: AnyActiveLinkPath) -> Self {
        Self::AnyActive
    }
}

/// What a writer handed over: the options of each datagram.
#[derive(Debug, Default)]
struct Sent(RefCell<Vec<(Urgency, Destination)>>);

impl ConnectionCloseCause for Sent {
    type CloseCause = ();
}

impl DatagramSend for Sent {
    type Parameters = Urgency;
    type Destination = Destination;
    type Ticket = ();

    fn send_with(
        &self,
        _: Bytes,
        parameters: &Urgency,
        destination: &Destination,
    ) -> Result<(), SendDatagramError<()>> {
        self.0.borrow_mut().push((*parameters, *destination));
        Ok(())
    }

    fn datagram_limits(&self) -> DatagramFrameLimits {
        DatagramFrameLimits {
            guaranteed: 0,
            peer: 0,
        }
    }
}

fn urgency(value: u8) -> Urgency {
    Urgency::new(value).expect("at most seven")
}

/// A writer starts with the default parameters, to any active link path;
/// what the application changes holds for the datagrams from then on, and a
/// borrowed writer's options, or an item's, for its own alone.
#[test]
fn a_writer_sends_with_the_options_it_has_then() {
    let sent = Sent::default();
    let mut writer = DatagramWriter::new(&sent);
    let send = |writer: &mut DatagramWriter<&Sent>| {
        writer.sync_send_unpin(Bytes::new(), ()).expect("taken");
    };
    send(&mut writer);
    writer.set_urgency(urgency(1));
    send(&mut writer);
    *writer.send_options_mut().destination_mut() = Destination::Backup;
    let mut other = writer.clone();
    writer
        .borrow_with_send_options(urgency(7), Destination::AnyActive)
        .sync_send_unpin(Bytes::new(), ())
        .expect("taken");
    other.set_urgency(urgency(5));
    send(&mut other);
    send(&mut writer);
    // the options of an item in place of the writer's, for it alone
    writer
        .sync_send_unpin(
            Bytes::new(),
            SendOptions::new(urgency(3), Destination::AnyActive),
        )
        .expect("taken");
    send(&mut writer);
    send(&mut writer.with_send_options(urgency(0), Destination::AnyActive));
    assert_eq!(
        sent.0.take(),
        [
            (Urgency::default(), Destination::AnyActive),
            (urgency(1), Destination::AnyActive),
            (urgency(7), Destination::AnyActive),
            (urgency(5), Destination::Backup),
            (urgency(1), Destination::Backup),
            (urgency(3), Destination::AnyActive),
            (urgency(1), Destination::Backup),
            (urgency(0), Destination::AnyActive),
        ]
    );
}
