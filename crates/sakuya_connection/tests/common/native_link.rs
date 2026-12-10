//! Routed-link driving and completion checks for the native handshake fixtures.

use std::future::Future;

use crate::{common, fixtures::Routing};

pub(crate) fn poll_and_deliver<F: Future + Unpin>(
    outer: &common::Outer,
    sender: &mut F,
    peer: &Routing,
    peer_link: &common::TestLinkId,
) {
    assert!(outer.poll(sender).is_pending());
    for (_, datagram) in common::take_sent() {
        peer.deliver(datagram, peer_link);
    }
}

macro_rules! handshake_complete {
    ($driver:expr, $root:ty, $choices:ty, $parts:ty, $role:expr) => {{
        let root = KeyAddress::<$root, $root>::here();
        $driver
            .operate(
                &root,
                |view| {
                    let list_pat![keys, exporter, confirmation, close] = view.into_fields::<List![
                        OneRttKeys<AwsLcBackend, std::time::Duration>,
                        ConnectionExporter<ExporterOf<$choices>>,
                        HandshakeConfirmation,
                        CloseReasonRecord<v1::CloseCauseOf<$choices, $parts>>,
                    ]>();
                    assert!(
                        !close.is_written(),
                        "{:?} closed: {:?}",
                        $role,
                        close.reason()
                    );
                    matches!(keys, OneRttKeys::Live(_))
                        && exporter.exporter().is_some()
                        && *confirmation == HandshakeConfirmation::Confirmed
                },
            )
            .unwrap()
            .expect("the connection root exists")
    }};
}
