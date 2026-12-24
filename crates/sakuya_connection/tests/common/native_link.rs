//! Routed-link driving and completion checks for the native handshake fixtures.

use std::future::Future;

use crate::{common, fixtures::Routing};

pub(crate) fn poll_and_deliver<F: Future + Unpin, R: sakuya_wire_v1::header::VersionRecognizer>(
    outer: &common::Outer,
    sender: &mut F,
    peer: &Routing<R>,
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
        let driver = &mut $driver;
        let confirmation = driver
            .lend::<
                $root,
                sakuya_connection::v1::driver_declarations::Cap<
                    sakuya_connection::v1::confirmation::HandshakeConfirmation,
                >,
                _,
            >(&root, |state| state)
            .unwrap()
            .expect("the connection root exists");
        let has_exporter = driver
            .operate(
                &sakuya_connection::kind::Open::<$choices, $parts>::at(),
                |view| {
                    nitori_driver::driver::ViewField::<
                        ConnectionExporter<ExporterOf<$choices>>,
                    >::into_field(view)
                        .exporter()
                        .is_some()
                },
            )
            .unwrap()
            .unwrap_or(false);
        driver
            .operate(
                &root,
                |view| {
                    let list_pat![keys, close] = view.into_fields::<List![
                        OneRttKeys<
                            <$choices as sakuya_connection::v1::state_choices::StateMakerChoices>::Crypto,
                            std::time::Duration,
                        >,
                        CloseReasonRecord<v1::CloseCauseOf<$choices, $parts>>,
                    ]>();
                    assert!(
                        !close.is_written(),
                        "{:?} closed: {:?}",
                        $role,
                        close.reason()
                    );
                    matches!(keys, OneRttKeys::Live(_))
                        && has_exporter
                        && confirmation == HandshakeConfirmation::Confirmed
                },
            )
            .unwrap()
            .expect("the connection root exists")
    }};
}
