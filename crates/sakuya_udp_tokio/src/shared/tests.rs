//! The reader's blocks, as links that were accepted use them.

use core::{
    future::Future,
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use nitori_clock_tokio::TokioClock;
use sakuya_link::{
    AcceptingLinkBinding, ConnectingLinkBinding, EcnMarking, Link, OutgoingDatagram,
};

use crate::{UdpBinding, UdpBindingConfig, UdpLink};

/// The bytes of a large datagram: four of them, and the start of the
/// block, leave less than a receive's room in a block.
const LARGE: usize = 60_000;

fn run(test: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime builds")
        .block_on(test);
}

fn bind() -> UdpBinding<TokioClock> {
    UdpBinding::bind(
        UdpBindingConfig::new(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        TokioClock,
    )
    .expect("a loopback socket binds")
}

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .expect("finishes in time")
}

async fn send(link: &UdpLink<TokioClock>, payload: &[u8]) {
    let batch = [OutgoingDatagram {
        payload,
        ecn: EcnMarking::NotEct,
    }];
    within(link.send(&batch))
        .await
        .expect("the datagram is sent");
}

/// The server's end of a link the client made, accepted after its first
/// datagram, which was copied while the link waited.
async fn accepted(
    server: &UdpBinding<TokioClock>,
    to_server: &UdpLink<TokioClock>,
) -> UdpLink<TokioClock> {
    send(to_server, b"first").await;
    let to_client = within(server.accept()).await.expect("a link is accepted");
    let first = within(to_client.recv())
        .await
        .expect("the link has not ended");
    assert_eq!(&first.payload()[..], b"first");
    to_client
}

#[test]
fn the_blocks_of_an_accepted_link_are_reused_once_its_datagrams_are_dropped() {
    run(async {
        let server = bind();
        let client = bind();
        let to_server = within(client.connect(server.local_address()))
            .await
            .unwrap();
        let to_client = accepted(&server, &to_server).await;
        let large = vec![7; LARGE];

        for _ in 0..12 {
            send(&to_server, &large).await;
            let datagram = within(to_client.recv()).await.unwrap();
            assert_eq!(datagram.payload().len(), LARGE);
        }
        // Four datagrams to a block: the third block is the first again.
        assert_eq!(server.shared().pool_counts(), (2, 1));
    });
}

#[test]
fn a_datagram_kept_keeps_its_block_from_being_reused() {
    run(async {
        let server = bind();
        let client = bind();
        let to_server = within(client.connect(server.local_address()))
            .await
            .unwrap();
        let to_client = accepted(&server, &to_server).await;
        let large = vec![7; LARGE];

        send(&to_server, &large).await;
        let kept = within(to_client.recv()).await.unwrap();
        for _ in 1..12 {
            send(&to_server, &large).await;
            drop(within(to_client.recv()).await.unwrap());
        }
        assert_eq!(server.shared().pool_counts(), (3, 0));
        assert_eq!(kept.payload().len(), LARGE);
    });
}

#[test]
fn a_binding_with_zero_max_queued_datagrams_makes_no_unaccepted_link() {
    run(async {
        let mut config = UdpBindingConfig::new(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
        config.max_queued_datagrams = 0;
        let server = UdpBinding::bind(config, TokioClock).expect("a loopback socket binds");

        let stranger = bind();
        let known = bind();
        let from_stranger = within(stranger.connect(server.local_address()))
            .await
            .unwrap();
        let from_known = within(known.connect(server.local_address())).await.unwrap();
        let to_known = within(server.connect(known.local_address())).await.unwrap();

        // Drive the reader via `accept` for a short window; `accept` must
        // remain pending and `demux` must remain free of unaccepted entries.
        send(&from_stranger, b"stranger").await;
        send(&from_known, b"known").await;
        assert!(
            tokio::time::timeout(Duration::from_millis(50), server.accept())
                .await
                .is_err()
        );
        let _ = to_known;

        let demux = server.shared().demux();
        assert!(demux.unaccepted.is_empty());
        assert_eq!(demux.links.len(), 1);
    });
}
