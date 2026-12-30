//! Run the HQ programs over the in-memory datagram network. No privileged
//! port, host routes or runner mounts are needed.
use std::{
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs},
    path::Path,
    process::{Command, ExitCode},
    time::Duration,
};

use futures_util::future::{Either, select};
use nitori_clock_tokio::TokioClock;
use sakuya_packet_protection_v2::V1OrV2Recognizer;
use sakuya_test_support::network::{MemoryBinding, MemoryNetwork};
use sakuya_wire::header::codec::read_long_header;
use sakuya_wire_v1::header::{LongPacketType, codec::read_long_packet_for};

use crate::{
    client,
    composition::{ClientStarts, OptionalKeyLog, ServerStarts, cipher_suites},
    environment::{ClientTestCase, ServerTestCase},
    hq::Url,
    server,
};

fn loopback_endpoints() -> (SocketAddr, SocketAddr) {
    let server = ("localhost", 443)
        .to_socket_addrs()
        .unwrap()
        .next()
        .unwrap();
    let client = match server.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 44444),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 44444),
    };
    (server, client)
}

tokio::task_local! {
    static NETWORK: (MemoryNetwork<TokioClock>, SocketAddr, SocketAddr);
}

pub(crate) fn bind(address: SocketAddr) -> Result<MemoryBinding<TokioClock>, !> {
    Ok(NETWORK.with(|(network, server, client)| {
        let local = if address.ip().is_unspecified() {
            *server
        } else {
            *client
        };
        network.bind(local)
    }))
}

pub(crate) fn route_source(_: SocketAddr) -> Result<IpAddr, !> {
    Ok(NETWORK.with(|(_, _, client)| client.ip()))
}

fn check_packets(network: &MemoryNetwork<TokioClock>, to: SocketAddr, initial: u32, version: u32) {
    let mut saw_initial = false;
    let mut saw_handshake = false;
    for datagram in network.sent_to(to) {
        let mut bytes = &datagram[..];
        while bytes.first().is_some_and(|first| first & 0x80 != 0) {
            let header = read_long_header(&mut bytes).unwrap();
            let packet = read_long_packet_for(&mut bytes, header, &V1OrV2Recognizer).unwrap();
            match packet.packet_type() {
                LongPacketType::Initial => saw_initial |= packet.version().get() == initial,
                LongPacketType::Handshake => {
                    assert_eq!(packet.version().get(), version);
                    saw_handshake = true;
                }
                other => panic!("unexpected {other:?}"),
            }
        }
    }
    assert!(saw_initial && saw_handshake);
    eprintln!("to {to}: Initial {initial:#010x}, Handshake {version:#010x}");
}

fn transfer(name: &str, version: u32) {
    let dir = tempfile::tempdir().unwrap();
    let www = dir.path().join("www");
    let downloads = dir.path().join("downloads");
    let client_log = dir.path().join("client");
    let server_log = dir.path().join("server");
    for path in [&www, &downloads, &client_log, &server_log] {
        fs::create_dir(path).unwrap();
    }
    let content = [0x5a; 1024];
    fs::write(www.join("file"), content).unwrap();
    let certs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../verification/interop/certs.sh");
    assert!(
        Command::new("bash")
            .arg(certs)
            .arg(dir.path())
            .status()
            .unwrap()
            .success()
    );
    let server = ServerStarts::load(
        dir.path(),
        cipher_suites(false),
        false,
        OptionalKeyLog::default(),
    )
    .unwrap();
    let client = ClientStarts::new(cipher_suites(false), OptionalKeyLog::default());
    let (server_addr, client_addr) = loopback_endpoints();
    let network = MemoryNetwork::new(TokioClock, 1, server_addr, Default::default());
    let code = crate::run_local(NETWORK.scope(
        (network.clone(), server_addr, client_addr),
        async {
            let serve = server::run(
                server,
                ServerTestCase::from_name(name).unwrap(),
                Some(server_log.clone()),
                &www,
            );
            let fetch = client::run(
                client,
                ClientTestCase::from_name(name).unwrap(),
                vec![vec![Url::parse("https://localhost:443/file").unwrap()]],
                Some(client_log.clone()),
                &downloads,
            );
            let result = tokio::time::timeout(
                Duration::from_secs(10),
                select(Box::pin(serve), Box::pin(fetch)),
            )
            .await
            .unwrap();
            match result {
                Either::Left(_) => panic!("server stopped before the client"),
                Either::Right((code, _)) => code,
            }
        },
    ));
    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(fs::read(downloads.join("file")).unwrap(), content);
    check_packets(&network, server_addr, 1, version);
    check_packets(&network, client_addr, version, version);
    for path in [client_log, server_log] {
        let log = fs::read_to_string(fs::read_dir(path).unwrap().next().unwrap().unwrap().path())
            .unwrap();
        let parameters: Vec<_> = log
            .lines()
            .filter(|line| line.contains("quic:parameters_set"))
            .collect();
        assert!(!parameters.is_empty());
        for line in &parameters {
            eprintln!("{line}");
            for extension in [
                "max_datagram_frame_size",
                "reset_stream_at",
                "grease_quic_bit",
            ] {
                assert!(!line.contains(extension));
            }
        }
        if version == 1 {
            assert!(
                !parameters
                    .iter()
                    .any(|line| line.contains("version_information"))
            );
        } else {
            assert!(
                parameters
                    .iter()
                    .any(|line| line.contains(r#""chosen_version":"00000001""#)
                        && line.contains("6b3343cf"))
            );
            assert!(
                parameters
                    .iter()
                    .any(|line| line.contains(r#""chosen_version":"6b3343cf""#))
            );
        }
    }
}

#[test]
fn v2_negotiates_from_v1_and_transfers_a_file() {
    transfer("v2", 0x6b3343cf);
}

#[test]
fn ordinary_transfer_stays_on_v1() {
    transfer("transfer", 1);
}
