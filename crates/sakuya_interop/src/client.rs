//! The hq-interop client: fetches the URLs of `REQUESTS` into
//! `/downloads`.
//!
//! Under `datagram` it fetches nothing: it sends datagrams to the server
//! of the first URL and waits for each to come back,
//! writing what came back to `/downloads/datagram.txt`. Under
//! `resetstreamat` an answer may end with a reset: what was read of it is
//! saved, and how it ended is written to the file's name with `.end`
//! added.

use core::{net::SocketAddr, num::NonZeroUsize, time::Duration};
use std::{
    io::Write as _,
    net::ToSocketAddrs as _,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{Arc, Mutex},
};

use bytes::Bytes;
use futures_util::future::join_all;
use kasen_handshake::client::{ServerTarget, handshake::ServerIdentity};
use nitori_io::{
    ReadChunkHostExt as _, ReceiveItemHostExt as _,
    calls::{SendHostExt as _, WriteAllHostExt as _},
};
use sakuya_connection::prelude::*;
use sakuya_connection::{
    connection_driver::ConnectionDriver, v1::application_handles::connection::ConnectionHandle,
};
use sakuya_connection_datagram::application::Datagrams as _;
use sakuya_connection_handshake::connection_io::{HandshakeIo, SharedHandshakeIo};
use sakuya_endpoint_v1::{
    binding::BindingStopReason,
    config::BindingDeclarations,
    endpoint::Endpoint,
    unmatched::{RoutingConfig, queue::queued},
};
use sakuya_stream_v1::receive::read::ReadError;

use crate::{
    HANDSHAKE,
    binding::{Port, drive},
    composition::{
        ClientStarts, Extensions, HqCloseError, OptionalKeyLog, bind_client, cipher_suites,
    },
    environment::{ClientTestCase, Environment, UNSUPPORTED},
    hq::Url,
};

/// Where the runner wants the files.
const DOWNLOADS: &str = "/downloads";
/// Where the runner puts the certificates.
/// How long a connection may take to get a link, and how long the driver
/// of the binding may take to end once every connection has ended.
const STEP: Duration = Duration::from_secs(10);
/// How long the connections still closing may take to end once every
/// request is done. A connection stays in its closing period for at least
/// three times its PTO (RFC 9000 §10.2): about 11 to 15 seconds at a
/// round-trip time of 1.5 seconds, depending on how much the samples vary.
/// Twice the longest of these leaves room for a larger variation, and is
/// still well within the 60 seconds the runner gives a test case.
const CLOSING: Duration = Duration::from_secs(30);
/// How long all of a connection's requests may take.
const TRANSFER: Duration = Duration::from_secs(120);
mod datagrams;

/// Under `datagram`: exchanges datagrams on the established layer
/// `$layer` of connection `$number` ([`datagrams::exchange`]), and tells
/// whether every one came back.
macro_rules! exchange_datagrams {
    ($layer:expr, $number:expr) => {{
        use datagrams::Sending;
        use nitori_io::calls::SendError;
        use sakuya_connection_datagram::application::SendDatagramError;
        let writer = $layer.datagram_writer();
        let limits = writer.datagram_limits();
        eprintln!(
            "sakuya client: connection {}: datagram limits {limits:?}",
            $number
        );
        if let Ok(Some(limits)) = limits {
            let reader = $layer.datagram_reader();
            datagrams::exchange(
                limits.guaranteed,
                // the ticket is dropped: the datagram goes all the same
                |payload| match writer.clone().sync_send_unpin(payload, ()) {
                    Ok(_) => Sending::Taken,
                    Err(SendError::Receiver {
                        source: SendDatagramError::QueueFull,
                    }) => Sending::Full,
                    Err(error) => Sending::Refused(crate::report(&error)),
                },
                || {
                    // a wait given up goes with its reader
                    let mut reader = reader.clone();
                    async move { Some(reader.receive_item_unpin().await.ok()??.value) }
                },
            )
            .await
            .is_ok()
        } else {
            false
        }
    }};
}

/// Runs the client in the environment the runner gives.
pub fn main() -> ExitCode {
    let environment = match Environment::read() {
        Ok(environment) => environment,
        Err(error) => {
            eprintln!("sakuya client: {}", crate::report(&error));
            return ExitCode::FAILURE;
        }
    };
    let Some(test_case) = ClientTestCase::from_name(&environment.test_case) else {
        eprintln!(
            "sakuya client: test case {:?} is not supported",
            environment.test_case
        );
        return ExitCode::from(UNSUPPORTED);
    };
    if environment.requests.is_empty() {
        eprintln!("sakuya client: REQUESTS is empty");
        return ExitCode::FAILURE;
    }
    let key_log = match OptionalKeyLog::open(environment.key_log.as_deref()) {
        Ok(key_log) => key_log,
        Err(error) => {
            eprintln!("sakuya client: the key log cannot be opened: {error}");
            return ExitCode::FAILURE;
        }
    };
    let starts = ClientStarts::new(
        cipher_suites(test_case == ClientTestCase::ChaCha20),
        key_log,
    );
    let batches: Vec<Vec<Url>> = match test_case {
        ClientTestCase::ConnectionPerRequest => environment
            .requests
            .into_iter()
            .map(|url| vec![url])
            .collect(),
        ClientTestCase::Resumption | ClientTestCase::ZeroRtt => {
            let mut requests = environment.requests;
            let rest = requests.split_off(1);
            [requests, rest]
                .into_iter()
                .filter(|batch| !batch.is_empty())
                .collect()
        }
        ClientTestCase::Datagram => vec![environment.requests.into_iter().take(1).collect()],
        ClientTestCase::OneConnection
        | ClientTestCase::V2
        | ClientTestCase::ChaCha20
        | ClientTestCase::KeyUpdate
        | ClientTestCase::ResetStreamAt
        | ClientTestCase::GreaseQuicBit => vec![environment.requests],
    };
    crate::run_local(run(
        starts,
        test_case,
        batches,
        environment.qlog_dir,
        Path::new(DOWNLOADS),
    ))
}

pub(crate) async fn run(
    starts: ClientStarts,
    test_case: ClientTestCase,
    batches: Vec<Vec<Url>>,
    qlog_dir: Option<PathBuf>,
    downloads: &Path,
) -> ExitCode {
    match test_case {
        ClientTestCase::V2 => fetch_all_v2(starts, test_case, batches, qlog_dir, downloads).await,
        ClientTestCase::GreaseQuicBit => {
            fetch_all_greased(starts, test_case, batches, qlog_dir, downloads).await
        }
        _ => fetch_all(starts, test_case, batches, qlog_dir, downloads).await,
    }
}

/// A failure of the client, already reported.
struct Failed;

#[cfg(test)]
use crate::loopback::route_source;
#[cfg(not(test))]
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[cfg(not(test))]
/// The local address the kernel sends to `peer` from.
fn route_source(peer: SocketAddr) -> std::io::Result<IpAddr> {
    let any = match peer {
        SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let probe = std::net::UdpSocket::bind(SocketAddr::new(any, 0))?;
    probe.connect(peer)?;
    Ok(probe.local_addr()?.ip())
}

// Instantiate the same HQ transfer with each static protocol list.
macro_rules! transfer {
    ($run:ident, $protocol:path, $dual:literal) => {
async fn $run(
    starts: ClientStarts,
    test_case: ClientTestCase,
    batches: Vec<Vec<Url>>,
    qlog_dir: Option<PathBuf>,
    downloads: &Path,
) -> ExitCode {
    use $protocol as protocol;
    let extensions = Extensions {
        datagram: test_case == ClientTestCase::Datagram,
        reset_stream_at: test_case == ClientTestCase::ResetStreamAt,
    };
    let reset_at = extensions.reset_stream_at;
    let mut tickets_stored = starts.tickets_stored();
    let first = &batches[0][0];
    let server = match (first.host.as_str(), first.port).to_socket_addrs() {
        Ok(mut addresses) => match addresses.next() {
            Some(address) => address,
            None => {
                eprintln!("sakuya client: {} has no address", first.host);
                return ExitCode::FAILURE;
            }
        },
        Err(error) => {
            eprintln!("sakuya client: {} cannot be resolved: {error}", first.host);
            return ExitCode::FAILURE;
        }
    };
    // the address the route to the server leaves from, not the wildcard: a
    // binding that is exactly the local end of its links is one a
    // connection can take another link on, to a preferred address
    let local = match route_source(server) {
        Ok(ip) => SocketAddr::new(ip, 0),
        Err(error) => {
            eprintln!("sakuya client: no local address routes to {server}: {error}");
            return ExitCode::FAILURE;
        }
    };
    let config = protocol::client_config(extensions, test_case == ClientTestCase::KeyUpdate, qlog_dir);
    // The client only originates connections. Never retain unsolicited input.
    let queues = queued::<protocol::Udp>(NonZeroUsize::MIN);
    queues.control.pause();
    let client =
        match Endpoint::<protocol::Udp>::new(protocol::endpoint_config(), RoutingConfig::default(), queues.receiver) {
            Ok(made) => made,
            Err(error) => {
                eprintln!(
                    "sakuya client: the endpoint cannot be made: {}",
                    crate::report(&error)
                );
                return ExitCode::FAILURE;
            }
        };
    let socket = match bind_client(local) {
        Ok(socket) => socket,
        Err(error) => {
            eprintln!(
                "sakuya client: cannot bind {local}: {}",
                crate::report(&error)
            );
            return ExitCode::FAILURE;
        }
    };
    let (binding, driver) =
        match client.add_connect_only_binding(socket, BindingDeclarations { accepts_clear_quic_bit: $dual, ..Default::default() }) {
            Ok(added) => added,
            Err(error) => {
                eprintln!(
                    "sakuya client: the binding cannot be added: {}",
                    crate::report(&error)
                );
                return ExitCode::FAILURE;
            }
        };
    crate::assert_send(&driver);
    let driver = tokio::task::spawn_local(drive(Port::Client, driver));
    let mut outcome = ExitCode::SUCCESS;
    // Register every task before any early exit. Closing periods run while
    // the next connection is made, and are waited for at the end.
    let mut closing = Vec::new();
    for (number, urls) in batches.iter().enumerate() {
        let number = number + 1;
        let host = &urls[0].host;
        let target = match ServerTarget::from_host_name(host) {
            Ok(target) => target,
            Err(error) => {
                eprintln!(
                    "sakuya client: {host} is not a server name: {}",
                    crate::report(&error)
                );
                outcome = ExitCode::FAILURE;
                break;
            }
        };
        let mut configuration = starts.start(&target);
        configuration.settings.early_data = test_case == ClientTestCase::ZeroRtt;
        let outgoing = match tokio::time::timeout(STEP, binding.connect_link(server)).await {
            Ok(Ok(link)) => link.configure::<protocol::Client>(config.clone(), target),
            Ok(Err(error)) => {
                eprintln!(
                    "sakuya client: connection {number} cannot get a link: {}",
                    crate::report(&error)
                );
                outcome = ExitCode::FAILURE;
                break;
            }
            Err(_) => {
                eprintln!("sakuya client: connection {number} gets no link within {STEP:?}");
                outcome = ExitCode::FAILURE;
                break;
            }
        };
        let deadline = tokio::time::Instant::now() + HANDSHAKE;
        let started = match outgoing.start() {
            Ok(started) => started,
            Err(error) => {
                eprintln!(
                    "sakuya client: connection {number} cannot start: {}",
                    crate::report(&error)
                );
                outcome = ExitCode::FAILURE;
                break;
            }
        };
        let connection = Arc::new(Mutex::new(started.connection));
        let driver = ConnectionDriver::new(connection.clone()).expect("fresh connection");
        let handle = ConnectionHandle::new(connection).expect("claimed connection");
        let connection = driver;
        crate::assert_send(&connection);
        let migration = sakuya_connection_migration::migrate_to_preferred_address(handle.clone());
        let io = SharedHandshakeIo::new(HandshakeIo::new(started.handshake), handle.clone());
        let handshake = async move {
            let run = kasen_handshake::client::handshake(io, configuration);
            // giving up drops the handshake, which closes the connection
            run.await
                .err()
                .and_then(|error| crate::handshake_failure(&error))
        };
        crate::assert_send(&handshake);
        let mut connection = tokio::task::spawn_local(async move {
            let (_, failure, migration) =
                futures_util::future::join3(connection, handshake, migration).await;
            let mut success = true;
            if let Some(failure) = failure {
                eprintln!("sakuya client: handshake on connection {number} failed: {failure}");
                success = false;
            }
            if let Err(error) = migration {
                eprintln!(
                    "sakuya client: migration on connection {number} failed: {}",
                    crate::report(&error)
                );
                success = false;
            }
            success
        });
        closing.push(async move {
            match tokio::time::timeout(CLOSING, &mut connection).await {
                Ok(Ok(success)) => {
                    eprintln!("sakuya client: connection {number} ended");
                    return success;
                }
                Ok(Err(error)) => {
                    eprintln!("sakuya client: task for connection {number} failed: {error}",)
                }
                Err(_) => {
                    eprintln!("sakuya client: connection {number} does not end within {CLOSING:?}");
                    connection.abort();
                    let _ = connection.await;
                }
            }
            false
        });
        eprintln!("sakuya client: connection {number} to {server} started");
        // the fetches of every URL on the layer `$layer`
        macro_rules! fetches {
            ($layer:ident) => {
        urls.iter().map(|url| {
            let layer = &$layer;
            async move {
                let result: Result<(), Failed> = async {
                let Some(name) = url.file_name() else {
                    eprintln!("sakuya client: {} names no file under the download directory", url.path);
                    return Err(Failed);
                };
                let path: PathBuf = downloads.join(name);
                let (mut writer, mut reader) = layer.open_bi().await.map_err(|error| {
                    eprintln!("sakuya client: no stream for {}: {}", url.path, crate::report(&error));
                    Failed
                })?;
                writer
                    .write_all_unpin(Bytes::from(url.request()), ())
                    .await
                    .map_err(|error| {
                        eprintln!("sakuya client: the request for {} cannot be sent: {}", url.path, crate::report(&error));
                        Failed
                    })?;
                writer.close().map_err(|error| {
                    eprintln!("sakuya client: the request for {} cannot end: {}", url.path, crate::report(&error));
                    Failed
                })?;
                if let Some(parent) = path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let mut file = std::fs::File::create(&path).map_err(|error| {
                    eprintln!("sakuya client: {} cannot be created: {error}", path.display());
                    Failed
                })?;
                let mut received = 0_usize;
                loop {
                    match reader
                        .read_chunk_unpin(NonZeroUsize::new(64 * 1024).expect("not zero"))
                        .await
                    {
                        Ok(Some(nitori_io::ChunkSegment { chunk, metadata: () })) => {
                            received += chunk.len();
                            file.write_all(&chunk).map_err(|error| {
                                eprintln!("sakuya client: {} cannot be written: {error}", path.display());
                                Failed
                            })?;
                        }
                        Ok(None) => break,
                        Err(ReadError::Reset { reset, .. }) if reset_at => {
                            let end = format!(
                                "reset {} reliable_size {} final_size {} received {received}\n",
                                reset.code().get().get(),
                                reset.reliable_size().get(),
                                reset.final_size().get(),
                            );
                            eprintln!("sakuya client: {}: {}", url.path, end.trim_end());
                            return write_end(&path, &end);
                        }
                        Err(error) => {
                            eprintln!(
                                "sakuya client: the answer for {} cannot be read after {received} bytes: {}",
                                url.path,
                                crate::report(&error),
                            );
                            return Err(Failed);
                        }
                    }
                }
                eprintln!("sakuya client: {} done, {received} bytes", url.path);
                if reset_at {
                    return write_end(&path, &format!("fin received {received}\n"));
                }
                Ok(())
                }
                .await;
                if result.is_err() {
                    eprintln!("sakuya client: {} failed", url.path);
                }
                result
            }
        })
            };
        }
        let early = async {
            if test_case == ClientTestCase::ZeroRtt {
                handle.early().await
            } else {
                Ok(None)
            }
        };
        // The handshake task continues receiving tickets after completion.
        let completed = async {
            let facts = handle.handshake_completed().await?;
            let resumed = matches!(facts.identity, ServerIdentity::Resumed(_));
            eprintln!(
                "sakuya client: connection {number} is established, resumed={resumed}, 0-RTT={:?}",
                facts.early_data
            );
            Ok(facts.early_data)
        };
        let fetched = crate::requests::fetch(
            deadline,
            early,
            completed,
            handle.established(),
            async |layer| {
                if test_case == ClientTestCase::Datagram {
                    return exchange_datagrams!(layer, number);
                }
                match tokio::time::timeout(TRANSFER, join_all(fetches!(layer))).await {
                    Ok(results) => results.iter().all(Result::is_ok),
                    Err(_) => {
                        eprintln!(
                            "sakuya client: connection {number}: requests not done within {TRANSFER:?}"
                        );
                        false
                    }
                }
            },
        )
        .await;
        let all_fetched = match fetched {
            Ok(done) => done,
            Err(error) => {
                eprintln!(
                    "sakuya client: connection {number}: {}",
                    crate::report(&error)
                );
                match error {
                    crate::requests::EstablishError::Closed { source } => {
                        eprintln!(
                            "sakuya client: connection {number} closed: {:?}",
                            source.reason()
                        );
                    }
                    crate::requests::EstablishError::TimedOut => handle.close(HqCloseError(0)),
                }
                outcome = ExitCode::FAILURE;
                break;
            }
        };
        // the connection to resume from closes once a ticket is kept, which
        // the server sends after its handshake, before any answer
        if matches!(
            test_case,
            ClientTestCase::Resumption | ClientTestCase::ZeroRtt
        ) && number < batches.len()
            && all_fetched
        {
            if !crate::requests::wait_for_ticket(&mut tickets_stored, STEP).await {
                eprintln!("sakuya client: connection {number} keeps no ticket within {STEP:?}");
                handle.close(HqCloseError(0));
                outcome = ExitCode::FAILURE;
                break;
            }
            eprintln!("sakuya client: connection {number} kept a ticket");
        }
        handle.close(HqCloseError(0));
        if !all_fetched {
            outcome = ExitCode::FAILURE;
            break;
        }
    }
    if !join_all(closing).await.into_iter().all(|ended| ended) {
        outcome = ExitCode::FAILURE;
    }
    drop(binding);
    client.close();
    let mut driver = driver;
    match tokio::time::timeout(STEP, &mut driver).await {
        Ok(Ok(BindingStopReason::EndpointStopped)) => {}
        Ok(Ok(BindingStopReason::BindingEnded(_))) => outcome = ExitCode::FAILURE,
        Ok(Err(error)) => {
            eprintln!("sakuya client: the binding driver failed: {error}");
            outcome = ExitCode::FAILURE;
        }
        Err(_) => {
            eprintln!("sakuya client: the binding driver does not end within {STEP:?}");
            driver.abort();
            if let Err(error) = driver.await
                && !error.is_cancelled()
            {
                eprintln!("sakuya client: the binding driver failed: {error}");
            }
            outcome = ExitCode::FAILURE;
        }
    }
    outcome
}

    };
}
transfer!(fetch_all, crate::composition, false);
transfer!(fetch_all_v2, crate::composition::v2, false);
transfer!(fetch_all_greased, crate::composition::grease, true);

/// Writes how the answer saved at `path` ended next to it.
fn write_end(path: &Path, end: &str) -> Result<(), Failed> {
    let mut name = path.as_os_str().to_owned();
    name.push(".end");
    std::fs::write(&name, end).map_err(|error| {
        eprintln!(
            "sakuya client: {} cannot be written: {error}",
            Path::new(&name).display()
        );
        Failed
    })
}
