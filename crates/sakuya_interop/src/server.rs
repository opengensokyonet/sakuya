//! The hq-interop server: serves the files under `/www` on port 443 until
//! it is stopped.
//!
//! Under `datagram` it also sends every datagram received back on its
//! connection; under `resetstreamat` it ends each answer with a reset at a
//! reliable size of half the file instead of the end of the stream; under
//! `connectionmigration` it gives a preferred address on port 4433 as well,
//! and serves there too.

use core::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    num::NonZeroUsize,
};
use std::{
    path::{Path, PathBuf},
    process::ExitCode,
    rc::Rc,
    sync::{Arc, Mutex},
};

use bytes::Bytes;
use futures_util::future::join;
use nitori_crypto_aws_lc::AwsLcBackend;
use tokio::{sync::mpsc, task::JoinSet};

mod admission;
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
use sakuya_connection_reset_stream_at::ResetStreamAt as _;
use sakuya_endpoint_v1::{
    config::BindingDeclarations,
    endpoint::Endpoint,
    quota::ServerQuotas,
    unmatched::{queue::queued, serving::serve_versions},
};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode,
    transport_parameters::preferred_address::PreferredAddressFamilies,
};

use crate::environment::RESET_AT_CODE;
use crate::{
    HANDSHAKE,
    binding::{Port, drive},
    composition::{Extensions, OptionalKeyLog, ServerStarts, bind_server, cipher_suites},
    environment::{Environment, PREFERRED_PORT, ServerTestCase, UNSUPPORTED},
    hq,
};

/// Where the runner puts the files to serve.
const WWW: &str = "/www";
/// Where the runner puts the certificates.
const CERTS: &str = "/certs";
/// The port the runner's clients connect to.
const PORT: u16 = 443;

/// The preferred address of `connectionmigration`: the server's addresses
/// on the runner's network (its `docker-compose.yml`), on the preferred
/// port.
const PREFERRED_ADDRESS: PreferredAddressFamilies = PreferredAddressFamilies::Both(
    SocketAddrV4::new(Ipv4Addr::new(193, 167, 100, 100), PREFERRED_PORT),
    SocketAddrV6::new(
        Ipv6Addr::new(0xfd00, 0xcafe, 0xcafe, 0x100, 0, 0, 0, 0x100),
        PREFERRED_PORT,
        0,
        0,
    ),
);
/// How much of a file is read and written at once.
const CHUNK: usize = 64 * 1024;
/// How long the server waits for a connection's close reason after it ended.
const REASON_WAIT: core::time::Duration = core::time::Duration::from_millis(100);
/// The code a stream is reset with when its request cannot be answered.
const REFUSED: u32 = 0x10;

/// Runs the server in the environment the runner gives.
pub fn main() -> ExitCode {
    let environment = match Environment::read() {
        Ok(environment) => environment,
        Err(error) => {
            eprintln!("sakuya server: {}", crate::report(&error));
            return ExitCode::FAILURE;
        }
    };
    let Some(test_case) = ServerTestCase::from_name(&environment.test_case) else {
        eprintln!(
            "sakuya server: test case {:?} is not supported",
            environment.test_case
        );
        return ExitCode::from(UNSUPPORTED);
    };
    let key_log = match OptionalKeyLog::open(environment.key_log.as_deref()) {
        Ok(key_log) => key_log,
        Err(error) => {
            eprintln!("sakuya server: the key log cannot be opened: {error}");
            return ExitCode::FAILURE;
        }
    };
    let starts = match ServerStarts::load(
        Path::new(CERTS),
        cipher_suites(test_case == ServerTestCase::ChaCha20),
        test_case == ServerTestCase::ZeroRtt,
        key_log,
    ) {
        Ok(starts) => starts,
        Err(error) => {
            eprintln!("sakuya server: {}", crate::report(&error));
            return ExitCode::FAILURE;
        }
    };
    crate::run_local(run(starts, test_case, environment.qlog_dir, Path::new(WWW)))
}

pub(crate) async fn run(
    starts: ServerStarts,
    test_case: ServerTestCase,
    qlog_dir: Option<PathBuf>,
    www: &Path,
) -> ExitCode {
    match test_case {
        ServerTestCase::V2 => serve_v2(starts, test_case, qlog_dir, www).await,
        ServerTestCase::GreaseQuicBit => serve_greased(starts, test_case, qlog_dir, www).await,
        _ => serve(starts, test_case, qlog_dir, www).await,
    }
}

// Instantiate the same HQ transfer with each static protocol list.
macro_rules! transfer {
    ($run:ident, $protocol:path, $dual:literal) => {
async fn $run(
    starts: ServerStarts,
    test_case: ServerTestCase,
    qlog_dir: Option<PathBuf>,
    www: &Path,
) -> ExitCode {
    use $protocol as protocol;
    let extensions = Extensions {
        datagram: test_case == ServerTestCase::Datagram,
        reset_stream_at: test_case == ServerTestCase::ResetStreamAt,
    };
    let reset_at = extensions.reset_stream_at;
    let settings = protocol::server_config(
        test_case == ServerTestCase::Retry,
        extensions,
        (test_case == ServerTestCase::ConnectionMigration).then_some(PREFERRED_ADDRESS),
        qlog_dir,
    );
    let quotas = ServerQuotas::default();
    let queues = queued::<protocol::Udp>(quotas.version_negotiation_queue_capacity);
    let server =
        match Endpoint::<protocol::Udp>::new(protocol::endpoint_config(), protocol::routing(), queues.receiver) {
            Ok(made) => made,
            Err(error) => {
                eprintln!(
                    "sakuya server: the endpoint cannot be made: {}",
                    crate::report(&error)
                );
                return ExitCode::FAILURE;
            }
        };
    // A stopped service returns its binding's reason, if it runs a binding.
    let mut services = JoinSet::new();
    let address = SocketAddr::from((Ipv6Addr::UNSPECIFIED, PORT));
    let socket = match bind_server(address) {
        Ok(socket) => socket,
        Err(error) => {
            eprintln!(
                "sakuya server: cannot bind {address}: {}",
                crate::report(&error)
            );
            return ExitCode::FAILURE;
        }
    };
    let (_binding, driver) =
        match server.add_accepting_binding(socket, BindingDeclarations { accepts_clear_quic_bit: $dual, ..Default::default() }) {
            Ok(added) => added,
            Err(error) => {
                eprintln!(
                    "sakuya server: the binding cannot be added: {}",
                    crate::report(&error)
                );
                return ExitCode::FAILURE;
            }
        };
    crate::assert_send(&driver);
    services.spawn_local(async move { Some(drive(Port::Main, driver).await) });
    eprintln!("sakuya server: listening on {address}");
    if test_case == ServerTestCase::ConnectionMigration {
        // the preferred address needs a binding of its own; what arrives
        // there reaches the connections by their connection IDs
        let preferred = SocketAddr::from((Ipv6Addr::UNSPECIFIED, PREFERRED_PORT));
        let socket = match bind_server(preferred) {
            Ok(socket) => socket,
            Err(error) => {
                eprintln!(
                    "sakuya server: cannot bind {preferred}: {}",
                    crate::report(&error)
                );
                return ExitCode::FAILURE;
            }
        };
        let (_preferred_binding, driver) =
            match server.add_accepting_binding(socket, BindingDeclarations { accepts_clear_quic_bit: $dual, ..Default::default() }) {
                Ok(added) => added,
                Err(error) => {
                    eprintln!(
                        "sakuya server: the binding cannot be added: {}",
                        crate::report(&error)
                    );
                    return ExitCode::FAILURE;
                }
            };
        crate::assert_send(&driver);
        services.spawn_local(async move { Some(drive(Port::Preferred, driver).await) });
        eprintln!("sakuya server: preferred address on {preferred}");
    }
    let www: Rc<Path> = www.into();
    let versions = serve_versions(
        queues.versions,
        AwsLcBackend,
        quotas.version_negotiation_send_set_capacity,
    );
    let version_task = versions.replies.run();
    crate::assert_send(&version_task);
    services.spawn_local(async move {
        let report = version_task.await;
        eprintln!("sakuya server: version replies ended: {report:?}");
        None
    });
    let (ready, mut incoming) = mpsc::channel(quotas.incoming_queue_capacity.get());
    let receive = admission::receive(
        queues.initials,
        settings.tokens,
        settings.retry_policy,
        quotas,
        ready,
    );
    crate::assert_send(&receive);
    services.spawn_local(async move {
        receive.await;
        None
    });

    let mut count = 0_u64;
    let mut sessions = JoinSet::new();
    while let Some(attempt) = std::future::poll_fn(|cx| {
        if let std::task::Poll::Ready(Some(result)) = services.poll_join_next(cx) {
            eprintln!("sakuya server: an endpoint service stopped: {result:?}");
            return std::task::Poll::Ready(None);
        }
        while let std::task::Poll::Ready(Some(result)) = sessions.poll_join_next(cx) {
            if let Err(error) = result {
                eprintln!("sakuya server: connection task failed: {error}");
            }
        }
        incoming.poll_recv(cx)
    })
    .await
    {
        count += 1;
        let number = count;
        let input = attempt.input;
        let facts = input.facts().clone();
        let peer = facts.peer;
        let configuration = starts.start();
        let started = match input.start::<protocol::Server>(settings.connection.clone()) {
            Ok(started) => started,
            Err(error) => {
                eprintln!(
                    "sakuya server: connection {number} from {peer:?} cannot start: {}",
                    crate::report(&error)
                );
                continue;
            }
        };
        eprintln!("sakuya server: connection {number}: {facts:?}");
        let connection = Arc::new(Mutex::new(started.connection));
        let driver = ConnectionDriver::new(connection.clone()).expect("fresh connection");
        let handle = ConnectionHandle::new(connection).expect("claimed connection");
        let connection = driver;
        crate::assert_send(&connection);
        let watched = handle.clone();
        let io = SharedHandshakeIo::new(HandshakeIo::new(started.handshake), handle.clone());
        let handshake = async move {
            let run = kasen_handshake::server::handshake(io, configuration);
            // giving up drops the handshake, which closes the connection
            match tokio::time::timeout(HANDSHAKE, run).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    if let Some(failure) = crate::handshake_failure(&error) {
                        eprintln!(
                            "sakuya server: handshake on connection {number} failed: {failure}"
                        );
                    }
                }
                Err(_) => eprintln!(
                    "sakuya server: connection {number} does not complete its handshake \
                     within {HANDSHAKE:?}"
                ),
            }
        };
        crate::assert_send(&handshake);
        let transport = async move {
            let (reason, ()) = join(connection, handshake).await;
            eprintln!("sakuya server: connection {number} ended: {reason:?}");
            match tokio::time::timeout(REASON_WAIT, watched.closed()).await {
                Ok(reason) => eprintln!("sakuya server: connection {number} closed: {reason:?}"),
                Err(_) => eprintln!("sakuya server: connection {number}: no close reason"),
            }
        };
        let www = Rc::clone(&www);
        let application = async move {
            let mut requests = JoinSet::new();
            let layer = match handle.established().await {
                Ok(layer) => layer,
                Err(error) => {
                    eprintln!(
                        "sakuya server: connection {number} is not established: {}",
                        crate::report(&error)
                    );
                    return;
                }
            };
            eprintln!("sakuya server: connection {number} is established");
            if extensions.datagram {
                let layer = layer.clone();
                requests.spawn_local(async move {
                    let mut writer = layer.datagram_writer();
                    let mut reader = layer.datagram_reader();
                    let mut echoed = 0_u64;
                    let end = loop {
                        let payload = match reader.receive_item_unpin().await {
                            Ok(datagram) => datagram.expect("a datagram reader never ends").value,
                            Err(end) => break end,
                        };
                        let size = payload.len();
                        // the ticket is dropped: the datagram goes all the same
                        match writer.sync_send_unpin(payload, ()) {
                            Ok(_) => echoed += 1,
                            Err(error) => eprintln!(
                                "sakuya server: connection {number}: a datagram of {size} bytes is not sent back: {}",
                                crate::report(&error)
                            ),
                        }
                    };
                    eprintln!(
                        "sakuya server: connection {number} sent back {echoed} datagrams; {end:?}"
                    );
                });
            }
            let reason = loop {
                while let Some(result) = requests.try_join_next() {
                    if let Err(error) = result {
                        eprintln!("sakuya server: connection {number} request failed: {error}");
                    }
                }
                match layer.accept_bi().await {
                    Ok((writer, reader)) => {
                        let www = Rc::clone(&www);
                        let (mut writer, mut reader) = (writer, reader);
                        requests.spawn_local(async move {
                            let mut request = Vec::new();
                            loop {
                                match reader
                                    .read_chunk_unpin(
                                        NonZeroUsize::new(hq::MAX_REQUEST).expect("not zero"),
                                    )
                                    .await
                                {
                                    Ok(Some(nitori_io::ChunkSegment {
                                        chunk,
                                        metadata: (),
                                    })) => {
                                        request.extend_from_slice(&chunk);
                                        if request.len() > hq::MAX_REQUEST {
                                            eprintln!(
                                                "sakuya server: connection {number}: a request is too long"
                                            );
                                            let _ = writer.reset(code(REFUSED));
                                            return;
                                        }
                                    }
                                    Ok(None) => break,
                                    Err(error) => {
                                        eprintln!(
                                            "sakuya server: connection {number}: a request cannot be read: {}",
                                            crate::report(&error),
                                        );
                                        return;
                                    }
                                }
                            }
                            let file = match hq::requested_file(&request) {
                                Ok(file) => www.join(file),
                                Err(error) => {
                                    eprintln!(
                                        "sakuya server: connection {number}: {}",
                                        crate::report(&error)
                                    );
                                    let _ = writer.reset(code(REFUSED));
                                    return;
                                }
                            };
                            let content = match std::fs::read(&file) {
                                Ok(content) => Bytes::from(content),
                                Err(error) => {
                                    eprintln!(
                                        "sakuya server: connection {number}: {} cannot be read: {error}",
                                        file.display()
                                    );
                                    let _ = writer.reset(code(REFUSED));
                                    return;
                                }
                            };
                            let len = content.len();
                            let mut rest = content;
                            while !rest.is_empty() {
                                let chunk = rest.split_to(rest.len().min(CHUNK));
                                if let Err(error) = writer.write_all_unpin(chunk, ()).await {
                                    eprintln!(
                                        "sakuya server: connection {number}: {} cannot be sent: {}",
                                        file.display(),
                                        crate::report(&error),
                                    );
                                    return;
                                }
                            }
                            if reset_at {
                                let reliable_size = (len / 2) as u64;
                                // invariant: a file read into memory is
                                // shorter than 2^62 bytes
                                let reliable = VarInt::new(reliable_size).expect("a size");
                                match writer.reset_at(code(RESET_AT_CODE), reliable) {
                                    Ok(()) => eprintln!(
                                        "sakuya server: connection {number}: {} reset at {reliable_size} of {len} bytes",
                                        file.display()
                                    ),
                                    Err(error) => {
                                        // a plain reset, so that the
                                        // answer still ends
                                        eprintln!(
                                            "sakuya server: connection {number}: the answer cannot be reset at {reliable_size}, and is reset: {}",
                                            crate::report(&error),
                                        );
                                        let _ = writer.reset(code(RESET_AT_CODE));
                                    }
                                }
                                return;
                            }
                            if let Err(error) = writer.close() {
                                eprintln!(
                                    "sakuya server: connection {number}: the answer cannot end: {}",
                                    crate::report(&error),
                                );
                            }
                        });
                    }
                    Err(end) => break end,
                }
            };
            eprintln!("sakuya server: connection {number} takes no more streams: {reason:?}");
            while let Some(result) = requests.join_next().await {
                if let Err(error) = result {
                    eprintln!("sakuya server: connection {number} request failed: {error}");
                }
            }
        };
        sessions.spawn_local(async move {
            join(transport, application).await;
        });
    }
    server.close();
    drop(incoming);
    services.shutdown().await;
    sessions.shutdown().await;
    eprintln!("sakuya server: the endpoint takes no more connections");
    ExitCode::FAILURE
}

    };
}
transfer!(serve, crate::composition, false);
transfer!(serve_v2, crate::composition::v2, false);
transfer!(serve_greased, crate::composition::grease, true);

fn code(code: u32) -> ApplicationErrorCode {
    ApplicationErrorCode::new(VarInt::from_u32(code))
}
