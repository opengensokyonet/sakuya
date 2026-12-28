//! sakuya's programs for interoperability runs with other QUIC
//! implementations, in the form the QUIC interop runner expects: an
//! hq-interop server and client, configured by the runner's environment
//! variables (`TESTCASE`, `REQUESTS`, `SSLKEYLOGFILE`, `QLOGDIR`;
//! [`environment::Environment`]), with the runner's directories and
//! certificates.
//!
//! - [`server::main`] serves `/www` on port 443, with the runner's
//!   certificates from `/certs`.
//! - [`client::main`] fetches the URLs of `REQUESTS` into `/downloads`.
//! - [`key_log::KeyLogFile`] appends the TLS secrets to the file
//!   `SSLKEYLOGFILE` names, in the NSS key log format.
//!
//! Besides the runner's test cases, both programs run three of their own,
//! for extensions including `greasequicbit` (RFC 9287), `datagram` (RFC 9221) and
//! `resetstreamat` (draft-ietf-quic-reliable-stream-reset); see
//! [`environment::ServerTestCase`] and [`environment::ClientTestCase`]. In
//! each of them both programs announce the extension's transport parameter,
//! which they leave out in the runner's test cases. Under `datagram` the
//! server sends every datagram back and the client checks that each of its
//! datagrams comes back; under `resetstreamat` the server ends each answer
//! with RESET_STREAM_AT at half the file, and the client saves what it read
//! and how the answer ended.
//! Only `greasequicbit` uses the extra QUIC Bit part and enables both bit values.
//! A test case either program does not support ends it with exit code 127,
//! as the runner requires. Each connection writes its qlog into
//! `QLOGDIR` through `sakuya_qlog_v1`.
//! The client does not verify the server's certificate chain (the
//! private `verify` module): it takes the server's key from the leaf
//! certificate, which the handshake verifies CertificateVerify with;
//! nothing here is for a production composition.

#![recursion_limit = "512"]
#![deny(unsafe_code)]
#![warn(missing_docs)]

mod binding;
#[cfg(not(test))]
pub mod client;
#[cfg(not(test))]
mod composition;
pub mod environment;
pub mod hq;
pub mod key_log;
mod requests;
#[cfg(not(test))]
pub mod server;
mod verify;

#[cfg(not(test))]
use core::{future::Future, time::Duration};
#[cfg(not(test))]
use std::process::ExitCode;

#[cfg(not(test))]
use kasen_handshake::handshake::{HandshakeError, RunHandshakeError};
#[cfg(not(test))]
use sakuya_connection::v1::close::LocalCloseCause;
#[cfg(not(test))]
use sakuya_connection_handshake::connection_io::HandshakeConnectionError;
#[cfg(not(test))]
use sakuya_stream_v1::connection::CloseReason;

/// The synchronization family shared by the endpoint and TLS stores.
pub(crate) type TlsSynchronization = sakuya_sync_std::endpoint::LockingEndpointSynchronization;

/// How long a connection may take for its handshake. The idle timeout does not
/// bound it: every packet of the peer that is processed starts that timeout
/// again, so a peer that never completes the handshake could keep the
/// connection for good. sakuya leaves the bound to the program that runs the
/// handshake.
///
/// Longer than the idle timeout the programs declare, so that under heavy loss
/// and at long round-trip times the idle timeout is what ends a connection
/// that receives nothing more. A server that never received a packet it can
/// open has no idle timeout running, and only this bound ends it.
#[cfg(not(test))]
pub(crate) const HANDSHAKE: Duration = Duration::from_secs(60);

/// `error` with the chain of its sources, for standard error.
fn report(error: &dyn std::error::Error) -> String {
    let mut out = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        out.push_str(": ");
        out.push_str(&cause.to_string());
        source = cause.source();
    }
    out
}

/// How a kasen handshake function ends on a connection that `E`, `H`, `A` and
/// `L` may close.
#[cfg(not(test))]
type HandshakeFailure<R, F, E, H, A, L> =
    RunHandshakeError<R, F, HandshakeConnectionError<LocalCloseCause<E, H, A, L>>>;

/// Why a handshake failed, for standard error. A connection that closed for
/// another reason before its handshake completed gives nothing: whoever waits
/// for the connection reports that reason.
#[cfg(not(test))]
fn handshake_failure<R, F, E, H, A, L>(error: &HandshakeFailure<R, F, E, H, A, L>) -> Option<String>
where
    HandshakeFailure<R, F, E, H, A, L>: std::error::Error,
{
    if let RunHandshakeError::Handshake {
        source:
            HandshakeError::Transport {
                source: HandshakeConnectionError::Closed { source },
            },
    } = error
        && !matches!(source.reason(), CloseReason::Local(cause)
            if matches!(**cause, LocalCloseCause::Handshake(_)))
    {
        return None;
    }
    Some(report(error))
}

/// Holds at compile time that `value` is `Send`, so that the futures of the
/// real compositions could run on a multi-threaded runtime as well; the
/// programs still spawn them locally.
#[cfg(not(test))]
fn assert_send<T: Send>(_value: &T) {}

/// Runs `program` on a tokio runtime of the current thread, where the
/// endpoints' and connections' futures are spawned locally.
#[cfg(not(test))]
fn run_local(program: impl Future<Output = ExitCode>) -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("sakuya: the runtime cannot start: {error}");
            return ExitCode::FAILURE;
        }
    };
    tokio::task::LocalSet::new().block_on(&runtime, program)
}
