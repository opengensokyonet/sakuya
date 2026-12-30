//! What the interop runner gives a program: the test case, the requests,
//! and where the key log and qlog go (the runner's `docker-compose.yml`).

use std::{env, path::PathBuf};

use snafu::{ResultExt as _, Snafu};

use crate::hq::{Url, UrlError};

/// The exit code that tells the runner a test case is not supported.
pub const UNSUPPORTED: u8 = 127;

/// A test case a server runs, by what it changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerTestCase {
    /// `handshake`, `transfer`, `multiconnect` and `resumption`: serve with
    /// the defaults, which issue session tickets.
    /// The runner also hands `transfer` to the server of `multiplexing`,
    /// `blackhole`, `keyupdate`, `amplificationlimit` and the others that
    /// differ only in the network or the client.
    Serve,
    /// `v2`: select QUIC v2 during compatible version negotiation.
    V2,
    /// `chacha20`: offer TLS_CHACHA20_POLY1305_SHA256 alone.
    ChaCha20,
    /// `retry`: answer every Initial without a token with a Retry.
    Retry,
    /// `datagram`, not a test case of the runner: announce
    /// `max_datagram_frame_size` and send every datagram received back
    /// as it came.
    Datagram,
    /// `resetstreamat`, not a test case of the runner: announce
    /// `reset_stream_at`, and end each answer, once the whole file is
    /// written, with a reset at a reliable size of half the file
    /// ([`RESET_AT_CODE`]).
    ResetStreamAt,
    /// `greasequicbit`: RFC 9287 with ordinary HQ transfers on a dedicated UDP binding.
    GreaseQuicBit,
    /// `zerortt`: as `resumption`, with session tickets that allow 0-RTT,
    /// and accept the 0-RTT a client resumes with.
    ZeroRtt,
    /// `connectionmigration`: serve with the defaults, and give a preferred
    /// address, on another port, for the client to migrate to
    /// ([`PREFERRED_PORT`]).
    ConnectionMigration,
}

/// The port of the preferred address of `connectionmigration`, on the
/// server's addresses of the runner's network.
pub const PREFERRED_PORT: u16 = 4433;

/// The application error code the answers of `resetstreamat` are reset
/// with.
pub const RESET_AT_CODE: u32 = 0x52;

impl ServerTestCase {
    /// The test case named `name`, or `None` when the server does not
    /// support it.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            // `ecn` asks for nothing of its own: the runner reads the marks
            "handshake" | "transfer" | "multiconnect" | "resumption" | "ecn" => Some(Self::Serve),
            "v2" => Some(Self::V2),
            "chacha20" => Some(Self::ChaCha20),
            "retry" => Some(Self::Retry),
            "zerortt" => Some(Self::ZeroRtt),
            "connectionmigration" => Some(Self::ConnectionMigration),
            "datagram" => Some(Self::Datagram),
            "greasequicbit" => Some(Self::GreaseQuicBit),
            "resetstreamat" => Some(Self::ResetStreamAt),
            _ => None,
        }
    }
}

/// A test case a client runs, by what it changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientTestCase {
    /// `handshake`, `transfer` and `retry`: every request on one
    /// connection; under `retry` the server answers the first Initial with
    /// a Retry, which the connection follows.
    OneConnection,
    /// `v2`: start with QUIC v1 and offer QUIC v2 in `version_information`.
    V2,
    /// `multiconnect`: a connection of its own for each request, one after
    /// the other.
    ConnectionPerRequest,
    /// `chacha20`: as `transfer`, offering TLS_CHACHA20_POLY1305_SHA256
    /// alone.
    ChaCha20,
    /// `keyupdate`: as `transfer`, initiating a 1-RTT key update once 100
    /// packets were sealed with a generation, as the rules of RFC 9001 §6.1
    /// allow.
    KeyUpdate,
    /// `resumption`: the first request on one connection, which waits for a
    /// session ticket before it closes, and the others on a second
    /// connection, which resumes with that ticket.
    Resumption,
    /// `zerortt` follows `resumption`, but only this test case sends
    /// requests on the early layer of the second connection when the
    /// ticket allows it. If the server rejects 0-RTT, the client repeats
    /// the requests on the established layer.
    ZeroRtt,
    /// `datagram`, not a test case of the runner: announce
    /// `max_datagram_frame_size`, send datagrams to the server of the
    /// first URL on one connection and wait for each to come back; the
    /// paths of the URLs are not fetched.
    Datagram,
    /// `resetstreamat`, not a test case of the runner: as `transfer`,
    /// announcing `reset_stream_at`; an answer the server resets is saved
    /// as far as it was read, and how it ended is written next to it.
    ResetStreamAt,
    /// `greasequicbit`: RFC 9287 with ordinary HQ transfers on a dedicated UDP binding.
    GreaseQuicBit,
}

impl ClientTestCase {
    /// The test case named `name`, or `None` when the client does not
    /// support it.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            // as the server
            "handshake" | "transfer" | "retry" | "ecn" => Some(Self::OneConnection),
            "multiconnect" => Some(Self::ConnectionPerRequest),
            "v2" => Some(Self::V2),
            "chacha20" => Some(Self::ChaCha20),
            "keyupdate" => Some(Self::KeyUpdate),
            "resumption" => Some(Self::Resumption),
            "zerortt" => Some(Self::ZeroRtt),
            "datagram" => Some(Self::Datagram),
            "greasequicbit" => Some(Self::GreaseQuicBit),
            "resetstreamat" => Some(Self::ResetStreamAt),
            _ => None,
        }
    }
}

/// The environment of one run.
#[derive(Debug)]
pub struct Environment {
    /// `TESTCASE`.
    pub test_case: String,
    /// `REQUESTS`, a client's URLs to fetch.
    pub requests: Vec<Url>,
    /// `SSLKEYLOGFILE`, where to write the key log.
    pub key_log: Option<PathBuf>,
    /// `QLOGDIR`, where each connection writes its qlog.
    pub qlog_dir: Option<PathBuf>,
}

/// The environment cannot be read.
#[derive(Debug, Snafu)]
pub enum EnvironmentError {
    /// `REQUESTS` has a URL the client cannot fetch.
    #[snafu(display("REQUESTS has a URL the client cannot fetch"))]
    Requests {
        /// Which URL.
        source: UrlError,
    },
}

fn path(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

impl Environment {
    /// Reads the environment of the process.
    ///
    /// # Errors
    ///
    /// [`EnvironmentError`].
    pub fn read() -> Result<Self, EnvironmentError> {
        let requests = env::var("REQUESTS").unwrap_or_default();
        Ok(Self {
            test_case: env::var("TESTCASE").unwrap_or_default(),
            requests: requests
                .split_whitespace()
                .map(Url::parse)
                .collect::<Result<_, _>>()
                .context(RequestsSnafu)?,
            key_log: path("SSLKEYLOGFILE"),
            qlog_dir: path("QLOGDIR"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_v2_requests_compatible_negotiation() {
        assert_eq!(ClientTestCase::from_name("v2"), Some(ClientTestCase::V2));
        assert_eq!(ServerTestCase::from_name("v2"), Some(ServerTestCase::V2));
        for name in ["handshake", "transfer"] {
            assert_eq!(
                ClientTestCase::from_name(name),
                Some(ClientTestCase::OneConnection)
            );
            assert_eq!(ServerTestCase::from_name(name), Some(ServerTestCase::Serve));
        }
        for name in ["http3", "versionnegotiation", "goodput", "crosstraffic"] {
            assert_eq!(ClientTestCase::from_name(name), None);
            assert_eq!(ServerTestCase::from_name(name), None);
        }
    }

    #[test]
    fn unknown_test_cases_are_not_supported() {
        assert_eq!(ServerTestCase::from_name("x7Kq2"), None);
        assert_eq!(ClientTestCase::from_name(""), None);
        assert_eq!(
            ServerTestCase::from_name("transfer"),
            Some(ServerTestCase::Serve)
        );
        assert_eq!(
            ClientTestCase::from_name("multiconnect"),
            Some(ClientTestCase::ConnectionPerRequest)
        );
        assert_eq!(
            ClientTestCase::from_name("retry"),
            Some(ClientTestCase::OneConnection)
        );
        assert_eq!(
            ServerTestCase::from_name("resumption"),
            Some(ServerTestCase::Serve)
        );
        assert_eq!(
            ClientTestCase::from_name("resumption"),
            Some(ClientTestCase::Resumption)
        );
        assert_eq!(
            ClientTestCase::from_name("keyupdate"),
            Some(ClientTestCase::KeyUpdate)
        );
        assert_eq!(
            ServerTestCase::from_name("zerortt"),
            Some(ServerTestCase::ZeroRtt)
        );
        assert_eq!(
            ClientTestCase::from_name("zerortt"),
            Some(ClientTestCase::ZeroRtt)
        );
        assert_eq!(
            ServerTestCase::from_name("connectionmigration"),
            Some(ServerTestCase::ConnectionMigration)
        );
    }

    /// The extensions' test cases are always supported.
    #[test]
    fn the_extensions_test_cases_are_supported() {
        assert_eq!(
            ClientTestCase::from_name("greasequicbit"),
            Some(ClientTestCase::GreaseQuicBit)
        );
        assert_eq!(
            ServerTestCase::from_name("greasequicbit"),
            Some(ServerTestCase::GreaseQuicBit)
        );
        assert_eq!(
            ServerTestCase::from_name("resetstreamat"),
            Some(ServerTestCase::ResetStreamAt)
        );
        assert_eq!(
            ServerTestCase::from_name("datagram"),
            Some(ServerTestCase::Datagram)
        );
        assert_eq!(
            ClientTestCase::from_name("datagram"),
            Some(ClientTestCase::Datagram)
        );
        assert_eq!(
            ClientTestCase::from_name("resetstreamat"),
            Some(ClientTestCase::ResetStreamAt)
        );
    }
}
