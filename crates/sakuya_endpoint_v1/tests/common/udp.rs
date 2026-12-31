//! Shared UDP loopback primitives used across `sakuya_endpoint_v1` integration tests.

use core::{fmt, future::Future, net::Ipv4Addr, num::NonZeroUsize, time::Duration};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use nitori_clock_tokio::TokioClock;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_hetero::sum::Sum;
use sakuya_connection::v1;
use sakuya_datagram_routing_v1::route::recognizer::ConnectionIdGenerator;
use sakuya_endpoint_v1::{
    address_token::{AddressTokenKey, AddressTokenLifetimes, AeadAddressTokens},
    issuer::generator::{ConnectionIdLimits, DeduplicatingConnectionIdGenerator},
};
use sakuya_recovery_v1::loss::LossThresholds;
use sakuya_udp_tokio::{UdpBinding, UdpBindingConfig, UdpBindingRequest, UdpLink, UdpLinkDriver};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::connection_id::{NonEmptyCid, StatelessResetToken};

pub const DEADLINE: Duration = Duration::from_secs(5);

pub type Links = Sum![UdpLink<TokioClock>];
pub type UdpSynchronization = sakuya_sync_std::endpoint::LockingEndpointSynchronization;

#[derive(Clone)]
pub struct CountingConnectionIds(pub Arc<AtomicU64>);

pub type TestConnectionIds = DeduplicatingConnectionIdGenerator<CountingConnectionIds>;

pub fn counted_ids(counter: Arc<AtomicU64>) -> TestConnectionIds {
    DeduplicatingConnectionIdGenerator::new(
        CountingConnectionIds(counter),
        ConnectionIdLimits {
            total: NonZeroUsize::new(1024).unwrap(),
            attempts: NonZeroUsize::MIN,
        },
    )
}

impl ConnectionIdGenerator for CountingConnectionIds {
    type Config = Self;

    fn new(config: &Self) -> Self {
        config.clone()
    }

    fn generate(&mut self) -> (NonEmptyCid, StatelessResetToken) {
        let n = self.0.fetch_add(1, Ordering::Relaxed);
        let cid = NonEmptyCid::try_from(&n.to_be_bytes()[..]).expect("eight bytes");
        let mut token = [0; 16];
        token[..8].copy_from_slice(&n.to_be_bytes());
        (cid, StatelessResetToken::new(token))
    }

    fn stateless_reset_token(_: &Self, _: &NonEmptyCid) -> Option<StatelessResetToken> {
        None
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct AppClose(pub u32);

impl fmt::Display for AppClose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "application closed with {}", self.0)
    }
}

impl std::error::Error for AppClose {}

impl v1::close::ApplicationClose for AppClose {
    fn code(&self) -> sakuya_wire_v1::application_error::ApplicationErrorCode {
        sakuya_wire_v1::application_error::ApplicationErrorCode::new(VarInt::from_u32(self.0))
    }
}

pub fn thresholds() -> LossThresholds {
    LossThresholds::recommended(Duration::from_millis(1)).unwrap()
}

pub fn aead_tokens() -> AeadAddressTokens<AwsLcBackend> {
    AeadAddressTokens::new(
        AwsLcBackend,
        AddressTokenKey::generate(&AwsLcBackend).unwrap(),
        AddressTokenLifetimes::default(),
        Default::default(),
    )
    .unwrap()
}

pub fn run(test: impl Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime builds");
    tokio::task::LocalSet::new().block_on(&runtime, test);
}

pub async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .unwrap_or_else(|_| panic!("{what} timed out after {DEADLINE:?}"))
}

pub fn bind() -> UdpBinding<TokioClock> {
    UdpLinkDriver::new(TokioClock)
        .expect("the interfaces are read")
        .bind(
            &UdpBindingRequest::address(Ipv4Addr::LOCALHOST.into(), 0),
            UdpBindingConfig::server(),
        )
        .expect("loopback socket binds")
}
