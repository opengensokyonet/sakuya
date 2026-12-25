//! Full 4-part production compositions (Server & Client), policies,
//! unified SUT driver wrapper, close classification, and argument builders.

use core::{
    future::Future,
    num::{NonZeroU64, NonZeroUsize},
    pin::Pin,
    task::{Context, Poll, Waker},
    time::Duration,
};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use bytes::Bytes;
use kasen_handshake::message::MessageLimits;
use nitori_driver::{driver::ViewField, need::Cap, structure::KeyAddress};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::ConnectionDriver,
    kind,
    prelude::*,
    v1::{
        self,
        aead_usage::{AeadUsage, KeyUpdateThreshold},
        amplification::{AddressValidation, AntiAmplificationFactor},
        application_handles::connection::ConnectionHandle,
        close::ApplicationClose,
        common_choices::V1Choices,
        confirmation::HandshakeConfirmation,
        connection_ids::{FirstLocalConnectionId, LocalConnectionIdIssuer},
        crypto::CryptoReceiveCapacities,
        first_flight::FirstFlight,
        input::InitialPathReceiver,
        link::LinkFacts,
        retry::ContinueOnRetry,
        state_choices::StateMakerChoices,
    },
};
use sakuya_connection_datagram::{
    self as datagram, DatagramConnectionArgs, DatagramQueueBounds, owned::OwnedDatagramQueuesConfig,
};
use sakuya_connection_multipath::{
    self as multipath, MultipathConnectionArgs,
    paths::budget::{OnePathAtATime, PathBudget},
};
use sakuya_connection_reset_stream_at::{self as reset_stream_at, ResetStreamAtConnectionArgs};
use sakuya_recovery_v1::{loss::LossThresholds, receive_journals::MaxAckRanges};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_test_support::driving::Shared;
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{List, list};
use sakuya_wire::version::Version;
use sakuya_wire_datagram::MaxDatagramFrameSize;
use sakuya_wire_multipath::{path_id::PathId, transport_parameter::InitialMaxPathId};
use sakuya_wire_reset_stream_at::ResetStreamAt;
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode,
    connection_id::{NonEmptyCid, StatelessResetToken},
    header::V1,
    stream_count::StreamCount,
    transport_parameters::{
        TransportParameters,
        disable_active_migration::DisableActiveMigration,
        integer::{
            ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
            InitialMaxStreamDataBidiRemote, InitialMaxStreamDataUni, InitialMaxStreamsBidi,
            InitialMaxStreamsUni, MaxIdleTimeout,
        },
    },
};

use super::super::{
    crypto::{FixedCrypto, FuzzClientConfig, FuzzServerConfig},
    memory,
};

use super::env::*;

// ---- Policy & error types ----

#[derive(Debug, Default)]
pub struct FuzzNewTokenIssuer(Cell<u32>);

impl<P> v1::address_token::ConnectionNewTokenIssuer<P> for FuzzNewTokenIssuer {
    fn issue(&self, _: &P, _: Version) -> Option<Bytes> {
        let n = self.0.get().wrapping_add(1);
        self.0.set(n);
        let mut buf = [0u8; 8];
        buf[..4].copy_from_slice(b"tok-");
        buf[4..].copy_from_slice(&n.to_be_bytes());
        Some(Bytes::copy_from_slice(&buf))
    }
}

#[derive(Debug, Default)]
pub struct FuzzTokenSink;

impl v1::address_token::AddressTokenSink for FuzzTokenSink {
    fn keep(&self, _token: Bytes, _version: Version) {}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuzzAppClose(pub u32);

impl core::fmt::Display for FuzzAppClose {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "app close {}", self.0)
    }
}

impl core::error::Error for FuzzAppClose {}

impl ApplicationClose for FuzzAppClose {
    fn code(&self) -> ApplicationErrorCode {
        ApplicationErrorCode::new(VarInt::from_u32(self.0))
    }
}

// ---- Full 4-part production compositions (Server & Client) ----

pub struct FuzzHost;

sakuya_connection_defaults::host_choices!(impl for FuzzHost {
    common {
        type ApplicationError = FuzzAppClose;
    }
});

pub struct ServerChoices;
impl ConnectionChoices for ServerChoices {
    type Clock = FuzzClock;
    type Link = FuzzLink;
}
impl V1Choices for ServerChoices {
    type Side = v1::Server<FuzzServerConfig, FuzzNewTokenIssuer>;
    type Host = FuzzHost;
}
impl StateMakerChoices for ServerChoices {
    type Crypto = FixedCrypto;
    type ResetTokenRegistry = FuzzResetTokens;
    type ConnectionIdIssuer = FuzzIssuer;
}
impl v1::MakerChoices for ServerChoices {
    type Receiver = FuzzReceiver;
    type PathDelivery = FuzzPathDelivery;
}

pub struct ClientChoices;
impl ConnectionChoices for ClientChoices {
    type Clock = FuzzClock;
    type Link = FuzzLink;
}
impl V1Choices for ClientChoices {
    type Side = v1::Client<FuzzClientConfig, FuzzTokenSink, ContinueOnRetry>;
    type Host = FuzzHost;
}
impl StateMakerChoices for ClientChoices {
    type Crypto = FixedCrypto;
    type ResetTokenRegistry = FuzzResetTokens;
    type ConnectionIdIssuer = FuzzIssuer;
}
impl v1::MakerChoices for ClientChoices {
    type Receiver = FuzzReceiver;
    type PathDelivery = FuzzPathDelivery;
}

pub type Parts = List![
    v1::Part,
    multipath::Part,
    datagram::Part,
    reset_stream_at::Part
];

pub struct ServerComp;
sakuya_connection::composition!(
    impl for ServerComp: server ServerChoices,
    [v1::Part, multipath::Part, datagram::Part, reset_stream_at::Part]
);

pub struct ClientComp;
sakuya_connection::composition!(
    impl for ClientComp: client ClientChoices,
    [v1::Part, multipath::Part, datagram::Part, reset_stream_at::Part]
);

pub type SharedConn<C> = Rc<RefCell<ConnectionDriver<C>>>;
pub type ServerConnHandle = ConnectionHandle<SharedConn<ServerComp>>;
pub type ClientConnHandle = ConnectionHandle<SharedConn<ClientComp>>;

// ---- Unified SUT wrapper supporting both Server and Client roles ----

pub enum SutDriver {
    Server {
        driver: Shared<SharedConn<ServerComp>>,
        conn: SharedConn<ServerComp>,
        handle: ServerConnHandle,
    },
    Client {
        driver: Shared<SharedConn<ClientComp>>,
        conn: SharedConn<ClientComp>,
        handle: ClientConnHandle,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObservedClose {
    Transport {
        code: sakuya_wire_v1::transport_error::TransportErrorCode,
        frame_type: Option<u64>,
        detail: String,
    },
    Application(u64),
    PeerTransport {
        code: sakuya_wire_v1::transport_error::TransportErrorCode,
        frame_type: Option<u64>,
    },
    PeerApplication(u64),
    IdleTimeout,
    StatelessReset,
    LastPathAbandoned,
    LinkEnded,
    Aborted(String),
}

fn classify_close<C>(reason: &CloseReason<C>) -> ObservedClose
where
    C: core::fmt::Debug,
{
    match reason {
        CloseReason::IdleTimeout => ObservedClose::IdleTimeout,
        CloseReason::StatelessReset => ObservedClose::StatelessReset,
        CloseReason::Peer(close) => match close {
            sakuya_stream_v1::connection::ImmediateClose::Transport(t) => {
                ObservedClose::PeerTransport {
                    code: t.code,
                    frame_type: t.frame_type.map(|v| v.get()),
                }
            }
            sakuya_stream_v1::connection::ImmediateClose::Application(a) => {
                ObservedClose::PeerApplication(a.code.get().get())
            }
        },
        CloseReason::Aborted(a) => ObservedClose::Aborted(format!("{a:?}")),
        CloseReason::VersionNegotiation { .. } => {
            ObservedClose::Aborted("VersionNegotiation".into())
        }
        CloseReason::RetryAbandoned => ObservedClose::Aborted("RetryAbandoned".into()),
        CloseReason::Local(_) => unreachable!("handled by specialized classify_local_close"),
    }
}

fn classify_close_with_local<E, H, A, R>(
    reason: &CloseReason<v1::close::LocalCloseCause<E, H, A, R>>,
) -> ObservedClose
where
    E: v1::close::TransportClose + core::fmt::Debug,
    H: v1::close::TransportClose + core::fmt::Debug,
    A: ApplicationClose + core::fmt::Debug,
    R: core::fmt::Debug,
{
    match reason {
        CloseReason::Local(local) => match &**local {
            v1::close::LocalCloseCause::Connection(e) => ObservedClose::Transport {
                code: e.code(),
                frame_type: e.frame_type().map(|v| v.get()),
                detail: format!("{e:?}"),
            },
            v1::close::LocalCloseCause::Handshake(h) => ObservedClose::Transport {
                code: h.code(),
                frame_type: h.frame_type().map(|v| v.get()),
                detail: format!("{h:?}"),
            },
            v1::close::LocalCloseCause::HandshakeAbandoned => ObservedClose::Transport {
                code: sakuya_wire_v1::transport_error::TransportErrorCode::APPLICATION_ERROR,
                frame_type: None,
                detail: "HandshakeAbandoned".to_owned(),
            },
            v1::close::LocalCloseCause::Application(a) => {
                ObservedClose::Application(a.code().get().get())
            }
            v1::close::LocalCloseCause::LinkEnded(_) => ObservedClose::LinkEnded,
            v1::close::LocalCloseCause::LastPathAbandoned { .. } => {
                ObservedClose::LastPathAbandoned
            }
        },
        other => classify_close(other),
    }
}

impl SutDriver {
    pub fn poll_once(&mut self, waker: &Waker) -> Poll<ObservedClose> {
        let mut cx = Context::from_waker(waker);
        match self {
            Self::Server { driver, .. } => Pin::new(driver)
                .poll(&mut cx)
                .map(|r| classify_close_with_local(&r)),
            Self::Client { driver, .. } => Pin::new(driver)
                .poll(&mut cx)
                .map(|r| classify_close_with_local(&r)),
        }
    }

    /// Why the connection closes, from the start of the closing or draining
    /// period.
    pub fn closing(&self) -> Option<ObservedClose> {
        let mut cx = Context::from_waker(Waker::noop());
        // What describes the reason does not belong to the endpoint.
        let reason = match self {
            Self::Server { handle, .. } => {
                memory::running(|| Pin::new(&mut handle.closed()).poll(&mut cx))
                    .map(|reason| classify_close_with_local(&reason))
            }
            Self::Client { handle, .. } => {
                memory::running(|| Pin::new(&mut handle.closed()).poll(&mut cx))
                    .map(|reason| classify_close_with_local(&reason))
            }
        };
        match reason {
            Poll::Ready(reason) => Some(reason),
            Poll::Pending => None,
        }
    }

    pub fn is_confirmed(&self) -> bool {
        match self {
            Self::Server { conn, .. } => {
                let mut d = conn.borrow_mut();
                d.lend::<kind::Connection<ServerChoices, Parts>, Cap<HandshakeConfirmation>, _>(
                    &KeyAddress::here(),
                    |c| c,
                )
                .ok()
                    == Some(Some(HandshakeConfirmation::Confirmed))
            }
            Self::Client { conn, .. } => {
                let mut d = conn.borrow_mut();
                d.lend::<kind::Connection<ClientChoices, Parts>, Cap<HandshakeConfirmation>, _>(
                    &KeyAddress::here(),
                    |c| c,
                )
                .ok()
                    == Some(Some(HandshakeConfirmation::Confirmed))
            }
        }
    }

    pub fn app_close(&self, code: u32) {
        match self {
            Self::Server { handle, .. } => handle.close(FuzzAppClose(code)),
            Self::Client { handle, .. } => handle.close(FuzzAppClose(code)),
        }
    }

    /// Seeds AEAD decryption failures to `AES_GCM_INTEGRITY_LIMIT - 2` (using
    /// `sakuya_connection/test-util`) so 3 bad-tag packets reach `AEAD_LIMIT_REACHED`.
    pub fn inject_near_aead_limit(&self) {
        const NEAR_LIMIT: u64 = (1u64 << 52) - 2;
        match self {
            Self::Server { conn, .. } => {
                type Root = kind::Connection<ServerChoices, Parts>;
                conn.borrow_mut()
                    .operate(&KeyAddress::<Root, Root>::here(), |view| {
                        *ViewField::<AeadUsage>::into_field(view) =
                            AeadUsage::having_failed(NEAR_LIMIT);
                    })
                    .expect("operate server root")
                    .expect("server root exists");
            }
            Self::Client { conn, .. } => {
                type Root = kind::Connection<ClientChoices, Parts>;
                conn.borrow_mut()
                    .operate(&KeyAddress::<Root, Root>::here(), |view| {
                        *ViewField::<AeadUsage>::into_field(view) =
                            AeadUsage::having_failed(NEAR_LIMIT);
                    })
                    .expect("operate client root")
                    .expect("client root exists");
            }
        }
    }
}

// ---- Connection arguments builder ----

fn make_transport_params(
    cfg: &SessionConfig,
    is_sut: bool,
) -> sakuya_wire_v1::transport_parameters::TransportParameterSlots {
    let mut p = TransportParameters::<Vec<u8>>::new();
    p.set(MaxIdleTimeout::new(VarInt::from_u32(
        cfg.max_idle_timeout_ms,
    )));
    if is_sut {
        p.set(InitialMaxData::new(VarInt::from_u32(cfg.initial_max_data)));
        p.set(InitialMaxStreamDataBidiLocal::new(VarInt::from_u32(
            cfg.initial_max_stream_data,
        )));
        p.set(InitialMaxStreamDataBidiRemote::new(VarInt::from_u32(
            cfg.initial_max_stream_data,
        )));
        p.set(InitialMaxStreamDataUni::new(VarInt::from_u32(
            cfg.initial_max_stream_data,
        )));
        p.set(InitialMaxStreamsBidi::new(
            StreamCount::new(u64::from(cfg.initial_max_streams)).unwrap(),
        ));
        p.set(InitialMaxStreamsUni::new(
            StreamCount::new(u64::from(cfg.initial_max_streams)).unwrap(),
        ));
        p.set(ActiveConnectionIdLimit::new(VarInt::from_u32(cfg.active_cid_limit)).unwrap());
        if cfg.sut_disable_active_migration {
            p.set(DisableActiveMigration);
        }
    } else {
        p.set(InitialMaxData::new(VarInt::from_u32(65_536)));
        p.set(InitialMaxStreamDataBidiLocal::new(VarInt::from_u32(16_384)));
        p.set(InitialMaxStreamDataBidiRemote::new(VarInt::from_u32(
            16_384,
        )));
        p.set(InitialMaxStreamDataUni::new(VarInt::from_u32(16_384)));
        p.set(InitialMaxStreamsBidi::new(StreamCount::new(8).unwrap()));
        p.set(InitialMaxStreamsUni::new(StreamCount::new(8).unwrap()));
        p.set(ActiveConnectionIdLimit::new(VarInt::from_u32(4)).unwrap());
    }
    p.known
}

/// The highest path ID that each endpoint allows at first.
pub const INITIAL_MAX_PATH_ID: u32 = 1;

pub(super) fn make_multipath_args(enabled: bool) -> MultipathConnectionArgs {
    let budget = enabled.then(|| {
        PathBudget::new(
            NonZeroU64::new(3).expect("3 paths"),
            Some(InitialMaxPathId::new(PathId::new(INITIAL_MAX_PATH_ID))),
        )
        .expect("valid budget")
    });
    MultipathConnectionArgs {
        budget,
        policy: OnePathAtATime,
    }
}

/// How many datagrams the endpoint queues each way.
pub const QUEUED_DATAGRAMS: usize = 16;

pub(super) fn make_datagram_args(
    limit: Option<u16>,
) -> DatagramConnectionArgs<OwnedDatagramQueuesConfig> {
    let slot = limit.map(|v| MaxDatagramFrameSize::new(VarInt::from(v)));
    let bounds = DatagramQueueBounds {
        datagrams: NonZeroUsize::new(QUEUED_DATAGRAMS).expect("non-zero"),
        bytes: 8 * 1024,
        ..DatagramQueueBounds::default()
    };
    DatagramConnectionArgs {
        transport_parameters: list![slot],
        queues: OwnedDatagramQueuesConfig {
            receive: bounds,
            send: bounds,
        },
        resumed_parameters_policy: Default::default(),
    }
}

pub(super) fn make_reset_at_args(enabled: bool) -> ResetStreamAtConnectionArgs {
    ResetStreamAtConnectionArgs {
        transport_parameters: list![enabled.then_some(ResetStreamAt)],
        resumed_parameters_policy: Default::default(),
    }
}

pub(super) fn server_capacities() -> CryptoReceiveCapacities {
    CryptoReceiveCapacities::server(MessageLimits::default(), false, 16 * 1024 + 4, 4096)
        .expect("valid server capacities")
}

pub(super) fn client_capacities() -> CryptoReceiveCapacities {
    CryptoReceiveCapacities::client(
        MessageLimits::default(),
        16 * 1024 + 4,
        64 * 1024 + 4,
        16 * 1024 + 4,
    )
    .expect("valid client capacities")
}

macro_rules! define_make_v1_args {
    ($fn_name:ident, $choices:ty) => {
        #[allow(clippy::too_many_arguments)]
        pub(super) fn $fn_name(
            side: <<$choices as V1Choices>::Side as v1::Side>::Start,
            validation: AddressValidation,
            crypto: FixedCrypto,
            crypto_receive: CryptoReceiveCapacities,
            first_flight: FirstFlight<$choices, V1>,
            receiver: FuzzReceiverQueue,
            routing: &FuzzRouting,
            issuer: LocalConnectionIdIssuer<FuzzIssuer>,
            first_cid: Option<NonEmptyCid>,
            first_token_byte: u8,
            cfg: &SessionConfig,
            is_sut: bool,
        ) -> v1::ConnectionArgs<$choices, Parts, V1> {
            let key_update = if is_sut {
                KeyUpdateThreshold {
                    after_packets: cfg.sut_key_update_after.and_then(NonZeroU64::new),
                }
            } else {
                KeyUpdateThreshold::default()
            };
            let first_local_connection_id = match first_cid {
                Some(id) => FirstLocalConnectionId::Issued {
                    id,
                    reset_token: StatelessResetToken::new([first_token_byte; 16]),
                },
                None => FirstLocalConnectionId::ZeroLength,
            };
            v1::ConnectionArgs {
                common: v1::common_args::CommonConnectionArgs {
                    client_dcid: cid8(&CLIENT_DCID),
                    original_destination_connection_id: None,
                    anti_amplification: AntiAmplificationFactor::new(3).expect("3"),
                    transport_parameters: make_transport_params(cfg, is_sut),
                    first_link: LinkFacts { validation },
                    resumed_parameters_policy: v1::parameters::UseConfiguredParameters,
                    stream_set: Default::default(),
                    events: Default::default(),
                },
                state: v1::state_args::StateConnectionArgs {
                    crypto,
                    recovery: Default::default(),
                    loss_thresholds: LossThresholds::recommended(Duration::from_millis(1))
                        .expect("1ms"),
                    max_ack_ranges: MaxAckRanges::DEFAULT,
                    key_update,
                    crypto_receive,
                    connection_id_factory:
                        sakuya_connection::connection_id::sequence_map::SequenceMapDestinationConnectionIdStrategyConfig::new(8),
                    reset_token_registry: routing.reset_tokens.clone(),
                    local_connection_id_issuer: issuer,
                    first_local_connection_id,
                },
                side,
                first_flight,
                initial_receiver: InitialPathReceiver::new(FuzzReceiver::new(receiver)),
                initial_destination_registration: None,
                max_datagrams_per_poll: NonZeroUsize::new(16).expect("16"),
                max_held_inputs: 16,
                max_held_input_bytes: 64 << 10,
                max_datagrams_per_send: NonZeroUsize::new(16).expect("16"),
                immediate_close_policy: v1::close::PassThroughImmediateClosePolicy,
            }
        }
    };
}

define_make_v1_args!(make_client_v1_args, ClientChoices);
define_make_v1_args!(make_server_v1_args, ServerChoices);
