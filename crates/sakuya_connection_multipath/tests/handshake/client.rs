//! Client driver for the in-memory multipath handshake.

use std::{
    cell::{Cell, RefCell},
    time::Duration,
};

use bytes::Bytes;
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::send_strategy::LinkPathRoleKind;
use sakuya_connection::v1::path_availability::{
    NoViablePathContext, NoViablePathDecision, NoViablePathPolicy, PathLossReason,
    RemainingLinkPath,
};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::{ConnectionComposition, ConnectionDriver},
    v1::{
        self, amplification::AddressValidation, first_flight::FirstFlight,
        handshake_done::ClientOnlyStart, retry::ContinueOnRetry,
    },
};
use sakuya_connection_multipath::{
    MultipathChoices, MultipathConnectionArgs,
    paths::unanswered_abandon::{
        UnansweredPathAbandonContext, UnansweredPathAbandonDecision, UnansweredPathAbandonPolicy,
    },
};
use sakuya_wire::parts::list;
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::transport_error::TransportErrorCode;

use crate::{
    common::{self, TestClock, TestLink, TestLinkId, TestReceiver},
    fixtures::{CLIENT_CID, ClientConfiguration, Routing, args, client_capacities, first_local},
};

choices!(
    pub ClientChoices,
    v1::Client<ClientConfiguration, common::TestTokenSink, ContinueOnRetry>,
    common::events::RecordingEvents,
    no_viable_path = ScriptedNoViablePath
);
impl MultipathChoices for ClientChoices {
    type UnansweredPathAbandonPolicy<
        I: Ord
            + Copy
            + core::ops::Add<Duration, Output = I>
            + core::ops::Sub<Output = Duration>
            + core::fmt::Debug
            + 'static,
    > = ScriptedUnansweredAbandon;
}

pub(super) struct Mine;

impl ConnectionComposition for Mine {
    type Choices = ClientChoices;
    type Protocol = crate::Parts;
    type Driver = Self;

    fn connection(
        clock: <ClientChoices as ConnectionChoices>::Clock,
        connection: sakuya_connection::start::ConnectionArgsOf<ClientChoices, crate::Parts>,
        path: sakuya_connection::share::PathKey<crate::Parts>,
        link: <ClientChoices as ConnectionChoices>::Link,
    ) -> sakuya_connection::v1::handshake::Started<Self> {
        use nitori_driver::nitori_hetero::list::Append as _;
        let (starts, args) = <crate::Parts as sakuya_connection::start::PartStarts<
            ClientChoices,
            crate::Parts,
        >>::split_inputs(connection);
        ConnectionDriver::<Self>::start(clock, starts, args.append(()), path, link)
    }

    fn drop_driver(driver: core::mem::ManuallyDrop<nitori_driver::driver::Driver<Self::Driver>>) {
        drop(core::mem::ManuallyDrop::into_inner(driver));
    }
}

sakuya_connection::stream_access!(impl for Mine);

macro_rules! with_multipath {
    ([ext { $($fields:tt)* } [$($part:tt)+] [$($writer:tt)+] [[$($retained:tt)+]]]) => {
        $($fields)*

        #[allow(
            clippy::type_complexity,
            clippy::too_many_arguments,
            reason = "the composition generates the concrete loan and call types"
        )]
        mod host_calls {
            use super::{ClientChoices as Choices, Mine as Q, TestClock, TestLinkId};
            use crate::Parts as Protocol;
            use sakuya_connection::{kind, v1::driver_declarations::*};

            $($fields)*

            sakuya_connection::__v1_native_calls! {
                for [Q, Choices, Protocol, TestClock, TestLinkId];
                side client [ClientOnlyState<crate::common::TestTokenSink, sakuya_connection::v1::retry::ContinueOnRetry>];
                extensions before []; after [[$($part)+] [sakuya_connection_multipath::Part] [$($writer)+]];
                retained [$($retained)+];
                contributions [];
                extra_parts [];
                scoped {
                    conclude_validation [ConcludeValidation] on [kind::LinkPath<Choices, Protocol>]
                        needs [Fire<ValidationOutcomeReached>];
                }
                @host [host]
            }
        }
    };
}
sakuya_connection_multipath::__multipath_part_entry!([with_multipath] []);

pub(super) type ClientDriver = Mine;

/// What the client's policy answers when it loses its last usable path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PathLossAnswer {
    Close,
    CloseSilently,
    /// Wait this long from the loss.
    Wait(Duration),
    /// Answer as the default policy does: wait until the latest instant a
    /// candidate of a path not abandoned gives up at, else close.
    AsDefault,
}

/// A link path that remains, as the client's policy was told of it, with
/// the instant its validation gives up at as the time since the decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RemainingAsked {
    /// The path's key, as it shows in debug output.
    pub(super) path: String,
    pub(super) link: TestLinkId,
    pub(super) role: LinkPathRoleKind,
    pub(super) path_abandoned: bool,
    pub(super) gives_up_after: Option<Duration>,
}

/// What the client's policy was told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PathLossAsked {
    pub(super) reason: PathLossReason,
    /// The path's key, as it shows in debug output.
    pub(super) path: String,
    pub(super) has_link: bool,
    pub(super) has_rtt: bool,
    pub(super) has_pto: bool,
    pub(super) remaining: Vec<RemainingAsked>,
}

thread_local! {
    static ANSWER: Cell<PathLossAnswer> = const { Cell::new(PathLossAnswer::Close) };
    static ASKED: RefCell<Vec<PathLossAsked>> = const { RefCell::new(Vec::new()) };
}

/// Answer `answer` from now on, forgetting what the policy was told.
pub(super) fn answer_path_loss(answer: PathLossAnswer) {
    ANSWER.set(answer);
    ASKED.take();
}

/// What the policy was told since the last call.
pub(super) fn take_path_loss_asked() -> Vec<PathLossAsked> {
    ASKED.take()
}

/// The client's policy for loss of its last usable path, as the test sets
/// it; by default it closes.
#[derive(Debug, Default)]
pub struct ScriptedNoViablePath;

impl<K: core::fmt::Debug> NoViablePathPolicy<K, TestLinkId, Duration> for ScriptedNoViablePath {
    fn on_no_viable_path<'a>(
        &mut self,
        context: NoViablePathContext<
            'a,
            K,
            TestLinkId,
            Duration,
            impl Iterator<Item = RemainingLinkPath<'a, K, TestLinkId, Duration>>,
        >,
    ) -> NoViablePathDecision<Duration> {
        let now = context.now;
        let remaining: Vec<RemainingAsked> = context
            .remaining_link_paths
            .map(|remaining| RemainingAsked {
                path: format!("{:?}", remaining.path),
                link: remaining.link.clone(),
                role: remaining.role,
                path_abandoned: remaining.path_abandoned,
                gives_up_after: remaining.validation_gives_up_at.map(|at| at - now),
            })
            .collect();
        let latest_candidate = remaining
            .iter()
            .filter(|remaining| {
                remaining.role == LinkPathRoleKind::Candidate && !remaining.path_abandoned
            })
            .filter_map(|candidate| candidate.gives_up_after)
            .max();
        ASKED.with_borrow_mut(|asked| {
            asked.push(PathLossAsked {
                reason: context.reason,
                path: format!("{:?}", context.path),
                has_link: context.link.is_some(),
                has_rtt: context.rtt.is_some(),
                has_pto: context.pto.is_some(),
                remaining,
            });
        });
        match ANSWER.get() {
            PathLossAnswer::Close => NoViablePathDecision::Close,
            PathLossAnswer::CloseSilently => NoViablePathDecision::CloseSilently,
            PathLossAnswer::Wait(by) => NoViablePathDecision::WaitUntil(now + by),
            PathLossAnswer::AsDefault => latest_candidate
                .map_or(NoViablePathDecision::Close, |after| {
                    NoViablePathDecision::WaitUntil(now + after)
                }),
        }
    }
}

/// What the client's policy answers when the server does not answer its
/// PATH_ABANDON.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UnansweredAnswer {
    Retain,
    /// Close at the instant of the question, before the earliest close.
    CloseNow,
    /// Close this long after the earliest close.
    CloseAfterEarliest(Duration),
}

/// What the client's policy for unanswered abandonments was told, with the
/// instants as times since the decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct UnansweredAsked {
    pub(super) path: PathId,
    pub(super) error_code: TransportErrorCode,
    /// How long after the decision the earliest close is.
    pub(super) earliest_after: Duration,
}

thread_local! {
    static UNANSWERED: Cell<UnansweredAnswer> = const { Cell::new(UnansweredAnswer::Retain) };
    static UNANSWERED_ASKED: RefCell<Vec<UnansweredAsked>> = const { RefCell::new(Vec::new()) };
}

/// Answer `answer` from now on, forgetting what the policy was told.
pub(super) fn answer_unanswered_abandon(answer: UnansweredAnswer) {
    UNANSWERED.set(answer);
    UNANSWERED_ASKED.take();
}

/// What the policy was told since the last call.
pub(super) fn take_unanswered_asked() -> Vec<UnansweredAsked> {
    UNANSWERED_ASKED.take()
}

/// The client's policy for PATH_ABANDON frames the server does not answer,
/// as the test sets it; by default it keeps the path.
#[derive(Debug, Default)]
pub struct ScriptedUnansweredAbandon;

impl<I> UnansweredPathAbandonPolicy<I> for ScriptedUnansweredAbandon
where
    I: Ord + Copy + core::ops::Add<Duration, Output = I> + core::ops::Sub<Output = Duration>,
{
    fn on_unanswered_path_abandon(
        &mut self,
        context: UnansweredPathAbandonContext<I>,
    ) -> UnansweredPathAbandonDecision<I> {
        UNANSWERED_ASKED.with_borrow_mut(|asked| {
            asked.push(UnansweredAsked {
                path: context.path,
                error_code: context.error_code,
                earliest_after: context.earliest_close - context.now,
            });
        });
        match UNANSWERED.get() {
            UnansweredAnswer::Retain => UnansweredPathAbandonDecision::Retain,
            UnansweredAnswer::CloseNow => UnansweredPathAbandonDecision::CloseAt(context.now),
            UnansweredAnswer::CloseAfterEarliest(by) => {
                UnansweredPathAbandonDecision::CloseAt(context.earliest_close + by)
            }
        }
    }
}

pub(super) fn start(
    multipath: MultipathConnectionArgs,
    link: TestLink,
    receiver: TestReceiver,
    routing: &Routing,
) -> sakuya_connection::v1::handshake::Started<ClientDriver> {
    <Mine as ConnectionComposition>::connection(
        TestClock,
        list![
            args(
                ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
                AddressValidation::Validated,
                client_capacities(),
                FirstFlight::Datagrams(Vec::new()),
                receiver,
                routing,
                first_local(&CLIENT_CID, 0xc1),
            ),
            multipath,
        ],
        PathId::ZERO,
        link,
    )
}
