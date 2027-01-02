//! The kinds of node of a connection as the nitori driver runs it, and
//! the requests each handles: the connection's, a logical path's and a
//! link path's.
//!
//! One part, `Base`, keeps a log component on every kind of node, which
//! notes the node's build and end with the reason. Requests go through
//! the driver's request boxes. The test part adds one field to a logical
//! path's key so that a connection can have more than one logical path.
#![feature(impl_trait_in_assoc_type)]

use core::{fmt::Debug, marker::PhantomData, pin::Pin, task::Poll};
use std::{
    cell::RefCell,
    future::Pending,
    rc::Rc,
    task::{Context, Waker},
    time::Duration,
};

use nitori_clock::MonotonicClock;
use nitori_driver::{
    component::{ArgsOf, Build, Component, EndCause, Part, PartList},
    composition,
    driver::{Driver, OperateError},
    export_needs,
    id::Numbered,
    need::{EachChild, Mut, OwnKey, Pos, Ref, Requests, SequentialNeeds, Under, View},
    part,
    react::NodeEnding,
    request::NodeRequest,
    structure::{KeyAddress, NodeKind},
};
use nitori_hetero::{List, list, list_pat};
#[nitori_driver::reexport_declarations(HandleRequest)]
use sakuya_connection::kind::LogicalPath;
#[nitori_driver::reexport_declarations(Reaction)]
use sakuya_connection::kind::ReleaseLinkEntry;
use sakuya_connection::v1::component_events::ProbePingsChanged;
use sakuya_connection::{
    clock::{ConnectionChoices, LinkIdOf},
    connection_id::Rfc9000ConnectionIdFrames,
    kind::{
        self, ConnectionPriority, ConnectionRequest, LinkEntry, LinkPathRequest, LinkPathStart,
        LogicalPathRequest, RecoveryBuildStart, RecoveryStart,
    },
    protocol::{Empty, Protocol, ProtocolStep},
    role::LinkPathInitialRole,
    share::{LogicalPathSpec, PathKey, SoleLogicalPath},
    start::PartStart,
    v1::{
        keys::{OneRttProtection, OneRttProtectionSpec, SingleSpaceOneRtt},
        send::Rfc9000ApplicationAck,
    },
};
#[nitori_driver::reexport_declarations(Build, Component)]
use sakuya_connection::{
    kind::{LogicalPathAdmissions, PathEntryKey},
    role::ActiveLinkPath,
    v1::{
        driver_declarations::{DatagramAcceptance, PendingProbePings},
        ecn::LinkPathEcnState,
        link::LinkClone,
        recovery::LinkPathCongestionState,
    },
};
use sakuya_link::{BindingId, Link, LinkId, OutgoingDatagram, ReceivedDatagram, SendAcceptance};
use sakuya_stream_sets::resets::Rfc9000StreamResets;

#[path = "kind/path_validation.rs"]
mod path_validation;

#[path = "kind/phases.rs"]
mod phases;

#[path = "kind/request_delivery.rs"]
mod request_delivery;

#[path = "kind/reservations.rs"]
mod reservations;

// ---------------------------------------------------------------- the choices

/// A clock that stays where it is: the structure reads no time.
#[derive(Clone, Default)]
pub struct Clock;
impl MonotonicClock for Clock {
    type Instant = Duration;
    type Sleep = Pending<()>;
    fn now(&self) -> Duration {
        Duration::ZERO
    }
    fn checked_add(&self, at: Duration, by: Duration) -> Option<Duration> {
        at.checked_add(by)
    }
    fn sleep_until(&self, _: Duration) -> Pending<()> {
        core::future::pending()
    }
    fn timer_granularity(&self) -> Duration {
        Duration::ZERO
    }
}

/// A link that carries nothing. The tag tells one clone from another, and
/// the guard, shared by the clones of one value, shows how many are alive.
#[derive(Clone)]
pub struct TestLink {
    id: LinkId<(), ()>,
    tag: u32,
    #[expect(dead_code, reason = "kept alive, to be counted")]
    guard: Rc<()>,
}
impl Link for TestLink {
    type Local = ();
    type Peer = ();
    type LentPayload<'a> = Box<[u8]>;
    type Instant = Duration;
    type RecvError = ();
    type Recv<'a> = Pending<Result<ReceivedDatagram<Box<[u8]>, Self>, ()>>;
    type Ended = Pending<()>;
    type MaxDatagramSizeError = ();
    type SendError = ();
    type Send<'a> = Pending<Result<SendAcceptance<Duration>, ()>>;
    type MaxDatagramSizeChanged = Pending<()>;
    fn id(&self) -> &LinkId<(), ()> {
        &self.id
    }
    fn may_mark_ecn(&self) -> bool {
        false
    }
    fn max_datagram_size(&self) -> Result<usize, ()> {
        Ok(1200 + self.tag as usize)
    }
    fn recv(&self) -> Self::Recv<'_> {
        core::future::pending()
    }
    fn ended(&self) -> Self::Ended {
        core::future::pending()
    }
    fn send<'a>(&self, _: &'a [OutgoingDatagram<'a>]) -> Self::Send<'a> {
        core::future::pending()
    }
    fn max_datagram_size_changed(&self) -> Self::MaxDatagramSizeChanged {
        core::future::pending()
    }
}

/// Connection choices for tracing component lifetimes.
pub struct Choices;
impl ConnectionChoices for Choices {
    type Clock = Clock;
    type Link = TestLink;
}

/// The parts' list, and the kinds of node it makes.
type Parts = sakuya_wire::parts::List![Base];
type Conn = kind::Connection<Choices, Parts>;
type Entry = kind::LinkEntry<Choices, Parts>;
type Path = kind::LogicalPath<Choices, Parts>;
type LinkPath = kind::LinkPath<Choices, Parts>;
type Established = kind::Established<Choices, Parts>;
type Recovery = kind::Recovery<Choices, Parts>;
type PathValidationNode = kind::PathValidation<Choices, Parts>;

type Key = PathKey<Parts>;
type Id = LinkIdOf<Choices>;
type Start = LinkPathStart<TestLink>;

/// The key of the logical path numbered `n`.
fn key(n: u32) -> Key {
    list![n]
}

/// A new link identity.
fn link_id() -> Id {
    LinkId::new::<TestLink>((), (), &BindingId::new())
}

fn start_with_role(id: &Id, tag: u32, role: LinkPathInitialRole) -> (Start, Rc<()>) {
    let guard = Rc::new(());
    let link = TestLink {
        id: id.clone(),
        tag,
        guard: guard.clone(),
    };
    let start = LinkPathStart {
        link,
        role,
        peer_switched_local_id: false,
        amplification_prepayment: 0,
        validation: None,
        peer_address_may_change: false,
    };
    (start, guard)
}

/// The start of a link path over `id`, with a link tagged `tag` and the
/// handle on its guard.
fn start(id: &Id, tag: u32) -> (Start, Rc<()>) {
    start_with_role(id, tag, LinkPathInitialRole::Active)
}

fn start_candidate(id: &Id, tag: u32) -> (Start, Rc<()>) {
    start_with_role(
        id,
        tag,
        LinkPathInitialRole::Candidate {
            activate_on_validation: false,
        },
    )
}

// ---------------------------------------------------------------- requests

thread_local! {
    static LOG: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}
fn put(what: impl Into<String>) {
    LOG.with(|l| l.borrow_mut().push(what.into()));
}
fn log() -> Vec<String> {
    LOG.with(|l| core::mem::take(&mut *l.borrow_mut()))
}

enum Sent {
    Connection(NodeRequest<Conn, Conn>),
    LogicalPath(NodeRequest<Conn, Path>),
    LinkPath(NodeRequest<Conn, LinkPath>),
}

/// Submit the batch in one lending. The driver handles it and the requests
/// its reactions add before returning.
fn ask(d: &mut Driver<Q>, requests: impl IntoIterator<Item = Sent>) {
    let out = d.run_scoped::<Conn, SubmitRequests, _>(
        &KeyAddress::here(),
        |list_pat![connection, paths, links]| {
            for request in requests {
                match request {
                    Sent::Connection(request) => connection.push(request),
                    Sent::LogicalPath(request) => paths.push(request),
                    Sent::LinkPath(request) => links.push(request),
                }
            }
        },
    );
    assert_eq!(out, Ok(Some(())), "the requests are submitted at the root");
}

fn to_conn(r: <Conn as NodeKind>::Request) -> Sent {
    Sent::Connection(NodeRequest::new(KeyAddress::here(), r))
}
fn to_path(k: u32, r: LogicalPathRequest<Id>) -> Sent {
    Sent::LogicalPath(NodeRequest::new(Path::at(key(k)), r))
}
fn link_path_at(k: u32, link: &Id) -> KeyAddress<Conn, LinkPath> {
    Path::below(key(k), KeyAddress::child::<LinkPath, _>(link.clone()))
}
fn to_link(k: u32, link: &Id, r: LinkPathRequest) -> Sent {
    Sent::LinkPath(NodeRequest::new(link_path_at(k, link), r))
}
fn add_path(k: u32) -> Sent {
    to_conn(ConnectionRequest::AddLogicalPath(key(k)))
}
fn add_link_path(k: u32, link: &Id, start: Start) -> Sent {
    to_conn(ConnectionRequest::AddLinkPath {
        path: key(k),
        link: link.clone(),
        start,
    })
}
fn end_link_path(k: u32, link: &Id) -> Sent {
    to_path(k, LogicalPathRequest::EndLinkPath(link.clone()))
}
fn add_recovery(k: u32, link: &Id) -> Sent {
    to_link(
        k,
        link,
        LinkPathRequest::AddRecovery(RecoveryStart::default()),
    )
}
fn end_recovery(k: u32, link: &Id) -> Sent {
    to_link(k, link, LinkPathRequest::EndRecovery)
}
fn move_recovery(k: u32, from: &Id, to: &Id) -> Sent {
    to_path(
        k,
        LogicalPathRequest::MoveRecovery {
            from: from.clone(),
            to: to.clone(),
        },
    )
}

// ---------------------------------------------------------------- components

/// A kind's name in the log.
pub trait Name {
    /// The name recorded for this kind.
    const NAME: &'static str;
}
impl Name for Conn {
    const NAME: &'static str = "Connection";
}
impl Name for Entry {
    const NAME: &'static str = "LinkEntry";
}
impl Name for Path {
    const NAME: &'static str = "LogicalPath";
}
impl Name for LinkPath {
    const NAME: &'static str = "LinkPath";
}
impl Name for Established {
    const NAME: &'static str = "Established";
}
impl Name for Recovery {
    const NAME: &'static str = "Recovery";
}
impl Name for PathValidationNode {
    const NAME: &'static str = "PathValidation";
}

/// Logs its node's build and end, with the reason.
#[derive(Numbered)]
pub struct Logged<K>(PhantomData<fn() -> K>);
#[export_needs]
impl<L: PartList<L>, K: Name + NodeKind<EndReason: Debug>> Build<BasePart, L, K> for Logged<K> {
    fn build<P: Pos>(
        _: &mut K::Start,
        _: &(),
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        put(format!("build {}", K::NAME));
        Self(PhantomData)
    }
}

#[export_needs]
impl<L: PartList<L>, K: Name + NodeKind<EndReason: Debug>> Component<BasePart, L, K> for Logged<K> {
    fn end<P: Pos>(_: View<'_, Self::Needs, P>, cause: EndCause<'_, K::EndReason>) {
        let cause = match cause {
            EndCause::Reason(reason) => format!("{reason:?}"),
            EndCause::Above => "above".into(),
            EndCause::Dropped => "dropped".into(),
        };
        put(format!("end {} {cause}", K::NAME));
    }
}

/// On an entry: notes the tag of the link the entry takes.
#[derive(Numbered)]
pub struct EntryStartNote;
#[export_needs]
impl<L: PartList<L>> Build<BasePart, L, Entry> for EntryStartNote {
    fn build<P: Pos>(
        start: &mut <kind::LinkEntry<Choices, Parts> as NodeKind>::Start,
        _: &(),
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        put(format!("entry link {}", start.link.as_ref().unwrap().tag));
        Self
    }
}

#[export_needs]
impl<L: PartList<L>> Component<BasePart, L, Entry> for EntryStartNote {}

/// On a link path: notes the role and the flag of its start.
#[derive(Numbered)]
pub struct PathStartNote;
#[export_needs]
impl<L: PartList<L>> Build<BasePart, L, LinkPath> for PathStartNote {
    fn build<P: Pos>(
        start: &mut kind::LinkPathBuildStartOf<Choices, Parts>,
        _: &(),
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        put(format!(
            "link path starts {:?} {}",
            start.initial.role, start.initial.peer_switched_local_id
        ));
        Self
    }
}

#[export_needs]
impl<L: PartList<L>> Component<BasePart, L, LinkPath> for PathStartNote {}

/// On a recovery layer: notes its starting RTT and the link from its entry.
#[derive(Numbered)]
pub struct RecoveryStartNote;
#[export_needs]
impl<L: PartList<L>> Build<BasePart, L, Recovery> for RecoveryStartNote {
    fn build<P: Pos>(
        start: &mut RecoveryBuildStart<TestLink>,
        _: &(),
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        put(format!(
            "recovery starts {:?} on link {}",
            start.initial_rtt,
            start.link().tag
        ));
        Self
    }
}

#[export_needs]
impl<L: PartList<L>> Component<BasePart, L, Recovery> for RecoveryStartNote {}

/// On a retention: notes the end of its interval and the error code of its start.
#[derive(Numbered)]
pub struct RetentionStartNote;
#[export_needs]
impl<L: PartList<L>> Build<BasePart, L, kind::Retention<Choices, Parts>> for RetentionStartNote {
    fn build<P: Pos>(
        start: &mut kind::RetentionStart<Duration>,
        _: &(),
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        put(format!(
            "retention starts {:?} {:?}",
            start.until, start.error
        ));
        Self
    }
}

#[export_needs]
impl<L: PartList<L>> Component<BasePart, L, kind::Retention<Choices, Parts>>
    for RetentionStartNote
{
}

// ---------------------------------------------------------------- the part

/// The protocol part that installs the logging components.
#[derive(Numbered)]
pub struct Base;
impl PartStart<Choices, Parts> for Base {}
/// The driver declarations for the base part.
pub struct BasePart;
impl Numbered for BasePart {
    type Number = <Base as Numbered>::Number;
}

part! {
    impl<L> Part<L> for BasePart {
        type Args = ();
        components [
            kind::Connection<Choices, Parts>: [Logged<Conn>, DatagramAcceptance],
            kind::Open<Choices, Parts>: [LogicalPathAdmissions<Parts>],
            LinkEntry<Choices, Parts>: [Logged<Entry>, EntryStartNote, LinkClone<<Choices as ConnectionChoices>::Link>],
            kind::PathEntry<Choices, Parts>: [PathEntryKey<Parts>],
            kind::SendSide<Choices, Parts>: [ActiveLinkPath<LinkIdOf<Choices>>],
            LogicalPath<Choices, Parts>: [Logged<Path>],
            kind::Retention<Choices, Parts>: [RetentionStartNote],
            kind::LinkPath<Choices, Parts>: [
                Logged<LinkPath>, PathStartNote, PendingProbePings,
            ],
            Established: [Logged<Established>],
            Recovery: [
                Logged<Recovery>, RecoveryStartNote, LinkPathCongestionState<Duration>,
                LinkPathEcnState<Duration>,
            ],
            PathValidationNode: [Logged<PathValidationNode>],
        ];
        reactions [
            kind::Connection<Choices, Parts>: [
                NodeEnding<kind::LinkPath<Choices, Parts>> => ReleaseLinkEntry<Choices, Parts>,
            ]
        ];
    }
}
/// The key of a logical path is one number.
pub struct NumberedLogicalPath;

/// Model an expired reservation with the last key.
#[derive(Default)]
pub struct NumberedAdmissions;

impl sakuya_connection::share::PathAdmission<List![u32]> for NumberedAdmissions {
    fn admit(&mut self, key: &List![u32]) -> bool {
        let list_pat![number] = key;
        *number != u32::MAX
    }
}

impl LogicalPathSpec for NumberedLogicalPath {
    type Admission = NumberedAdmissions;
    type Key = List![u32];
    type LinkPathIdentifier<Id: Clone + Eq + Debug + 'static> = (Self::Key, Id);

    fn initial_key() -> Self::Key {
        list![0]
    }

    fn link_path_identifier<Id: Clone + Eq + Debug + 'static>(
        path: &Self::Key,
        link: &Id,
    ) -> Self::LinkPathIdentifier<Id> {
        (*path, link.clone())
    }
}

/// Adapts single-space packet protection to a numbered logical path.
pub struct NumberedOneRttKey<
    B: sakuya_packet_protection_v1::backend::CryptoBackend,
    V: sakuya_packet_protection_v1::version::VersionProtection<B>,
>(SingleSpaceOneRtt<B, V>);

impl<
    B: sakuya_packet_protection_v1::backend::CryptoBackend,
    V: sakuya_packet_protection_v1::version::VersionProtection<B>,
> OneRttProtection<B, V, List![u32]> for NumberedOneRttKey<B, V>
{
    fn derive(
        version: V,
        backend: &B,
        aead: nitori_crypto::AeadAlgorithm,
        secret: &kasen_handshake::schedule::TrafficSecret,
    ) -> Result<Self, sakuya_packet_protection_v1::backend::UnsupportedAlgorithmError> {
        <SingleSpaceOneRtt<B, V> as OneRttProtection<B, V, SoleLogicalPath>>::derive(
            version, backend, aead, secret,
        )
        .map(Self)
    }

    fn version(&self) -> V {
        <SingleSpaceOneRtt<B, V> as OneRttProtection<B, V, SoleLogicalPath>>::version(&self.0)
    }

    fn open<'p>(
        &self,
        _: &List![u32],
        packet_number: sakuya_wire_v1::packet_number::PacketNumber,
        packet: &'p mut [u8],
        header_len: usize,
    ) -> Result<&'p mut [u8], sakuya_packet_protection_v1::packet_key::OpenPacketError> {
        self.0
            .open(&SoleLogicalPath, packet_number, packet, header_len)
    }

    fn seal(
        &self,
        _: &List![u32],
        packet_number: sakuya_wire_v1::packet_number::PacketNumber,
        packet: &mut [u8],
        header_len: usize,
    ) -> Result<(), sakuya_packet_protection_v1::packet_key::SealPacketError> {
        self.0
            .seal(&SoleLogicalPath, packet_number, packet, header_len)
    }
}

/// Selects the key type for numbered paths.
pub struct NumberedOneRttProtectionSpec;

impl<V> OneRttProtectionSpec<List![u32], V> for NumberedOneRttProtectionSpec {
    type Key<B: sakuya_packet_protection_v1::backend::CryptoBackend>
        = NumberedOneRttKey<B, V>
    where
        V: sakuya_packet_protection_v1::version::VersionProtection<B>;
}

/// The test protocol with numbered logical paths.
pub struct BaseProtocol;

impl Protocol for BaseProtocol {
    type Version = sakuya_connection::v1::V1VersionSpec;
    type StreamResets = Rfc9000StreamResets;
    type LogicalPath = NumberedLogicalPath;
    type OneRttProtection = NumberedOneRttProtectionSpec;
    type ApplicationAck = Rfc9000ApplicationAck;
    type ConnectionIdFrames = Rfc9000ConnectionIdFrames;
    type QuicBit = sakuya_connection::protocol::FixedQuicBit;
}

impl ProtocolStep<Empty> for Base {
    type Output = BaseProtocol;
}

struct Q;
composition! {
    impl for Q: kind::Connection<Choices, Parts>, Clock, ConnectionPriority;
    parts [BasePart, nitori_driver_timer::Part<Q>];
    views {
        ConnView for kind::Connection<Choices, Parts>;
        BeforeDrainingView for kind::BeforeDraining<Choices, Parts> under kind::Connection<Choices, Parts>;
        OpenView for kind::Open<Choices, Parts> under kind::BeforeDraining<Choices, Parts>;
        HandshakeView for kind::Handshake<Choices, Parts> under kind::Open<Choices, Parts>;
        EstablishedView for Established under kind::Open<Choices, Parts>;
        EntryView for LinkEntry<Choices, Parts> under kind::Connection<Choices, Parts>
            key LinkIdOf<Choices>;
        PathEntryView for kind::PathEntry<Choices, Parts> under kind::Connection<Choices, Parts> key PathKey<Parts>;
        PathView for LogicalPath<Choices, Parts> under kind::PathEntry<Choices, Parts>;
        LinkPathView for kind::LinkPath<Choices, Parts> under LogicalPath<Choices, Parts>
            key LinkIdOf<Choices>;
        RecoveryView for Recovery under kind::LinkPath<Choices, Parts>;
        PathValidationView for PathValidationNode under kind::LinkPath<Choices, Parts>;
        RetentionView for kind::Retention<Choices, Parts> under LogicalPath<Choices, Parts>;
        SendSideView for kind::SendSide<Choices, Parts> under kind::PathEntry<Choices, Parts>;
        LocalAbandonView for kind::LocalAbandon<Choices, Parts> under kind::PathEntry<Choices, Parts>;
    }
    handlers [
        kind::Connection<Choices, Parts>: kind::Connection<Choices, Parts>,
        LogicalPath<Choices, Parts>: LogicalPath<Choices, Parts>,
        kind::LinkPath<Choices, Parts>: kind::LinkPath<Choices, Parts>,
    ];
    locators {
        [LinkClone<<Choices as ConnectionChoices>::Link>] on [LinkEntry<Choices, Parts>] => |_root, from|
            kind::link_entry_at::<Choices, Parts>(from);
        [PathEntryKey<Parts>] on [kind::PathEntry<Choices, Parts>] => |_root, from| {
            let entry = nitori_driver::driver::child_key_step::<
                kind::Connection<Choices, Parts>, kind::PathEntry<Choices, Parts>, _
            >(from).expect("the borrow origin must be at or below a path entry");
            KeyAddress::child::<kind::PathEntry<Choices, Parts>, _>(*entry.key)
        };
    }
    scoped {
        [SubmitRequests] on [kind::Connection<Choices, Parts>] needs [
            List![
                Requests<NodeRequest<kind::Connection<Choices, Parts>, kind::Connection<Choices, Parts>>>,
                Requests<NodeRequest<kind::Connection<Choices, Parts>, LogicalPath<Choices, Parts>>>,
                Requests<NodeRequest<kind::Connection<Choices, Parts>, kind::LinkPath<Choices, Parts>>>,
            ]
        ];
        [ListEntries] on [kind::Connection<Choices, Parts>]
            needs [EachChild<Logged<Conn>, Logged<Entry>, List![]>];
        [ListPaths] on [kind::Connection<Choices, Parts>]
            needs [EachChild<Logged<Conn>, PathEntryKey<Parts>, List![]>];
        [ListLinkPaths] on [LogicalPath<Choices, Parts>]
            needs [EachChild<Logged<Path>, Logged<LinkPath>, List![]>];
        [CarrierBranches] on [kind::LinkPath<Choices, Parts>] needs [SequentialNeeds<List![
            Under<DatagramAcceptance, Mut<PathEntryKey<Parts>>>,
            List![
                OwnKey<LinkIdOf<Choices>>,
                Under<PathEntryKey<Parts>, Ref<ActiveLinkPath<LinkIdOf<Choices>>>>,
            ],
            List![
                Under<DatagramAcceptance, Mut<Logged<Path>>>,
                Under<DatagramAcceptance, Mut<LinkPathEcnState<Duration>>>,
                Under<DatagramAcceptance, Ref<LinkClone<<Choices as ConnectionChoices>::Link>>>,
            ],
        ]>];
    }
}

fn driver() -> Driver<Q> {
    log();
    let d = kind::driver_with_phases::<Q, _, _>(
        Clock,
        list![()],
        list![(), ()],
        ConnectionPriority::Normal,
    );
    assert_eq!(log(), ["build Connection"], "the connection is the root");
    d
}

// ---------------------------------------------------------------- what the tree holds

/// The links of the connection's entries, in order.
fn entries(d: &mut Driver<Q>) -> Vec<Id> {
    let mut out = d
        .run_scoped::<Conn, ListEntries, _>(&KeyAddress::here(), |entries| {
            entries.keys().cloned().collect::<Vec<_>>()
        })
        .unwrap()
        .unwrap();
    out.sort();
    out
}

/// Whether the connection has its established layer.
fn has_established(d: &mut Driver<Q>) -> bool {
    let at = Established::at();
    d.operate(&at, |EstablishedView { .. }| ())
        .unwrap()
        .is_some()
}

/// The numbers of the connection's logical paths, in order.
fn paths(d: &mut Driver<Q>) -> Vec<u32> {
    let mut out = d
        .run_scoped::<Conn, ListPaths, _>(&KeyAddress::here(), |paths| {
            paths
                .keys()
                .map(|list_pat![number]| *number)
                .collect::<Vec<_>>()
        })
        .unwrap()
        .unwrap();
    out.sort();
    out
}

/// The link paths of the logical path `k` as `(link, has a recovery
/// layer)`, in order of the links.
fn link_paths(d: &mut Driver<Q>, k: u32) -> Vec<(Id, bool)> {
    let at = Path::at(key(k));
    let links = d
        .run_scoped::<Path, ListLinkPaths, _>(&at, |links| {
            links.keys().cloned().collect::<Vec<_>>()
        })
        .unwrap()
        .unwrap_or_default();
    let mut out = links
        .into_iter()
        .map(|id| {
            let at = Path::below(
                key(k),
                KeyAddress::<Path, Path>::below::<LinkPath, _, _>(
                    id.clone(),
                    KeyAddress::child::<Recovery, _>(()),
                ),
            );
            let recovery = d.operate(&at, |RecoveryView { .. }| ()).unwrap().is_some();
            (id, recovery)
        })
        .collect::<Vec<_>>();
    out.sort();
    out
}

/// What the link paths of `k` hold, with the links in the order `order`.
fn recoveries(d: &mut Driver<Q>, k: u32, order: &[&Id]) -> Vec<bool> {
    let held = link_paths(d, k);
    order
        .iter()
        .map(|id| held.iter().find(|(l, _)| l == *id).expect("a link path").1)
        .collect()
}

fn validations(d: &mut Driver<Q>, k: u32, order: &[&Id]) -> Vec<bool> {
    order
        .iter()
        .map(|id| {
            let at = Path::below(
                key(k),
                KeyAddress::<Path, Path>::below::<LinkPath, _, _>(
                    (*id).clone(),
                    KeyAddress::child::<PathValidationNode, _>(()),
                ),
            );
            d.operate(&at, |PathValidationView { .. }| ())
                .unwrap()
                .is_some()
        })
        .collect()
}

// ---------------------------------------------------------------- the tests

#[test]
fn a_logical_path_is_added_and_ended_by_key() {
    let mut d = driver();
    ask(&mut d, [add_path(2), add_path(1)]);
    assert_eq!(
        log(),
        ["build LogicalPath", "build LogicalPath"],
        "each key adds one logical path"
    );
    assert_eq!(
        d.run_scoped::<Conn, ListPaths, _>(&KeyAddress::here(), |paths| {
            paths
                .keys()
                .map(|list_pat![number]| *number)
                .collect::<Vec<_>>()
        }),
        Ok(Some(vec![2, 1])),
        "logical paths are visited in storage order"
    );
    assert_eq!(paths(&mut d), [1, 2]);
    ask(&mut d, [to_conn(ConnectionRequest::EndLogicalPath(key(1)))]);
    assert_eq!(
        log(),
        ["end LogicalPath ()"],
        "ending a logical path ends it, with no reason of its own"
    );
    assert_eq!(paths(&mut d), [2], "only the one under the key ended");
}

#[test]
fn a_retention_starts_with_the_peers_error_code_once_per_logical_path() {
    use sakuya_wire_v1::transport_error::TransportErrorCode;

    let retain = |k: u32, until, error| {
        to_conn(ConnectionRequest::AddRetention {
            path: key(k),
            until,
            error,
        })
    };
    let mut d = driver();
    ask(&mut d, [add_path(1)]);
    log();
    ask(
        &mut d,
        [retain(
            1,
            Some(Duration::from_secs(3)),
            TransportErrorCode::PROTOCOL_VIOLATION,
        )],
    );
    assert_eq!(
        log(),
        [format!(
            "retention starts Some(3s) {:?}",
            TransportErrorCode::PROTOCOL_VIOLATION
        )],
        "the retention starts with the instant and the code of the request"
    );
    // A retained path keeps the code it started with; a path that is gone
    // builds no retention, so no code appears.
    ask(
        &mut d,
        [
            retain(1, None, TransportErrorCode::NO_ERROR),
            retain(2, None, TransportErrorCode::NO_ERROR),
        ],
    );
    assert_eq!(log(), Vec::<String>::new());
}

#[test]
fn an_entry_is_built_with_the_first_link_path_over_its_link_and_takes_the_clone() {
    let mut d = driver();
    let a = link_id();
    let (first, guard) = start(&a, 1);
    ask(&mut d, [add_path(1), add_link_path(1, &a, first)]);
    assert_eq!(
        log(),
        [
            "build LogicalPath",
            // the entry first, from the link path's start: the clone of
            // the first start, tagged 1
            "build LinkEntry",
            "entry link 1",
            "build LinkPath",
            "link path starts Active false",
        ],
        "the entry is built before the link path, from the clone the start carries"
    );
    assert_eq!(
        entries(&mut d),
        std::slice::from_ref(&a),
        "one entry, kept under its link"
    );
    assert_eq!(
        link_paths(&mut d, 1),
        [(a.clone(), false)],
        "the link path is under its logical path, with no recovery layer"
    );
    assert_eq!(
        Rc::strong_count(&guard),
        2,
        "the entry holds the clone out of the start, besides the test's"
    );
}

#[test]
fn a_second_link_path_over_the_same_link_builds_no_entry_and_drops_its_clone() {
    let mut d = driver();
    let a = link_id();
    let (first, first_guard) = start(&a, 1);
    let (second, second_guard) = start(&a, 2);
    ask(
        &mut d,
        [
            add_path(1),
            add_path(2),
            add_link_path(1, &a, first),
            add_link_path(2, &a, second),
        ],
    );
    assert_eq!(
        log(),
        [
            "build LogicalPath",
            "build LogicalPath",
            "build LinkEntry",
            "entry link 1",
            "build LinkPath",
            "link path starts Active false",
            // the second link path finds the entry: no entry, no clone 2
            "build LinkPath",
            "link path starts Active false",
        ],
        "the entry is built once, with the first link path's clone"
    );
    assert_eq!(
        entries(&mut d),
        std::slice::from_ref(&a),
        "one entry for the two link paths"
    );
    assert_eq!(link_paths(&mut d, 1), [(a.clone(), false)]);
    assert_eq!(link_paths(&mut d, 2), [(a.clone(), false)]);
    assert_eq!(
        Rc::strong_count(&second_guard),
        1,
        "the second start's clone went away with the start: only the test's handle is left"
    );

    ask(&mut d, [add_recovery(2, &a)]);
    assert_eq!(
        log(),
        ["build Recovery", "recovery starts None on link 1"],
        "recovery on the second path uses the link held by the first path's entry"
    );
    assert_eq!(Rc::strong_count(&first_guard), 2);
    assert_eq!(Rc::strong_count(&second_guard), 1);
}

#[test]
fn a_link_path_over_a_new_link_of_the_same_logical_path_builds_another_entry() {
    let mut d = driver();
    let (a, b) = (link_id(), link_id());
    let (first, _) = start(&a, 1);
    let (second, _) = start_candidate(&b, 2);
    ask(
        &mut d,
        [
            add_path(1),
            add_link_path(1, &a, first),
            add_link_path(1, &b, second),
        ],
    );
    assert_eq!(
        log(),
        [
            "build LogicalPath",
            "build LinkEntry",
            "entry link 1",
            "build LinkPath",
            "link path starts Active false",
            "build LinkEntry",
            "entry link 2",
            "build LinkPath",
            "link path starts Candidate { activate_on_validation: false } false",
        ],
        "each link has an entry of its own, with the clone of its own first link path"
    );
    let mut both = vec![a, b];
    both.sort();
    assert_eq!(entries(&mut d), both);
}

#[test]
fn the_entry_is_released_after_the_last_link_path_over_it() {
    let mut d = driver();
    let a = link_id();
    let (first, _) = start(&a, 1);
    let (second, _) = start(&a, 2);
    ask(
        &mut d,
        [
            add_path(1),
            add_path(2),
            add_link_path(1, &a, first),
            add_link_path(2, &a, second),
        ],
    );
    log();
    ask(&mut d, [end_link_path(1, &a)]);
    assert_eq!(
        log(),
        ["end LinkPath ()"],
        "a link path that is not the last over its link ends alone"
    );
    assert_eq!(
        entries(&mut d),
        std::slice::from_ref(&a),
        "the entry stays while a link path uses it"
    );
    assert!(link_paths(&mut d, 1).is_empty());
    ask(&mut d, [end_link_path(2, &a)]);
    assert_eq!(
        log(),
        ["end LinkPath ()", "end LinkEntry ()"],
        "the last link path ends first, then its entry is released"
    );
    assert!(
        entries(&mut d).is_empty(),
        "no entry once no link path has the link"
    );
    assert_eq!(
        paths(&mut d),
        [1, 2],
        "ending link paths does not end their logical paths"
    );
}

#[test]
fn a_queued_release_keeps_the_entry_if_a_link_path_is_added_again() {
    let mut d = driver();
    let a = link_id();
    let (first, guard) = start(&a, 1);
    ask(&mut d, [add_path(1), add_link_path(1, &a, first)]);
    log();

    let (replacement, _) = start(&a, 2);
    ask(
        &mut d,
        [end_link_path(1, &a), add_link_path(1, &a, replacement)],
    );

    assert_eq!(entries(&mut d), std::slice::from_ref(&a));
    assert_eq!(link_paths(&mut d, 1), [(a, false)]);
    assert_eq!(Rc::strong_count(&guard), 2, "the original entry stays");
    assert_eq!(
        log(),
        [
            "end LinkPath ()",
            "build LinkPath",
            "link path starts Active false"
        ],
    );
}

#[test]
fn ending_a_logical_path_ends_its_link_paths_and_a_last_entry_after_them() {
    let mut d = driver();
    let (a, b) = (link_id(), link_id());
    let (on_a, _) = start(&a, 1);
    let (on_b, _) = start_candidate(&b, 2);
    ask(
        &mut d,
        [
            add_path(1),
            add_link_path(1, &a, on_a),
            add_link_path(1, &b, on_b),
            add_recovery(1, &a),
        ],
    );
    log();
    ask(&mut d, [to_conn(ConnectionRequest::EndLogicalPath(key(1)))]);
    let ended = log();
    assert_eq!(ended.len(), 6, "the log is {ended:?}");
    // The driver orders the link paths. Each ends before its parent and
    // before the entry it uses.
    let position = |what: &str| {
        ended
            .iter()
            .position(|e| e == what)
            .unwrap_or_else(|| panic!("{what} is in {ended:?}"))
    };
    assert_eq!(ended[0], "end Recovery above", "the bottom goes first");
    assert!(position("end LinkPath above") < position("end LogicalPath ()"));
    assert_eq!(
        ended.iter().filter(|e| *e == "end LinkPath above").count(),
        2,
        "both link paths end because the logical path above them did"
    );
    assert_eq!(
        ended[3..],
        ["end LogicalPath ()", "end LinkEntry ()", "end LinkEntry ()"][..],
        "the logical path ends after its link paths, each entry is released after its last link path"
    );
    assert!(entries(&mut d).is_empty());
    assert!(paths(&mut d).is_empty());
}

#[test]
fn the_established_layer_is_added_and_ended_as_closed() {
    let mut d = driver();
    ask(&mut d, [to_conn(ConnectionRequest::test_add_established())]);
    assert_eq!(log(), ["build Established"]);
    assert!(has_established(&mut d));
    ask(&mut d, [to_conn(ConnectionRequest::test_end_established())]);
    assert_eq!(
        log(),
        ["end Established ConnectionClosed"],
        "the layer ends with the reason that the connection closed"
    );
    assert!(!has_established(&mut d));
    ask(&mut d, [to_conn(ConnectionRequest::test_end_established())]);
    assert!(
        log().is_empty(),
        "ending a layer that is not there ends nothing"
    );
}

#[test]
#[should_panic(expected = "established layer already exists")]
fn adding_an_established_layer_twice_panics() {
    let mut d = driver();
    ask(&mut d, [to_conn(ConnectionRequest::test_add_established())]);
    assert_eq!(log(), ["build Established"]);
    assert!(has_established(&mut d));
    ask(&mut d, [to_conn(ConnectionRequest::test_add_established())]);
}

#[test]
fn the_established_layer_is_rebuilt_ending_the_old_as_rejected() {
    let mut d = driver();
    ask(&mut d, [to_conn(ConnectionRequest::test_add_established())]);
    log();
    ask(
        &mut d,
        [to_conn(ConnectionRequest::test_rebuild_established())],
    );
    assert_eq!(
        log(),
        ["end Established ZeroRttRejected", "build Established"],
        "the old layer ends as rejected, then the new one is built in its place"
    );
    assert!(has_established(&mut d));
}

#[test]
fn a_link_path_adds_and_ends_its_recovery_layer() {
    let mut d = driver();
    let a = link_id();
    let (first, _) = start(&a, 1);
    ask(&mut d, [add_path(1), add_link_path(1, &a, first)]);
    log();
    ask(
        &mut d,
        [to_link(
            1,
            &a,
            LinkPathRequest::AddRecovery(RecoveryStart {
                initial_rtt: Some(Duration::from_millis(30)),
            }),
        )],
    );
    assert_eq!(
        log(),
        ["build Recovery", "recovery starts Some(30ms) on link 1"],
        "the recovery layer is built from the start the request carries"
    );
    assert_eq!(recoveries(&mut d, 1, &[&a]), [true]);
    ask(&mut d, [end_recovery(1, &a)]);
    assert_eq!(
        log(),
        ["end Recovery ()"],
        "the recovery layer ends with no reason of its own"
    );
    assert_eq!(recoveries(&mut d, 1, &[&a]), [false]);
    assert_eq!(
        link_paths(&mut d, 1).len(),
        1,
        "the link path stays after its recovery layer ends"
    );
}

#[test]
fn adding_recovery_to_a_link_path_with_recovery_is_idempotent() {
    let mut d = driver();
    let a = link_id();
    let (first, _) = start(&a, 1);
    ask(&mut d, [add_path(1), add_link_path(1, &a, first)]);
    log();
    ask(&mut d, [add_recovery(1, &a), add_recovery(1, &a)]);
    assert_eq!(log(), ["build Recovery", "recovery starts None on link 1"]);
    assert_eq!(recoveries(&mut d, 1, &[&a]), [true]);
}

#[test]
fn ending_recovery_twice_ends_only_one_layer() {
    let mut d = driver();
    let a = link_id();
    let (first, _) = start(&a, 1);
    ask(
        &mut d,
        [
            add_path(1),
            add_link_path(1, &a, first),
            add_recovery(1, &a),
        ],
    );
    log();
    ask(&mut d, [end_recovery(1, &a), end_recovery(1, &a)]);
    assert_eq!(log(), ["end Recovery ()"]);
}

#[test]
fn a_recovery_layer_moves_between_the_link_paths_of_one_logical_path() {
    let mut d = driver();
    let (a, b) = (link_id(), link_id());
    let (on_a, _) = start(&a, 1);
    let (on_b, _) = start_candidate(&b, 2);
    ask(
        &mut d,
        [
            add_path(1),
            add_link_path(1, &a, on_a),
            add_link_path(1, &b, on_b),
            add_recovery(1, &a),
        ],
    );
    assert_eq!(
        log().last().map(String::as_str),
        Some("recovery starts None on link 1")
    );
    assert_eq!(recoveries(&mut d, 1, &[&a, &b]), [true, false]);
    ask(&mut d, [move_recovery(1, &a, &b)]);
    assert_eq!(
        log(),
        Vec::<String>::new(),
        "the layer moves by value: it is neither ended nor built again"
    );
    assert_eq!(
        recoveries(&mut d, 1, &[&a, &b]),
        [false, true],
        "the layer is under the link path it went to"
    );
}

#[test]
#[should_panic(expected = "recovery move source has no recovery layer")]
fn moving_recovery_again_from_the_same_link_path_panics() {
    let mut d = driver();
    let (a, b) = (link_id(), link_id());
    let (on_a, _) = start(&a, 1);
    let (on_b, _) = start_candidate(&b, 2);
    ask(
        &mut d,
        [
            add_path(1),
            add_link_path(1, &a, on_a),
            add_link_path(1, &b, on_b),
            add_recovery(1, &a),
        ],
    );
    ask(&mut d, [move_recovery(1, &a, &b), move_recovery(1, &a, &b)]);
}

#[test]
#[should_panic(expected = "recovery move destination link path does not exist")]
fn moving_recovery_to_a_link_path_of_another_logical_path_panics() {
    let mut d = driver();
    let (a, b) = (link_id(), link_id());
    let (on_a, _) = start(&a, 1);
    let (on_b, _) = start(&b, 2);
    ask(
        &mut d,
        [
            add_path(1),
            add_path(2),
            add_link_path(1, &a, on_a),
            add_link_path(2, &b, on_b),
            add_recovery(1, &a),
        ],
    );
    ask(&mut d, [move_recovery(1, &a, &b)]);
}

#[test]
#[should_panic(expected = "recovery move destination already has a recovery layer")]
fn moving_recovery_to_a_path_with_its_own_recovery_panics() {
    let mut d = driver();
    let (a, b) = (link_id(), link_id());
    let (on_a, _) = start(&a, 1);
    let (on_b, _) = start_candidate(&b, 2);
    ask(
        &mut d,
        [
            add_path(1),
            add_link_path(1, &a, on_a),
            add_link_path(1, &b, on_b),
            add_recovery(1, &a),
            add_recovery(1, &b),
        ],
    );
    log();
    assert_eq!(recoveries(&mut d, 1, &[&a, &b]), [true, true]);
    ask(&mut d, [move_recovery(1, &a, &b)]);
}

#[test]
#[should_panic(expected = "logical path key is already occupied")]
fn adding_a_logical_path_with_an_occupied_key_panics() {
    let mut d = driver();
    ask(&mut d, [add_path(1), add_path(1)]);
}

#[test]
fn adding_a_link_path_without_its_logical_path_is_ignored() {
    let mut d = driver();
    let a = link_id();
    let (no_path, guard) = start(&a, 1);
    ask(&mut d, [add_link_path(9, &a, no_path)]);
    assert_eq!(Rc::strong_count(&guard), 1, "the refused start is dropped");
    assert!(log().is_empty());
    assert!(entries(&mut d).is_empty());
}

#[test]
fn adding_a_link_path_with_an_occupied_key_is_ignored() {
    let mut d = driver();
    let a = link_id();
    let (first, _) = start(&a, 2);
    ask(&mut d, [add_path(1), add_link_path(1, &a, first)]);
    assert_eq!(paths(&mut d), [1]);
    assert_eq!(entries(&mut d), std::slice::from_ref(&a));
    assert_eq!(link_paths(&mut d, 1), [(a.clone(), false)]);
    log();

    let (again, guard) = start(&a, 3);
    ask(&mut d, [add_link_path(1, &a, again)]);
    assert_eq!(Rc::strong_count(&guard), 1, "the refused start is dropped");
    assert!(log().is_empty());
    assert_eq!(link_paths(&mut d, 1), [(a, false)]);
}

#[test]
fn adding_a_second_active_link_path_is_ignored_without_building_an_entry() {
    let mut d = driver();
    let (a, b) = (link_id(), link_id());
    let (on_a, _) = start(&a, 1);
    let (on_b, guard_b) = start(&b, 2);
    ask(&mut d, [add_path(1), add_link_path(1, &a, on_a)]);
    log();

    ask(&mut d, [add_link_path(1, &b, on_b)]);
    assert_eq!(
        Rc::strong_count(&guard_b),
        1,
        "the refused start is dropped"
    );
    assert!(log().is_empty());
    assert_eq!(entries(&mut d), std::slice::from_ref(&a));
    assert_eq!(link_paths(&mut d, 1), [(a, false)]);
}

#[test]
fn adding_recovery_for_a_missing_link_path_is_ignored() {
    let mut d = driver();
    let (a, b) = (link_id(), link_id());
    let (first, _) = start(&a, 2);
    ask(
        &mut d,
        [
            add_recovery(1, &a),
            add_path(1),
            add_link_path(1, &a, first),
        ],
    );
    assert_eq!(paths(&mut d), [1]);
    assert_eq!(entries(&mut d), std::slice::from_ref(&a));
    assert_eq!(link_paths(&mut d, 1), [(a.clone(), false)]);
    assert_eq!(recoveries(&mut d, 1, &[&a]), [false]);
    log();

    ask(&mut d, [add_recovery(1, &b), add_recovery(9, &a)]);
    assert!(log().is_empty());
    assert_eq!(entries(&mut d), std::slice::from_ref(&a));
    assert_eq!(recoveries(&mut d, 1, &[&a]), [false]);
}

#[test]
fn ending_missing_paths_preserves_the_live_paths_and_entries() {
    let mut d = driver();
    let a = link_id();
    let (first, _) = start(&a, 2);
    ask(&mut d, [add_path(1), add_link_path(1, &a, first)]);
    assert_eq!(
        log(),
        [
            "build LogicalPath",
            "build LinkEntry",
            "entry link 2",
            "build LinkPath",
            "link path starts Active false",
        ],
    );
    ask(
        &mut d,
        [
            end_link_path(1, &link_id()),
            to_conn(ConnectionRequest::EndLogicalPath(key(7))),
        ],
    );
    assert!(log().is_empty());
    assert_eq!(paths(&mut d), [1]);
    assert_eq!(entries(&mut d), std::slice::from_ref(&a));
    assert_eq!(link_paths(&mut d, 1), [(a, false)]);
}

#[test]
fn ending_the_connection_ends_every_node_from_the_bottom_up_and_the_driver() {
    let mut d = driver();
    let a = link_id();
    let (first, _) = start(&a, 1);
    ask(
        &mut d,
        [
            to_conn(ConnectionRequest::test_add_established()),
            add_path(1),
            add_link_path(1, &a, first),
            add_recovery(1, &a),
        ],
    );
    log();
    ask(&mut d, [to_conn(ConnectionRequest::test_end_connection())]);
    assert_eq!(
        Pin::new(&mut d).poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(()),
        "the driver is done"
    );
    let ended = d.operate(&KeyAddress::here(), |ConnView { .. }| ());
    assert_eq!(ended, Err(OperateError::Ended));
    assert_eq!(
        log(),
        [
            "end Established above",
            "end Recovery above",
            "end LinkPath above",
            "end LogicalPath above",
            "end LinkEntry above",
            "end Connection ()",
        ],
        "every node ends from the bottom up, the connection last"
    );
}

#[test]
#[should_panic(expected = "cannot add an established layer after the connection ended")]
fn adding_an_established_layer_after_ending_the_connection_panics() {
    let mut d = driver();
    ask(
        &mut d,
        [
            to_conn(ConnectionRequest::test_end_connection()),
            to_conn(ConnectionRequest::test_add_established()),
        ],
    );
}
