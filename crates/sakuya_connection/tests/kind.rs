//! The kinds of node of a connection as the nitori driver runs it, and
//! the requests each handles: the connection's, a logical path's and a
//! link path's.
//!
//! One part, `Base`, keeps a log component on every kind of node, which
//! notes the node's build and end with the reason, and a call on the
//! connection yields the requests a test scripts, one for each poll. The
//! key of a logical path is a number the part adds, so that a connection
//! has more than one logical path.
#![feature(impl_trait_in_assoc_type, yield_expr)]

use core::{fmt::Debug, future::poll_fn, marker::PhantomData, pin::Pin, task::Poll};
use std::{
    cell::RefCell,
    collections::VecDeque,
    future::Pending,
    rc::Rc,
    task::{Context, Waker},
    time::Duration,
};

use frunk_core::{Coprod, HList, coproduct::Coproduct, hlist::HNil};
use nitori_call::{LentAccess, call};
use nitori_clock::MonotonicClock;
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, ShareCalls},
    composition,
    driver::Driver,
    hooks::{
        ArgsOf, BuildKeyed, BuildView, EndCause, EndReasonOf, HookKeys, HookView, Hooks, Part,
        PartList, StartOf,
    },
    lend::KeyedList,
    request::NodeRequest,
    structure::{KeyAddress, NodeKind, Share, Store},
};
use sakuya_connection::{
    clock::{ConnectionChoices, LinkIdOf},
    kind::{
        self, ConnectionRequest, LinkPathRequest, LinkPathStart, LogicalPathRequest, RecoveryStart,
    },
    role::LinkPathRole,
    share::{LogicalPathKeyShare, PathKey},
};
use sakuya_link::{BindingId, Link, LinkId, OutgoingDatagram, ReceivedDatagram, SendAcceptance};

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
    type Payload = ();
    type Instant = Duration;
    type RecvError = ();
    type Recv<'a> = Pending<Result<ReceivedDatagram<(), Self>, ()>>;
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
        Ok(1200)
    }
    fn recv(&self) -> Self::Recv<'_> {
        core::future::pending()
    }
    fn ended(&self) -> Self::Ended {
        core::future::pending()
    }
    fn send<'a>(&self, _: &'a [OutgoingDatagram]) -> Self::Send<'a> {
        core::future::pending()
    }
    fn max_datagram_size_changed(&self) -> Self::MaxDatagramSizeChanged {
        core::future::pending()
    }
}

pub struct Choices;
impl ConnectionChoices for Choices {
    type Clock = Clock;
    type Link = TestLink;
}

/// The parts' list, and the kinds of node it makes.
type Parts = HList![Base];
type Conn = kind::Connection<Choices, Parts>;
type Entry = kind::LinkEntry<Choices, Parts>;
type Path = kind::LogicalPath<Choices, Parts>;
type LinkPath = kind::LinkPath<Choices, Parts>;
type Established = kind::Established<Choices, Parts>;
type Recovery = kind::Recovery<Choices, Parts>;

type Key = PathKey<Parts>;
type Id = LinkIdOf<Choices>;
type Start = LinkPathStart<TestLink, Duration>;

/// The key of the logical path numbered `n`.
fn key(n: u32) -> Key {
    frunk_core::hlist![n]
}

/// A new link identity.
fn link_id() -> Id {
    LinkId::new::<TestLink>((), (), &BindingId::new())
}

/// The start of a link path over `id`, with a link tagged `tag` and the
/// handle on its guard.
fn start(id: &Id, tag: u32) -> (Start, Rc<()>) {
    let guard = Rc::new(());
    let link = TestLink {
        id: id.clone(),
        tag,
        guard: guard.clone(),
    };
    let start = LinkPathStart {
        link: Some(link),
        role: LinkPathRole::Active,
        peer_switched_local_id: false,
    };
    (start, guard)
}

// ---------------------------------------------------------------- a log and a script

thread_local! {
    static LOG: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    static SCRIPT: RefCell<VecDeque<Sent>> = const { RefCell::new(VecDeque::new()) };
    static SCRIPT_WAKER: RefCell<Option<Waker>> = const { RefCell::new(None) };
}
fn put(what: impl Into<String>) {
    LOG.with(|l| l.borrow_mut().push(what.into()));
}
fn log() -> Vec<String> {
    LOG.with(|l| core::mem::take(&mut *l.borrow_mut()))
}
/// Have the script call yield `requests`, in order.
fn script(requests: impl IntoIterator<Item = Sent>) {
    SCRIPT.with(|s| s.borrow_mut().extend(requests));
    if let Some(w) = SCRIPT_WAKER.with(|w| w.borrow_mut().take()) {
        w.wake();
    }
}
fn reset() {
    log();
    SCRIPT.with(|s| s.borrow_mut().clear());
    SCRIPT_WAKER.with(|w| w.borrow_mut().take());
}
/// Poll the driver until it is ready or a few polls went by: the script
/// call yields one request a poll.
fn run(d: &mut Driver<Q>) -> Poll<()> {
    for _ in 0..32 {
        if Pin::new(&mut *d)
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
        {
            return Poll::Ready(());
        }
    }
    Poll::Pending
}

// ---------------------------------------------------------------- the requests, addressed

/// What the script call yields: requests for three kinds of node.
type Sent = Coprod!(
    NodeRequest<Conn, Conn>,
    NodeRequest<Conn, Path>,
    NodeRequest<Conn, LinkPath>,
);
fn to_conn(r: ConnectionRequest<Key>) -> Sent {
    Coproduct::Inl(NodeRequest::new(KeyAddress::here(), r))
}
fn to_path(k: u32, r: LogicalPathRequest<Id, TestLink, Duration>) -> Sent {
    Coproduct::Inr(Coproduct::Inl(NodeRequest::new(
        KeyAddress::child::<Path, _>(key(k)),
        r,
    )))
}
fn to_link(k: u32, link: &Id, r: LinkPathRequest) -> Sent {
    Coproduct::Inr(Coproduct::Inr(Coproduct::Inl(NodeRequest::new(
        KeyAddress::below::<Path, _, _>(key(k), KeyAddress::child::<LinkPath, _>(link.clone())),
        r,
    ))))
}
fn add_path(k: u32) -> Sent {
    to_conn(ConnectionRequest::AddLogicalPath(key(k)))
}
fn add_link_path(k: u32, link: &Id, start: Start) -> Sent {
    to_path(k, LogicalPathRequest::AddLinkPath(link.clone(), start))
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

/// Logs its node's build and end, with the reason.
pub struct Logged<K>(PhantomData<fn() -> K>);
impl<L: PartList<L> + 'static, K: Name + NodeKind<EndReason: Debug>> Hooks<Base, L, K>
    for Logged<K>
{
    fn build<KP: KeyedList<L, BuildKeyed<Self, Base, L, K>>>(
        _: BuildView<'_, Self, Base, L, K, KP>,
        _: &ArgsOf<L>,
        _: &mut StartOf<K>,
    ) -> Self
    where
        K: NodeKind,
    {
        put(format!("build {}", K::NAME));
        Logged(PhantomData)
    }
    fn end<KP: HookKeys<Self, Base, L, K>>(
        _: HookView<'_, Self, Base, L, K, KP>,
        cause: EndCause<'_, EndReasonOf<K>>,
    ) {
        let cause = match cause {
            EndCause::Reason(r) => format!("{r:?}"),
            EndCause::Above => "above".into(),
            EndCause::Unlinked => "unlinked".into(),
            EndCause::Dropped => "dropped".into(),
        };
        put(format!("end {} {cause}", K::NAME));
    }
}

/// On an entry: keeps the clone of the link it is built with, and notes
/// its tag.
pub struct EntryLink(#[expect(dead_code, reason = "kept to be counted")] TestLink);
impl<L: PartList<L> + 'static> Hooks<Base, L, Entry> for EntryLink {
    fn build<KP: KeyedList<L, BuildKeyed<Self, Base, L, Entry>>>(
        _: BuildView<'_, Self, Base, L, Entry, KP>,
        _: &ArgsOf<L>,
        start: &mut TestLink,
    ) -> Self {
        put(format!("entry link {}", start.tag));
        EntryLink(start.clone())
    }
}

/// On a link path: notes the role and the flag of its start.
pub struct PathStartNote;
impl<L: PartList<L> + 'static> Hooks<Base, L, LinkPath> for PathStartNote {
    fn build<KP: KeyedList<L, BuildKeyed<Self, Base, L, LinkPath>>>(
        _: BuildView<'_, Self, Base, L, LinkPath, KP>,
        _: &ArgsOf<L>,
        start: &mut Start,
    ) -> Self {
        put(format!(
            "link path starts {:?} {}",
            start.role, start.peer_switched_local_id
        ));
        PathStartNote
    }
}

/// On a recovery layer: notes the RTT of its start.
pub struct RecoveryStartNote;
impl<L: PartList<L> + 'static> Hooks<Base, L, Recovery> for RecoveryStartNote {
    fn build<KP: KeyedList<L, BuildKeyed<Self, Base, L, Recovery>>>(
        _: BuildView<'_, Self, Base, L, Recovery, KP>,
        _: &ArgsOf<L>,
        start: &mut RecoveryStart,
    ) -> Self {
        put(format!("recovery starts {:?}", start.initial_rtt));
        RecoveryStartNote
    }
}

// ---------------------------------------------------------------- the part

pub struct Base;
impl<L> Part<L> for Base {
    type Args = ();
}
/// The key of a logical path is one number.
impl LogicalPathKeyShare for Base {
    type Fields = HList![u32];
}
impl Share<Conn> for Base {
    type Data = HList![Logged<Conn>];
}
impl Share<Entry> for Base {
    type Data = HList![Logged<Entry>, EntryLink];
}
impl Share<Path> for Base {
    type Data = HList![Logged<Path>];
}
impl Share<LinkPath> for Base {
    type Data = HList![Logged<LinkPath>, PathStartNote];
}
impl Share<Established> for Base {
    type Data = HList![Logged<Established>];
}
impl Share<Recovery> for Base {
    type Data = HList![Logged<Recovery>, RecoveryStartNote];
}
impl ShareCalls<Conn> for Base {
    type Calls = HList![Script];
}
impl ShareCalls<Entry> for Base {
    type Calls = HNil;
}
impl ShareCalls<Path> for Base {
    type Calls = HNil;
}
impl ShareCalls<LinkPath> for Base {
    type Calls = HNil;
}
impl ShareCalls<Established> for Base {
    type Calls = HNil;
}
impl ShareCalls<Recovery> for Base {
    type Calls = HNil;
}

/// On the connection: yields what the test scripts, one at a time.
pub struct Script;
impl<Q: Composition> CallKind<Q> for Script {
    type Needs = HNil;
    type Op = Scripting;
    type Yield = Sent;
    fn start() -> Scripting {
        Scripting::new()
    }
}
#[call(yields = Sent)]
pub async fn scripting<W: CallFamily<C = Script>>(host: &mut impl LentAccess<Family = W>) {
    let _ = host;
    loop {
        let next = poll_fn(|cx| match SCRIPT.with(|s| s.borrow_mut().pop_front()) {
            Some(r) => Poll::Ready(r),
            None => {
                SCRIPT_WAKER.with(|w| *w.borrow_mut() = Some(cx.waker().clone()));
                Poll::Pending
            }
        })
        .await;
        yield next;
    }
}

pub struct Q;
composition!(impl driver for Q: Conn, Parts, Clock);

fn driver() -> Driver<Q> {
    reset();
    let d = Driver::<Q>::new(Clock, frunk_core::hlist![()], ()).unwrap();
    assert_eq!(log(), ["build Connection"], "the connection is the root");
    d
}

// ---------------------------------------------------------------- what the tree holds

/// The links of the connection's entries, in order.
fn entries(d: &Driver<Q>) -> Vec<Id> {
    let entries = &d.root().unwrap().children.tail.head;
    let mut out: Vec<Id> = entries
        .handles()
        .map(|h| entries.key(h).unwrap().clone())
        .collect();
    out.sort();
    out
}

/// Whether the connection has its established layer.
fn has_established(d: &Driver<Q>) -> bool {
    d.root().unwrap().children.head.is_some()
}

/// The numbers of the connection's logical paths, in order.
fn paths(d: &Driver<Q>) -> Vec<u32> {
    let paths = &d.root().unwrap().children.tail.tail.head;
    let mut out: Vec<u32> = paths
        .handles()
        .map(|h| paths.key(h).unwrap().head)
        .collect();
    out.sort();
    out
}

/// The link paths of the logical path `k` as `(link, has a recovery
/// layer)`, in order of the links.
fn link_paths(d: &Driver<Q>, k: u32) -> Vec<(Id, bool)> {
    let root = d.root().unwrap();
    let paths = &root.children.tail.tail.head;
    let Some(h) = paths.find(&key(k)) else {
        return Vec::new();
    };
    let links = &paths.get(h).unwrap().children.head;
    let mut out: Vec<(Id, bool)> = links
        .handles()
        .map(|h| {
            (
                links.key(h).unwrap().clone(),
                links.get(h).unwrap().children.head.is_some(),
            )
        })
        .collect();
    out.sort();
    out
}

/// What the link paths of `k` hold, with the links in the order `order`.
fn recoveries(d: &Driver<Q>, k: u32, order: &[&Id]) -> Vec<bool> {
    let held = link_paths(d, k);
    order
        .iter()
        .map(|id| held.iter().find(|(l, _)| l == *id).expect("a link path").1)
        .collect()
}

// ---------------------------------------------------------------- the tests

#[test]
fn a_logical_path_is_added_and_ended_by_key() {
    let mut d = driver();
    script([add_path(1), add_path(2)]);
    let _ = run(&mut d);
    assert_eq!(
        log(),
        ["build LogicalPath", "build LogicalPath"],
        "each key adds one logical path"
    );
    assert_eq!(paths(&d), [1, 2]);
    script([to_conn(ConnectionRequest::EndLogicalPath(key(1)))]);
    let _ = run(&mut d);
    assert_eq!(
        log(),
        ["end LogicalPath ()"],
        "ending a logical path ends it, with no reason of its own"
    );
    assert_eq!(paths(&d), [2], "only the one under the key ended");
}

#[test]
fn an_entry_is_built_with_the_first_link_path_over_its_link_and_takes_the_clone() {
    let mut d = driver();
    let a = link_id();
    let (first, guard) = start(&a, 1);
    script([add_path(1), add_link_path(1, &a, first)]);
    let _ = run(&mut d);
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
        "the entry is built before the link path that links to it, and from the clone the start carries"
    );
    assert_eq!(
        entries(&d),
        std::slice::from_ref(&a),
        "one entry, kept under its link"
    );
    assert_eq!(
        link_paths(&d, 1),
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
    let (first, _) = start(&a, 1);
    let (second, second_guard) = start(&a, 2);
    script([
        add_path(1),
        add_path(2),
        add_link_path(1, &a, first),
        add_link_path(2, &a, second),
    ]);
    let _ = run(&mut d);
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
        entries(&d),
        std::slice::from_ref(&a),
        "one entry for the two link paths"
    );
    assert_eq!(link_paths(&d, 1), [(a.clone(), false)]);
    assert_eq!(link_paths(&d, 2), [(a.clone(), false)]);
    assert_eq!(
        Rc::strong_count(&second_guard),
        1,
        "the second start's clone went away with the start: only the test's handle is left"
    );
}

#[test]
fn a_link_path_over_a_new_link_of_the_same_logical_path_builds_another_entry() {
    let mut d = driver();
    let (a, b) = (link_id(), link_id());
    let (first, _) = start(&a, 1);
    let (second, _) = start(&b, 2);
    script([
        add_path(1),
        add_link_path(1, &a, first),
        add_link_path(1, &b, second),
    ]);
    let _ = run(&mut d);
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
            "link path starts Active false",
        ],
        "each link has an entry of its own, with the clone of its own first link path"
    );
    let mut both = vec![a, b];
    both.sort();
    assert_eq!(entries(&d), both);
}

#[test]
fn the_entry_ends_as_unlinked_after_the_last_link_path_over_it() {
    let mut d = driver();
    let a = link_id();
    let (first, _) = start(&a, 1);
    let (second, _) = start(&a, 2);
    script([
        add_path(1),
        add_path(2),
        add_link_path(1, &a, first),
        add_link_path(2, &a, second),
    ]);
    let _ = run(&mut d);
    log();
    script([end_link_path(1, &a)]);
    let _ = run(&mut d);
    assert_eq!(
        log(),
        ["end LinkPath ()"],
        "a link path that is not the last over its link ends alone"
    );
    assert_eq!(
        entries(&d),
        std::slice::from_ref(&a),
        "the entry stays while a link path links to it"
    );
    assert!(link_paths(&d, 1).is_empty());
    script([end_link_path(2, &a)]);
    let _ = run(&mut d);
    assert_eq!(
        log(),
        ["end LinkPath ()", "end LinkEntry unlinked"],
        "the last link path ends first, then the entry, told it was unlinked"
    );
    assert!(
        entries(&d).is_empty(),
        "no entry once no link path has the link"
    );
    assert_eq!(
        paths(&d),
        [1, 2],
        "ending link paths does not end their logical paths"
    );
}

#[test]
fn ending_a_logical_path_ends_its_link_paths_and_a_last_entry_after_them() {
    let mut d = driver();
    let (a, b) = (link_id(), link_id());
    let (on_a, _) = start(&a, 1);
    let (on_b, _) = start(&b, 2);
    script([
        add_path(1),
        add_link_path(1, &a, on_a),
        add_link_path(1, &b, on_b),
        add_recovery(1, &a),
    ]);
    let _ = run(&mut d);
    log();
    script([to_conn(ConnectionRequest::EndLogicalPath(key(1)))]);
    let _ = run(&mut d);
    let ended = log();
    assert_eq!(ended.len(), 6, "the log is {ended:?}");
    // the order between the two link paths is the driver's; each goes
    // under its parent and ahead of the entry it linked to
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
        [
            "end LogicalPath ()",
            "end LinkEntry unlinked",
            "end LinkEntry unlinked"
        ][..],
        "the logical path ends after its link paths, each entry after the last link path to it"
    );
    assert!(entries(&d).is_empty());
    assert!(paths(&d).is_empty());
}

#[test]
fn the_established_layer_is_added_and_ended_as_closed() {
    let mut d = driver();
    script([to_conn(ConnectionRequest::AddEstablished)]);
    let _ = run(&mut d);
    assert_eq!(log(), ["build Established"]);
    assert!(has_established(&d));
    script([to_conn(ConnectionRequest::EndEstablished)]);
    let _ = run(&mut d);
    assert_eq!(
        log(),
        ["end Established ConnectionClosed"],
        "the layer ends with the reason that the connection closed"
    );
    assert!(!has_established(&d));
    script([to_conn(ConnectionRequest::EndEstablished)]);
    let _ = run(&mut d);
    assert!(
        log().is_empty(),
        "ending a layer that is not there ends nothing"
    );
}

#[test]
fn an_established_layer_is_not_added_twice() {
    let mut d = driver();
    script([
        to_conn(ConnectionRequest::AddEstablished),
        to_conn(ConnectionRequest::AddEstablished),
    ]);
    let _ = run(&mut d);
    assert_eq!(
        log(),
        ["build Established"],
        "the connection has at most one established layer: the second add is dropped"
    );
    assert!(has_established(&d));
}

#[test]
fn the_established_layer_is_rebuilt_ending_the_old_as_rejected() {
    let mut d = driver();
    script([to_conn(ConnectionRequest::AddEstablished)]);
    let _ = run(&mut d);
    log();
    script([to_conn(ConnectionRequest::RebuildEstablished)]);
    let _ = run(&mut d);
    assert_eq!(
        log(),
        ["end Established ZeroRttRejected", "build Established"],
        "the old layer ends as rejected, then the new one is built in its place"
    );
    assert!(has_established(&d));
    script([
        to_conn(ConnectionRequest::EndEstablished),
        to_conn(ConnectionRequest::RebuildEstablished),
    ]);
    let _ = run(&mut d);
    assert_eq!(
        log(),
        ["end Established ConnectionClosed"],
        "without a layer, rebuilding builds none"
    );
    assert!(!has_established(&d));
}

#[test]
fn a_link_path_adds_and_ends_its_recovery_layer() {
    let mut d = driver();
    let a = link_id();
    let (first, _) = start(&a, 1);
    script([add_path(1), add_link_path(1, &a, first)]);
    let _ = run(&mut d);
    log();
    script([to_link(
        1,
        &a,
        LinkPathRequest::AddRecovery(RecoveryStart {
            initial_rtt: Some(Duration::from_millis(30)),
        }),
    )]);
    let _ = run(&mut d);
    assert_eq!(
        log(),
        ["build Recovery", "recovery starts Some(30ms)"],
        "the recovery layer is built from the start the request carries"
    );
    assert_eq!(recoveries(&d, 1, &[&a]), [true]);
    script([end_recovery(1, &a)]);
    let _ = run(&mut d);
    assert_eq!(
        log(),
        ["end Recovery ()"],
        "the recovery layer ends with no reason of its own"
    );
    assert_eq!(recoveries(&d, 1, &[&a]), [false]);
    assert_eq!(
        link_paths(&d, 1).len(),
        1,
        "the link path stays after its recovery layer ends"
    );
}

#[test]
fn a_link_path_has_at_most_one_recovery_layer() {
    let mut d = driver();
    let a = link_id();
    let (first, _) = start(&a, 1);
    script([
        add_path(1),
        add_link_path(1, &a, first),
        add_recovery(1, &a),
        add_recovery(1, &a),
    ]);
    let _ = run(&mut d);
    assert_eq!(
        log().iter().filter(|e| *e == "build Recovery").count(),
        1,
        "the second add is dropped"
    );
    script([end_recovery(1, &a), end_recovery(1, &a)]);
    let _ = run(&mut d);
    assert_eq!(
        log(),
        ["end Recovery ()"],
        "ending a layer that is not there ends nothing"
    );
}

#[test]
fn a_recovery_layer_moves_between_the_link_paths_of_one_logical_path() {
    let mut d = driver();
    let (a, b, c) = (link_id(), link_id(), link_id());
    let (on_a, _) = start(&a, 1);
    let (on_b, _) = start(&b, 2);
    let (on_c, _) = start(&c, 3);
    script([
        add_path(1),
        add_path(2),
        add_link_path(1, &a, on_a),
        add_link_path(1, &b, on_b),
        add_link_path(2, &c, on_c),
        add_recovery(1, &a),
    ]);
    let _ = run(&mut d);
    log();
    assert_eq!(recoveries(&d, 1, &[&a, &b]), [true, false]);
    script([move_recovery(1, &a, &b)]);
    let _ = run(&mut d);
    assert_eq!(
        log(),
        Vec::<String>::new(),
        "the layer moves by value: it is neither ended nor built again"
    );
    assert_eq!(
        recoveries(&d, 1, &[&a, &b]),
        [false, true],
        "the layer is under the link path it went to"
    );
    // two that do not fit leave everything where it is
    script([
        // the source has none now
        move_recovery(1, &a, &b),
        // the target is of another logical path
        move_recovery(1, &b, &c),
    ]);
    let _ = run(&mut d);
    assert!(log().is_empty(), "a move that does not fit changes no node");
    assert_eq!(recoveries(&d, 1, &[&a, &b]), [false, true]);
    assert_eq!(
        recoveries(&d, 2, &[&c]),
        [false],
        "a link path of another logical path gets nothing"
    );
    // a target that has one already
    script([add_recovery(1, &a)]);
    let _ = run(&mut d);
    log();
    script([move_recovery(1, &a, &b)]);
    let _ = run(&mut d);
    assert!(log().is_empty());
    assert_eq!(
        recoveries(&d, 1, &[&a, &b]),
        [true, true],
        "a target that has a recovery layer already keeps it, and the source keeps its own"
    );
}

#[test]
fn requests_that_do_not_fit_the_structure_are_dropped() {
    let mut d = driver();
    let a = link_id();
    let (no_path, no_path_guard) = start(&a, 1);
    let (first, _) = start(&a, 2);
    let (again, again_guard) = start(&a, 3);
    script([
        // a link path under a logical path that is not there
        add_link_path(9, &a, no_path),
        // a recovery layer on a link path that is not there
        add_recovery(1, &a),
        add_path(1),
        // a logical path whose key is kept
        add_path(1),
        add_link_path(1, &a, first),
        // a link path over a link that has one under this logical path
        add_link_path(1, &a, again),
        // ending what is not there
        end_link_path(1, &link_id()),
        to_conn(ConnectionRequest::EndLogicalPath(key(7))),
    ]);
    let _ = run(&mut d);
    assert_eq!(
        log(),
        [
            "build LogicalPath",
            "build LinkEntry",
            "entry link 2",
            "build LinkPath",
            "link path starts Active false",
        ],
        "only the first of each fitting request builds a node"
    );
    assert_eq!(paths(&d), [1]);
    assert_eq!(entries(&d), std::slice::from_ref(&a));
    assert_eq!(link_paths(&d, 1), [(a, false)]);
    assert_eq!(
        Rc::strong_count(&no_path_guard),
        1,
        "the start of a refused request is dropped with it"
    );
    assert_eq!(Rc::strong_count(&again_guard), 1);
}

#[test]
fn ending_the_connection_ends_every_node_from_the_bottom_up_and_the_driver() {
    let mut d = driver();
    let a = link_id();
    let (first, _) = start(&a, 1);
    script([
        to_conn(ConnectionRequest::AddEstablished),
        add_path(1),
        add_link_path(1, &a, first),
        add_recovery(1, &a),
    ]);
    let _ = run(&mut d);
    log();
    script([
        to_conn(ConnectionRequest::EndConnection),
        to_conn(ConnectionRequest::AddEstablished),
    ]);
    assert_eq!(run(&mut d), Poll::Ready(()), "the driver is done");
    assert!(d.ended());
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
        "every node ends from the bottom up, the connection last, and the request after it is not handled"
    );
}
