//! In which order the listeners hear of a change, and reading without a report.

use core::{
    future::pending,
    task::{Context, Waker},
};
use std::{sync::Arc, task::Wake};

use futures_util::future::{join, join_all};
use nitori_clock_tokio::TokioClock;
use tokio::time::timeout;

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Heard {
    Lost,
    Changed,
}

/// Writes down what it hears, under its own number.
struct Recorder {
    number: u8,
    heard: Arc<Mutex<Vec<(u8, Heard)>>>,
}

impl NetworkListener for Recorder {
    fn something_lost(&self) {
        lock(&self.heard).push((self.number, Heard::Lost));
    }

    fn network_changed(&self) {
        lock(&self.heard).push((self.number, Heard::Changed));
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime builds")
}

/// What two listeners hear of `change`.
fn heard_of(change: Change) -> Vec<(u8, Heard)> {
    let runtime = runtime();
    let _in_runtime = runtime.enter();
    let network = Network::open().expect("the interfaces are read");
    let heard = Arc::default();
    let listeners = [1, 2].map(|number| {
        Arc::new(Recorder {
            number,
            heard: Arc::clone(&heard),
        })
    });
    for listener in &listeners {
        network.listen(Arc::downgrade(listener));
    }
    network.tell(change);
    core::mem::take(&mut *lock(&heard))
}

#[test]
fn every_listener_hears_of_a_loss_before_any_hears_of_the_change() {
    assert_eq!(
        heard_of(Change::Loss),
        [
            (1, Heard::Lost),
            (2, Heard::Lost),
            (1, Heard::Changed),
            (2, Heard::Changed),
        ]
    );
}

#[test]
fn listeners_hear_of_no_loss_when_nothing_was_lost() {
    assert_eq!(
        heard_of(Change::Facts),
        [(1, Heard::Changed), (2, Heard::Changed)]
    );
}

/// Takes the address 127.0.0.1 from what `network` knows, and gives it.
fn forget_an_address(network: &Network<Recorder>) -> IpAddr {
    let local = IpAddr::from([127, 0, 0, 1]);
    let (loopback, address) = network
        .watch
        .read_all()
        .unwrap()
        .into_iter()
        .find_map(|update| match update {
            Update::Address {
                interface, address, ..
            } if address.local == local => Some((interface, address)),
            _ => None,
        })
        .expect("this host has the loopback address");
    let gone = Update::AddressGone(loopback, address);
    assert_eq!(network.interfaces().apply(gone), Change::Loss);
    local
}

#[test]
fn what_no_report_told_is_found_by_reading_again() {
    let runtime = runtime();
    let _in_runtime = runtime.enter();
    let network = Network::open().expect("the interfaces are read");
    let local = forget_an_address(&network);
    let before = network.generation();

    network.catch_up();
    assert!(!network.interfaces().has_anywhere(local));
    network.read_again();
    assert!(network.interfaces().has_anywhere(local));
    assert_ne!(network.generation(), before);
}

/// Has a read of everything fail, and says how many there were then.
fn fail_to_read(network: &Network<Recorder>) -> u64 {
    network.reads_fail.store(true, Ordering::Relaxed);
    network.read_again();
    lock(&network.reads).count
}

#[test]
fn waits_read_again_after_a_read_that_failed_and_one_does_it_for_all() {
    runtime().block_on(async {
        let network = Network::open().expect("the interfaces are read");
        let local = forget_an_address(&network);
        let seen = network.generation();
        let clock = TokioClock;
        let waits = async {
            // Two that read for the third, and do not end with it.
            let wait = || network.during(&clock, pending::<()>());
            let reading = join(wait(), wait());
            select(pin!(reading), pin!(network.changed_from(&clock, seen))).await;
        };
        // The waits hear of it although no report came.
        let failing = async {
            let count = fail_to_read(&network);
            network.reads_fail.store(false, Ordering::Relaxed);
            count
        };
        let limit = READ_AGAIN_AFTER * 10;
        let ((), count) = timeout(limit, join(waits, failing))
            .await
            .expect("the waits end");
        assert!(network.interfaces().has_anywhere(local));
        let reads = *lock(&network.reads);
        assert_eq!(reads.count, count + 1);
        assert!(!reads.again);
    });
}

/// Looks at the interfaces as it is woken, as a send of a task that runs at once
/// does.
struct LooksAtInterfaces {
    network: Arc<Network<Recorder>>,
    could: Mutex<Vec<bool>>,
}

impl Wake for LooksAtInterfaces {
    fn wake(self: Arc<Self>) {
        let could = self.network.interfaces.try_lock().is_ok();
        lock(&self.could).push(could);
    }
}

#[test]
fn waits_are_told_to_read_again_after_the_interfaces_are_released() {
    runtime().block_on(async {
        let network = Arc::new(Network::open().expect("the interfaces are read"));
        // The first read may have set it already.
        lock(&network.reads).again = false;
        let looks = Arc::new(LooksAtInterfaces {
            network: Arc::clone(&network),
            could: Mutex::default(),
        });
        let waker = Waker::from(Arc::clone(&looks));
        let mut wait = pin!(network.during(&TokioClock, pending::<()>()));
        let polled = wait.as_mut().poll(&mut Context::from_waker(&waker));
        assert!(polled.is_pending());
        fail_to_read(&network);
        // A report that comes meanwhile wakes it as well.
        let could = lock(&looks.could);
        assert!(!could.is_empty() && could.iter().all(|could| *could));
    });
}

#[test]
fn one_wait_reads_again_for_all_also_while_reads_keep_failing() {
    runtime().block_on(async {
        let network = Network::open().expect("the interfaces are read");
        let count = fail_to_read(&network);
        let waits = 50;
        let all = join_all((0..waits).map(|_| network.during(&TokioClock, pending::<()>())));
        let elapsed = timeout(READ_AGAIN_AFTER * 5 / 2, all).await;
        assert!(elapsed.is_err());
        let more = lock(&network.reads).count - count;
        // Two, and one for each report that comes meanwhile.
        assert!((1..waits).contains(&more), "{more}");
    });
}

#[test]
fn waits_that_are_made_anew_do_not_put_the_next_read_off() {
    runtime().block_on(async {
        let network = Network::open().expect("the interfaces are read");
        let count = fail_to_read(&network);
        let started = Instant::now();
        while lock(&network.reads).count == count {
            assert!(started.elapsed() < READ_AGAIN_AFTER * 10);
            let wait = network.during(&TokioClock, pending::<()>());
            let elapsed = timeout(READ_AGAIN_AFTER / 4, wait).await;
            assert!(elapsed.is_err());
        }
    });
}

#[test]
fn one_wait_reads_again_for_those_on_other_threads_too() {
    let runtime = runtime();
    let _in_runtime = runtime.enter();
    let network = Network::open().expect("the interfaces are read");
    let count = fail_to_read(&network);
    let waits = 8;
    std::thread::scope(|scope| {
        for _ in 0..waits {
            scope.spawn(|| {
                self::runtime().block_on(async {
                    let wait = network.during(&TokioClock, pending::<()>());
                    let elapsed = timeout(READ_AGAIN_AFTER * 3 / 2, wait).await;
                    assert!(elapsed.is_err());
                });
            });
        }
    });
    let more = lock(&network.reads).count - count;
    // One, and one for each report that comes meanwhile.
    assert!((1..waits / 2).contains(&more), "{more}");
}
