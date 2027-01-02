//! Each executor callback synchronously borrows the same real connection.
use super::*;
use std::{
    future::Future,
    panic::{AssertUnwindSafe, catch_unwind},
    task::{Context, RawWaker, RawWakerVTable, Waker},
};

type Probe = Box<dyn Fn(&'static str)>;
thread_local! {
    static PROBE: RefCell<Option<Probe>> = const {RefCell::new(None)};
}

fn record(event: &'static str) {
    let _ = PROBE.try_with(|probe| {
        if let Some(probe) = &*probe.borrow() {
            probe(event);
        }
    });
}

fn waker() -> Waker {
    static TABLE: RawWakerVTable = RawWakerVTable::new(
        |data| RawWaker::new(data, &TABLE),
        |_| record("wake"),
        |_| record("wake"),
        |_| record("drop"),
    );
    #[allow(unsafe_code)]
    // SAFETY: callbacks never dereference the pointer or share the local hook.
    unsafe {
        Waker::from_raw(RawWaker::new(core::ptr::null(), &TABLE))
    }
}

fn observe(reenter: impl Fn() + 'static) -> Rc<RefCell<Vec<(&'static str, bool)>>> {
    let calls = Rc::new(RefCell::new(Vec::new()));
    let seen = calls.clone();
    PROBE.set(Some(Box::new(move |event| {
        let free = catch_unwind(AssertUnwindSafe(&reenter)).is_ok();
        seen.borrow_mut().push((event, free));
    })));
    calls
}

#[test]
fn report_close_and_driver_drop_release_the_connection_first() {
    for finish in ["report", "close", "drop"] {
        let mut pair = client_learns();
        if finish != "report" {
            pair.run_for(ms(300));
        }
        let connection = pair.client.clone();
        let watch = connection.watch_observed_addresses();
        let mut wait = std::pin::pin!(watch.changed());
        let task = waker();
        assert!(
            wait.as_mut()
                .poll(&mut Context::from_waker(&task))
                .is_pending()
        );
        let calls = observe(move || {
            let _ = connection.watch_observed_addresses();
        });
        match finish {
            "report" => pair.run_for(ms(300)),
            "close" => {
                pair.client.close(common::AppClose(7));
                // The driver records the reason while processing the request.
                pair.exchange();
                assert!(!pair.client_ended);
            }
            _ => drop(pair),
        }
        PROBE.take();
        assert_eq!(
            *calls.borrow(),
            [("wake", true), ("drop", true)],
            "{finish}"
        );
    }
}

#[test]
fn ending_the_old_link_notifies_after_the_loan() {
    let mut pair = pair(
        Some(AddressDiscovery::Provides),
        Some(AddressDiscovery::Receives),
    );
    pair.run_for(ms(300));
    let connection = pair.server.clone();
    let mut watch = connection.watch_observed_addresses();
    assert_eq!(read(&mut watch), [at(SERVER_AT)]);
    let mut wait = Box::pin(watch.changed());
    let task = waker();
    assert!(
        wait.as_mut()
            .poll(&mut Context::from_waker(&task))
            .is_pending()
    );
    let calls = observe(move || {
        let _ = connection.watch_observed_addresses();
    });
    pair.server_link = link_to(at(CLIENT_MOVED_TO));
    let _stream = write_on_a_stream!(pair.client, "here I am");
    assert!(pair.run_until(common::now() + ms(10_000), |_| !calls.borrow().is_empty()));
    PROBE.take();
    assert_eq!(*calls.borrow(), [("wake", true), ("drop", true)]);
    drop(wait);
    assert!(read(&mut watch).is_empty());
}

#[test]
fn replacement_and_withdrawal_during_read_unwind_release_outside() {
    let mut pair = client_learns();
    pair.run_for(ms(300));
    let connection = pair.client.clone();
    let watch = connection.watch_observed_addresses();
    let mut read = watch.clone();
    let mut wait = Box::pin(watch.changed());
    let task = waker();
    let cx = &mut Context::from_waker(&task);
    assert!(wait.as_mut().poll(cx).is_pending());
    let calls = observe(move || {
        let _ = connection.watch_observed_addresses();
    });
    assert!(wait.as_mut().poll(cx).is_pending());
    assert_eq!(*calls.borrow(), [("drop", true)]);
    let mut wait = Some(wait);
    let failure = catch_unwind(AssertUnwindSafe(|| {
        let _ = read.read(|_| {
            drop(wait.take());
            assert_eq!(calls.borrow().len(), 1);
            panic!("inside read");
        });
    }))
    .unwrap_err();
    PROBE.take();
    assert_eq!(failure.downcast_ref::<&str>(), Some(&"inside read"));
    assert_eq!(*calls.borrow(), [("drop", true), ("drop", true)]);
}

#[test]
fn read_unwind_notifies_the_shared_driver_after_unlock() {
    use std::pin::Pin;
    static DRIVER: RawWakerVTable = RawWakerVTable::new(
        |data| {
            record("driver clone");
            RawWaker::new(data, &DRIVER)
        },
        |_| record("driver wake"),
        |_| record("driver by ref"),
        |_| record("driver drop"),
    );
    static OBSERVER: RawWakerVTable = RawWakerVTable::new(
        |data| {
            record("observer clone");
            RawWaker::new(data, &OBSERVER)
        },
        |_| record("observer wake"),
        |_| record("observer by ref"),
        |_| record("observer drop"),
    );
    let mut pair = pair(
        Some(AddressDiscovery::Provides),
        Some(AddressDiscovery::Receives),
    );
    pair.run_for(ms(300));
    let root = pair.server_root.clone();
    let mut driver = pair.server_driver;
    let watch = pair.server.watch_observed_addresses();
    let mut read = watch.clone();
    let mut wait = Some(Box::pin(watch.changed()));
    let [driver_task, observer_task] = [&DRIVER, &OBSERVER].map(|table| {
        #[allow(unsafe_code)]
        // SAFETY: both tables use only this thread's hook and ignore the pointer.
        unsafe {
            Waker::from_raw(RawWaker::new(core::ptr::null(), table))
        }
    });
    let calls = observe(move || drop(root.borrow_mut()));
    assert!(
        Pin::new(&mut driver)
            .poll(&mut Context::from_waker(&driver_task))
            .is_pending()
    );
    assert!(
        wait.as_mut()
            .unwrap()
            .as_mut()
            .poll(&mut Context::from_waker(&observer_task))
            .is_pending()
    );
    let before = calls.borrow().len();
    let failure = catch_unwind(AssertUnwindSafe(|| {
        let _ = read.read(|_| {
            drop(wait.take());
            assert_eq!(calls.borrow().len(), before);
            panic!("original read failure");
        });
    }))
    .unwrap_err();
    assert_eq!(
        failure.downcast_ref::<&str>(),
        Some(&"original read failure")
    );
    {
        let events = calls.borrow();
        let during = &events[before..];
        assert!(
            during
                .iter()
                .any(|(e, _)| matches!(*e, "driver wake" | "driver by ref")),
            "{events:?}"
        );
        assert!(during.contains(&("observer drop", true)), "{events:?}");
    }
    drop((driver, driver_task, observer_task));
    PROBE.take();
    let events = calls.borrow();
    for event in ["driver clone", "observer clone", "driver drop"] {
        assert!(events.contains(&(event, true)), "{events:?}");
    }
    assert!(events.iter().all(|(_, free)| *free), "{events:?}");
}
