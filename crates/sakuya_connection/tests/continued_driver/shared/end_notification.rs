//! Teardown notifies each selected component at most once, even when a
//! component panics while it is told the layer ended.

use std::sync::Arc;
use std::task::{Wake, Waker};

use super::*;

struct PanicsAtEnd(Rc<std::cell::Cell<usize>>);

impl ExternalAuthority for PanicsAtEnd {
    type Authority = ();
}

impl Participant<ClientChoices, Parts> for PanicsAtEnd {
    const SELECTED: bool = true;
    fn synchronize(&mut self, publisher: Option<&mut PublisherOf<ClientChoices, Parts>>) {
        if publisher.is_none() {
            self.0.set(self.0.get() + 1);
            std::panic::panic_any(Interrupted);
        }
    }
}

impl ContinueFrom<ClientChoices, Parts, InDriver> for PanicsAtEnd {
    type Next = Self;
    fn continue_from(self, _: Option<InDriver>, _: &mut Start<'_, ClientChoices, Parts>) -> Self {
        self
    }
}

struct CountsEnd(Rc<std::cell::Cell<usize>>);

impl ExternalAuthority for CountsEnd {
    type Authority = ();
}

impl Participant<ClientChoices, Parts> for CountsEnd {
    const SELECTED: bool = true;
    fn synchronize(&mut self, publisher: Option<&mut PublisherOf<ClientChoices, Parts>>) {
        if publisher.is_none() {
            self.0.set(self.0.get() + 1);
        }
    }
}

impl ContinueFrom<ClientChoices, Parts, InDriver> for CountsEnd {
    type Next = Self;
    fn continue_from(self, _: Option<InDriver>, _: &mut Start<'_, ClientChoices, Parts>) -> Self {
        self
    }
}

struct PanicsWhenWoken;

impl Wake for PanicsWhenWoken {
    fn wake(self: Arc<Self>) {
        std::panic::panic_any(Interrupted);
    }
}

/// An extension that panics every time it is told the end unwinds once when
/// the driver is dropped, rather than aborting when `Current::drop` runs
/// during unwind, and leaves the tree dropped once the storage is let go.
#[test]
fn an_extension_that_panics_when_told_the_end_unwinds_once_from_a_dropped_driver() {
    let calls = Rc::new(std::cell::Cell::new(0));
    let (client, _observer, network, _server) = at_selection();
    let client = client
        .select(
            UseStreams::<LockedStreamSetFamily>::new(Default::default()),
            PanicsAtEnd(Rc::clone(&calls)),
        )
        .expect("the handshake completed");
    let mut storage = None;
    let SharedApplication { handle, mut driver } = client
        .share_established(|slot| {
            let slot = Rc::new(RefCell::new(slot));
            storage = Some(Rc::clone(&slot));
            slot
        })
        .unwrap();
    let storage = storage.expect("the slot was wrapped");
    assert!(network.client_outer.poll(&mut driver).is_pending());

    let unwound = check_storage_is_free_as_the_tree_drops(storage, || {
        catch_unwind(AssertUnwindSafe(|| drop(driver)))
    });
    assert!(unwound.is_err_and(|payload| payload.is::<Interrupted>()));
    assert_eq!(calls.get(), 1);
    drop(handle);
    assert_eq!(calls.get(), 1);
}

/// If notifying the stream component panics while waking a waiter,
/// `Current::drop` skips the stream component during unwind and still tells
/// the extension that has not had its turn yet.
#[test]
fn a_stream_component_that_panics_when_told_the_end_still_notifies_the_extension_on_drop() {
    let extension_calls = Rc::new(std::cell::Cell::new(0));
    let (client, _observer, network, _server) = at_selection();
    let client = client
        .select(
            UseStreams::<LockedStreamSetFamily>::new(Default::default()),
            CountsEnd(Rc::clone(&extension_calls)),
        )
        .expect("the handshake completed");
    let mut storage = None;
    let SharedApplication { handle, mut driver } = client
        .share_established(|slot| {
            let slot = Rc::new(RefCell::new(slot));
            storage = Some(Rc::clone(&slot));
            slot
        })
        .unwrap();
    let storage = storage.expect("the slot was wrapped");
    assert!(network.client_outer.poll(&mut driver).is_pending());

    let waker = Waker::from(Arc::new(PanicsWhenWoken));
    let mut token = None;
    handle
        .with_stream_access(|access| {
            assert!(
                access
                    .poll_accept_held(
                        Directionality::Bidirectional,
                        StreamWaiter::new(&mut token, &waker),
                    )
                    .is_pending()
            );
        })
        .expect("the application is live");
    drop(waker);

    let unwound = check_storage_is_free_as_the_tree_drops(storage, || {
        catch_unwind(AssertUnwindSafe(|| drop(driver)))
    });
    assert!(unwound.is_err_and(|payload| payload.is::<Interrupted>()));
    assert_eq!(extension_calls.get(), 1);
    drop(handle);
    assert_eq!(extension_calls.get(), 1);
}
