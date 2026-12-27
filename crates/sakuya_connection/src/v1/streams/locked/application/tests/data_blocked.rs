//! A write held back by the connection's credit asks for DATA_BLOCKED only
//! when the credit is still used up under the set's lock, where the driver
//! clears the signal of a lower limit once it raised the limit.
//!
//! The driver's MAX_DATA comes in between, at a point a write of another
//! thread could see it: once the write was held back, when it keeps its
//! waker under the part's lock, before it looks at the limit. The test's
//! waker takes the frame for the driver the first time it is cloned.
//!
//! The end of the layer, or a panic of the driver, may come in between as
//! well. The test's waker ends the layer the first time it is dropped, which
//! is where the write lets its last registration go, once it holds no lock.

use core::{
    cell::{Cell, RefCell},
    ptr,
    task::{RawWaker, RawWakerVTable},
};

use super::*;

thread_local! {
    /// The set the driver's side changes.
    static SET: RefCell<Option<Set>> = const { RefCell::new(None) };
    /// Whether the next clone of the waker takes MAX_DATA first.
    static ARMED: Cell<bool> = const { Cell::new(false) };
    /// How the next drop of the waker ends the layer first, if it does.
    static ENDS: Cell<Option<fn(&mut Set)>> = const { Cell::new(None) };
}

/// The driver's MAX_DATA of 60, taken the first time the waker is cloned
/// once armed.
fn clone(_: *const ()) -> RawWaker {
    if ARMED.with(|armed| armed.replace(false)) {
        SET.with(|set| {
            let mut set = set.borrow_mut();
            lent(set.as_mut().expect("kept for the driver"))
                .on_max_data(&mut publisher(), max_data(60))
                .expect("taken");
        });
    }
    RawWaker::new(ptr::null(), &VTABLE)
}

fn ignore(_: *const ()) {}

/// The end of the layer, the first time a waker is dropped once this is
/// asked for.
fn dropped(_: *const ()) {
    if let Some(end) = ENDS.take() {
        SET.with(|set| end(set.borrow_mut().as_mut().expect("kept for the driver")));
    }
}

static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, ignore, ignore, dropped);

fn raising_waker() -> Waker {
    // SAFETY: the functions of the table never read the data pointer, and
    // each clone gives the same table again
    unsafe { Waker::from_raw(RawWaker::new(ptr::null(), &VTABLE)) }
}

/// The server grants 30 bytes of the connection, which the first write
/// uses up without being held back; the second is held back, MAX_DATA of
/// 60 comes in before it looks at the limit, and it writes on: it was not
/// held back at 60, so no DATA_BLOCKED is asked for.
#[test]
fn a_write_the_limit_was_raised_for_in_between_asks_for_no_data_blocked() {
    let (set, layer, intake, _publish) = client(1000, 30);
    SET.with(|kept| *kept.borrow_mut() = Some(set));
    let (writer, _reader) = layer.try_open_bi().expect("a stream");
    let mut writer = writer.with_send_options(Urgency::default(), AnyActiveLinkPath);
    let mut input = Bytes::from(vec![1; 50]);
    assert_eq!(
        poll_write(&mut writer, &mut input, Waker::noop()),
        Poll::Ready(30)
    );
    intake.published();
    ARMED.with(|armed| armed.set(true));
    assert_eq!(
        poll_write(&mut writer, &mut input, &raising_waker()),
        Poll::Ready(20)
    );
    assert!(
        !ARMED.with(Cell::get),
        "MAX_DATA came in while the write was held back"
    );
    let published = intake.published();
    assert!(
        !published.contains(&StreamIntentKey::DataBlocked),
        "the write was not held back at 60: {published:?}"
    );
    drop(writer);
    SET.with(|kept| kept.borrow_mut().take());
}

/// The connection's credit is used up and a write waits for more; `end` comes
/// as the write, polled again, has looked at its part and not yet at the set.
/// It gives the end at once, and asks for nothing of a layer that is gone.
fn gives_the_end_that_comes_in_between(end: fn(&mut Set)) {
    let (set, layer, intake, _publish) = client(1000, 30);
    SET.with(|kept| *kept.borrow_mut() = Some(set));
    let (writer, _reader) = layer.try_open_bi().expect("a stream");
    let mut writer = writer.with_send_options(Urgency::default(), AnyActiveLinkPath);
    let mut input = Bytes::from(vec![1; 50]);
    assert_eq!(
        poll_write(&mut writer, &mut input, Waker::noop()),
        Poll::Ready(30)
    );
    let waker = raising_waker();
    assert!(poll_write(&mut writer, &mut input, &waker).is_pending());
    intake.published();
    ENDS.set(Some(end));
    let written =
        Pin::new(&mut writer).poll_write(&mut Context::from_waker(&waker), &mut input, &());
    assert!(
        ENDS.take().is_none(),
        "the layer ended while the write was held back"
    );
    assert!(
        matches!(written, Poll::Ready(Err(WriteError::LayerEnded { .. }))),
        "{written:?}"
    );
    let published = intake.published();
    assert!(
        !published.contains(&StreamIntentKey::DataBlocked),
        "the layer is gone: {published:?}"
    );
    drop(writer);
    SET.with(|kept| kept.borrow_mut().take());
}

#[test]
fn a_write_the_layer_ends_for_in_between_gives_the_end() {
    gives_the_end_that_comes_in_between(|set| {
        lent(set).layer_ended(&mut publisher(), idle_end());
    });
}

#[test]
fn a_write_the_driver_panics_for_in_between_gives_the_end() {
    gives_the_end_that_comes_in_between(|set| lent(set).driver_panicked(idle_end()));
}

/// The stream-credit slow path must let go of the direction lock
/// before the executor clones its task. Raise the stream limit then.
#[test]
fn stream_credit_clone_can_reenter_the_sending_part() {
    fn raise(_: *const ()) -> RawWaker {
        if ARMED.take() {
            SET.with_borrow_mut(|set| {
                let set = set.as_mut().unwrap();
                assert!(super::wakes::every_lock_is_free(&set.shared));
                lent(set)
                    .on_max_stream_data(&mut publisher(), max_stream_data(0, 60))
                    .unwrap();
            });
        }
        RawWaker::new(ptr::null(), &RAISE)
    }
    static RAISE: RawWakerVTable = RawWakerVTable::new(raise, ignore, ignore, ignore);
    let (set, layer, _intake, _publish) = client(30, 1000);
    SET.set(Some(set));
    let mut writer = open_writer(&layer);
    let mut input = Bytes::from(vec![1; 50]);
    assert_eq!(
        poll_write(&mut writer, &mut input, Waker::noop()),
        Poll::Ready(30)
    );
    // SAFETY: the vtable never dereferences the pointer and each clone
    // has the same static table.
    let waker = unsafe { Waker::from_raw(RawWaker::new(ptr::null(), &RAISE)) };
    ARMED.set(true);
    assert_eq!(poll_write(&mut writer, &mut input, &waker), Poll::Ready(20));
    assert!(!ARMED.take());
    assert!(input.is_empty());
    SET.take();
}
