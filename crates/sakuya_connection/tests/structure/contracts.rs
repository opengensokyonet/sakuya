use std::{
    cell::Cell,
    panic::{AssertUnwindSafe, catch_unwind, panic_any},
    task::Poll,
};

use nitori_driver::{
    capability::Capability,
    driver::{AuthorizedCapability, OperateError},
    host::DriverClaimedError,
    need::{Cap, Pos, View},
    nitori_hetero::list::List0,
};
use nitori_sync::SharedState;
use sakuya_connection::{
    prelude::*,
    v1::application_handles::{
        connection::{ConnectionHandle, DriverNotClaimedError},
        entry::{ConnectionLoan, LayerLoan},
        established_layer::EstablishedLayerHandle,
    },
};
use sakuya_stream_v1::connection::{AbortCause, CloseReason, LayerEnd};
use sakuya_wire_v1::role::Role;

use super::*;

type Cause = v1::CloseCauseOf<ServerChoices, Parts>;
type Handle = ConnectionHandle<SharedServer>;

#[derive(Debug)]
struct InjectedPanic;

fn is_link_end(reason: &CloseReason<Cause>) -> bool {
    matches!(
        reason,
        CloseReason::Local(cause) if matches!(**cause, v1::close::LocalCloseCause::LinkEnded(()))
    )
}

#[test]
fn a_connection_handle_requires_the_unique_driver_claim_before_the_first_poll() {
    let started = unclaimed_server(link());
    let server = Rc::new(RefCell::new(started.connection));
    assert!(matches!(
        Handle::new(Rc::clone(&server)),
        Err(DriverNotClaimedError)
    ));

    let driving = ConnectionDriver::new(Rc::clone(&server)).unwrap();
    let handle = Handle::new(Rc::clone(&server)).unwrap();
    assert!(matches!(
        ConnectionDriver::new(Rc::clone(&server)),
        Err(DriverClaimedError)
    ));
    assert!(poll_now(handle.closed()).is_pending());

    drop(driving);
    assert!(matches!(
        poll_now(handle.closed()),
        Poll::Ready(CloseReason::Aborted(AbortCause::DriverDropped))
    ));
    assert!(matches!(
        ConnectionDriver::new(server),
        Err(DriverClaimedError)
    ));
}

#[test]
fn exclusive_driver_future_returns_close_reason_matching_handshake_on_normal_end() {
    let link = link();
    let started = unclaimed_server(link.clone());
    let mut driving = ConnectionDriver::exclusive(started.connection).unwrap();
    let outer = Outer::new();
    assert!(outer.poll(&mut driving).is_pending());
    common::end_link(&link);
    let Poll::Ready(reason) = outer.poll(&mut driving) else {
        panic!("driver should complete when the link ends");
    };
    assert!(is_link_end(&reason), "unexpected close reason: {reason:?}");
    assert!(is_link_end(&started.handshake.close_reason().unwrap()));
}

#[test]
#[should_panic(expected = "a connection is not polled after it ended")]
fn exclusive_driver_panics_when_polled_after_completion() {
    let link = link();
    let started = unclaimed_server(link.clone());
    let mut driving = ConnectionDriver::exclusive(started.connection).unwrap();
    let outer = Outer::new();
    assert!(outer.poll(&mut driving).is_pending());
    common::end_link(&link);
    assert!(outer.poll(&mut driving).is_ready());
    let _ = outer.poll(&mut driving);
}

#[test]
fn exclusive_driver_future_returns_panicked_after_operation_panic() {
    let started = unclaimed_server(link());
    let mut driving = ConnectionDriver::exclusive(started.connection).unwrap();
    let outer = Outer::new();
    assert!(outer.poll(&mut driving).is_pending());
    let panic = catch_unwind(AssertUnwindSafe(|| {
        let _ = driving.operate(&root(), |_| panic_any(InjectedPanic));
    }))
    .expect_err("operation panic unwinds through driver");
    assert!(panic.is::<InjectedPanic>());
    assert!(matches!(
        outer.poll(&mut driving),
        Poll::Ready(CloseReason::Aborted(AbortCause::Panicked))
    ));
    assert!(matches!(
        started.handshake.close_reason(),
        Some(CloseReason::Aborted(AbortCause::Panicked))
    ));
}

#[test]
fn connection_driver_drop_while_live_records_driver_dropped_and_poll_panic_keeps_first_close() {
    // Drop while live records Aborted(DriverDropped).
    {
        let mut drv = server();
        let outer = Outer::new();
        assert!(outer.poll(&mut drv).is_pending());
        let retained = retained(&mut drv);
        drop(drv);
        assert!(matches!(
            retained.closed(),
            Some(CloseReason::Aborted(AbortCause::DriverDropped))
        ));
    }

    // Poll panic after first_close followed by drop keeps first_close.
    {
        let Connected {
            mut driving,
            outer,
            link,
            ..
        } = connected_server();
        let retained = retained(&mut driving);
        events::on_close(Role::Server, || panic_any(InjectedPanic));
        common::end_link(&link);
        let panic = catch_unwind(AssertUnwindSafe(|| outer.poll(&mut driving)))
            .expect_err("close observer panic unwinds through poll");
        assert!(panic.is::<InjectedPanic>());
        drop(driving);
        let reason = retained.closed().expect("close reason kept after drop");
        assert!(is_link_end(&reason), "expected first_close, got {reason:?}");
    }
}

#[test]
fn shared_connection_driver_future_returns_close_reason_matching_handle() {
    let Connected {
        server,
        mut driving,
        outer,
        link,
    } = connected_server();
    let handle = Handle::new(Rc::clone(&server)).unwrap();
    assert!(outer.poll(&mut driving).is_pending());

    common::end_link(&link);
    let Poll::Ready(reason) = outer.poll(&mut driving) else {
        panic!("shared driver should complete when the link ends");
    };
    assert!(is_link_end(&reason));
    let Poll::Ready(handle_reason) = poll_now(handle.closed()) else {
        panic!("handle.closed() should be ready");
    };
    assert!(is_link_end(&handle_reason));
    drop(driving);
    assert!(matches!(
        ConnectionDriver::new(server),
        Err(DriverClaimedError)
    ));
}

#[test]
#[should_panic(expected = "a connection is not polled after it ended")]
fn shared_connection_driver_panics_when_polled_after_completion() {
    let Connected {
        mut driving,
        outer,
        link,
        ..
    } = connected_server();
    common::end_link(&link);
    assert!(outer.poll(&mut driving).is_ready());
    let _ = outer.poll(&mut driving);
}

#[test]
fn shared_connection_driver_lifecycle_outcomes_match_close_reason() {
    // 1) Dropping the shared driver while live sets Aborted(DriverDropped).
    {
        let Connected {
            server,
            mut driving,
            outer,
            ..
        } = connected_server();
        let handle = Handle::new(Rc::clone(&server)).unwrap();
        assert!(outer.poll(&mut driving).is_pending());
        drop(driving);
        assert!(matches!(
            poll_now(handle.closed()),
            Poll::Ready(CloseReason::Aborted(AbortCause::DriverDropped))
        ));
        assert!(matches!(
            server.with(ended::closed),
            Some(CloseReason::Aborted(AbortCause::DriverDropped))
        ));
    }

    // 2) Operation panic returns Aborted(Panicked) from the next poll.
    {
        let Connected {
            server,
            mut driving,
            outer,
            ..
        } = connected_server();
        let handle = Handle::new(Rc::clone(&server)).unwrap();
        assert!(outer.poll(&mut driving).is_pending());
        let panic = catch_unwind(AssertUnwindSafe(|| {
            let _ = driving.operate(&root(), |_| panic_any(InjectedPanic));
        }))
        .expect_err("operation panic unwinds");
        assert!(panic.is::<InjectedPanic>());
        let polled = outer.poll(&mut driving);
        assert!(matches!(
            polled,
            Poll::Ready(CloseReason::Aborted(AbortCause::Panicked))
        ));
        assert!(matches!(
            poll_now(handle.closed()),
            Poll::Ready(CloseReason::Aborted(AbortCause::Panicked))
        ));
    }

    // 3) Poll panic after first_close followed by drop keeps first_close.
    {
        let Connected {
            server,
            mut driving,
            outer,
            link,
        } = connected_server();
        let handle = Handle::new(Rc::clone(&server)).unwrap();
        events::on_close(Role::Server, || panic_any(InjectedPanic));
        common::end_link(&link);
        let panic = catch_unwind(AssertUnwindSafe(|| outer.poll(&mut driving)))
            .expect_err("close observer panic unwinds through shared poll");
        assert!(panic.is::<InjectedPanic>());
        drop(driving);
        let Poll::Ready(reason) = poll_now(handle.closed()) else {
            panic!("handle.closed() should be ready after dropping panicked driver");
        };
        assert!(is_link_end(&reason), "expected first_close, got {reason:?}");
        let kept = server
            .with(ended::closed)
            .expect("state retains the first close");
        assert!(is_link_end(&kept));
    }
}

#[test]
fn operate_named_distinguishes_normal_completion_from_an_unwound_operation() {
    // 1) After normal completion, operate_named returns Err(OperateError::Ended) without calling f.
    {
        let Connected {
            server,
            mut driving,
            outer,
            link,
        } = connected_server();
        common::end_link(&link);
        assert!(outer.poll(&mut driving).is_ready());
        let mut called = false;
        let res = server.with(|driver| {
            driver.operate_named(|_| {
                called = true;
            })
        });
        assert_eq!(res, Err(OperateError::Ended));
        assert!(!called);
    }

    // An unwinding operation publishes its cause before any later entry.
    {
        let Connected {
            server,
            mut driving,
            ..
        } = connected_server();
        let retained = retained(&mut driving);
        let panic = catch_unwind(AssertUnwindSafe(|| {
            let _ = driving.operate(&root(), |_| panic_any(InjectedPanic));
        }))
        .expect_err("operation panic unwinds through driver");
        assert!(panic.is::<InjectedPanic>());
        assert!(matches!(
            retained.closed(),
            Some(CloseReason::Aborted(AbortCause::Panicked))
        ));

        let mut called = false;
        let res = server.with(|driver| {
            driver.operate_named(|_| {
                called = true;
            })
        });
        assert_eq!(res, Err(OperateError::Panicked));
        assert!(!called);
        assert!(matches!(
            retained.closed(),
            Some(CloseReason::Aborted(AbortCause::Panicked))
        ));
    }
}

thread_local! {
    static PROBE_SERVER: RefCell<Option<SharedServer>> = const { RefCell::new(None) };
    static AUTHORIZE_COUNT: Cell<usize> = const { Cell::new(0) };
    static AUTHORIZE_PANIC: Cell<bool> = const { Cell::new(false) };
}

struct ProbeAuthCap;

impl Capability for ProbeAuthCap {
    type Needs = List0;
    type Object<'a, I: Pos> = ();

    fn assemble<'a, I: Pos>(_: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {}
}

impl AuthorizedCapability for ProbeAuthCap {
    fn proof(_: nitori_driver::driver::AuthorizeToken<Self>) -> List0 {
        PROBE_SERVER.with_borrow(|server| {
            if let Some(server) = server {
                assert!(
                    server.try_borrow_mut().is_ok(),
                    "authorization ran inside the borrow"
                );
            }
        });
        AUTHORIZE_COUNT.with(|count| count.set(count.get() + 1));
        if AUTHORIZE_PANIC.with(Cell::get) {
            panic!("probe authorization rejected");
        }
        List0
    }
}

#[test]
fn ended_loans_still_execute_authorize_before_entering_ended_branch() {
    let Connected {
        server,
        mut driving,
        outer,
        link,
    } = connected_server();
    let handle = Handle::new(Rc::clone(&server)).unwrap();
    let Poll::Ready(Ok(layer)) = poll_now(handle.established()) else {
        panic!("established layer expected");
    };

    // Live branches work.
    assert!(handle.lend_connection::<Cap<ProbeAuthCap>, (), _>(|loan| {
        matches!(loan, ConnectionLoan::Live(()))
    }));
    assert!(
        layer
            .reach()
            .lend_layer::<Cap<ProbeAuthCap>, (), _>(|loan| { matches!(loan, LayerLoan::Live(())) })
    );

    // End the connection.
    common::end_link(&link);
    assert!(outer.poll(&mut driving).is_ready());

    // Ended branches still execute N::authorize before entering Ended.
    AUTHORIZE_COUNT.with(|count| count.set(0));
    AUTHORIZE_PANIC.with(|p| p.set(false));

    assert!(handle.lend_connection::<Cap<ProbeAuthCap>, (), _>(|loan| {
        matches!(loan, ConnectionLoan::Ended(ended) if is_link_end(&ended.reason))
    }));
    assert!(
        handle.lend_connection_with::<Cap<ProbeAuthCap>, (), _>((), (), |loan| {
            matches!(loan, ConnectionLoan::Ended(ended) if is_link_end(&ended.reason))
        })
    );
    assert!(layer.reach().lend_layer::<Cap<ProbeAuthCap>, (), _>(|loan| {
        matches!(loan, LayerLoan::Ended(ended) if matches!(&ended.end, LayerEnd::ConnectionClosed(r) if is_link_end(r)))
    }));
    assert!(
        layer
            .reach()
            .lend_layer_with::<Cap<ProbeAuthCap>, (), _>((), (), |loan| {
                matches!(loan, LayerLoan::Ended(ended) if matches!(&ended.end, LayerEnd::ConnectionClosed(r) if is_link_end(r)))
            })
    );
    assert_eq!(AUTHORIZE_COUNT.with(Cell::get), 4);

    // If N::authorize panics, it aborts before the Ended closure runs.
    AUTHORIZE_PANIC.with(|p| p.set(true));
    let check_panics = |op: fn(&Handle, &EstablishedLayerHandle<SharedServer>)| {
        let panic = catch_unwind(AssertUnwindSafe(|| op(&handle, &layer)))
            .expect_err("authorization should reject the operation");
        assert_eq!(
            panic.downcast_ref::<&str>(),
            Some(&"probe authorization rejected")
        );
    };
    check_panics(|h, _| {
        h.lend_connection::<Cap<ProbeAuthCap>, (), _>(|_| unreachable!("must authorize first"));
    });
    check_panics(|h, _| {
        h.lend_connection_with::<Cap<ProbeAuthCap>, (), _>((), (), |_| {
            unreachable!("must authorize first")
        });
    });
    check_panics(|_, l| {
        l.reach()
            .lend_layer::<Cap<ProbeAuthCap>, (), _>(|_| unreachable!("must authorize first"));
    });
    check_panics(|_, l| {
        l.reach()
            .lend_layer_with::<Cap<ProbeAuthCap>, (), _>((), (), |_| {
                unreachable!("must authorize first")
            });
    });
    AUTHORIZE_PANIC.with(|p| p.set(false));
}

#[test]
fn rejected_proofs_leave_the_connection_live_even_for_a_replaced_layer() {
    let Connected {
        server,
        mut driving,
        outer,
        link,
    } = connected_server();
    let handle = Handle::new(server.clone()).unwrap();
    let Poll::Ready(Ok(layer)) = poll_now(handle.established()) else {
        panic!("established layer expected");
    };
    let reach = layer.reach();
    let reject = |op: &mut dyn FnMut()| {
        PROBE_SERVER.replace(Some(server.clone()));
        AUTHORIZE_COUNT.set(0);
        AUTHORIZE_PANIC.set(true);
        let result = catch_unwind(AssertUnwindSafe(op));
        AUTHORIZE_PANIC.set(false);
        PROBE_SERVER.take();
        let panic = result.expect_err("authority rejection must escape even a fallible loan");
        assert_eq!(
            panic.downcast_ref::<&str>(),
            Some(&"probe authorization rejected")
        );
        assert_eq!(AUTHORIZE_COUNT.get(), 1);
        assert!(
            handle.lend_connection::<Cap<ProbeAuthCap>, (), _>(|loan| matches!(
                loan,
                ConnectionLoan::Live(())
            ))
        );
    };
    reject(&mut || {
        let _ =
            driving.lend_authorized::<_, Cap<ProbeAuthCap>, ()>(&root(), (), |_| unreachable!());
    });
    reject(&mut || {
        let _ = driving.lend::<_, Cap<ProbeAuthCap>, ()>(&root(), |_| unreachable!());
    });
    reject(&mut || {
        handle.lend_connection_with::<Cap<ProbeAuthCap>, (), ()>((), (), |_| unreachable!());
    });
    reject(&mut || {
        handle.lend_connection::<Cap<ProbeAuthCap>, (), ()>(|_| unreachable!());
    });
    for replaced in [false, true] {
        if replaced {
            request(&mut driving, ConnectionRequest::test_rebuild_established());
            assert_ne!(latest_layer(&mut driving).unwrap(), reach.id());
        }
        reject(&mut || {
            reach.lend_layer::<Cap<ProbeAuthCap>, (), ()>(|_| unreachable!());
        });
        reject(&mut || {
            reach.lend_layer_with::<Cap<ProbeAuthCap>, (), ()>((), (), |_| unreachable!());
        });
        reject(&mut || {
            let _ =
                reach.try_lend_layer_with::<Cap<ProbeAuthCap>, (), ()>((), (), |_| unreachable!());
        });
        assert!(outer.poll(&mut driving).is_pending());
    }
    common::end_link(&link);
    assert!(matches!(outer.poll(&mut driving), Poll::Ready(reason) if is_link_end(&reason)));
}
