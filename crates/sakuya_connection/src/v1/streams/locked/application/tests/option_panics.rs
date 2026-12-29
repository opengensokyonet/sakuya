use super::*;
use nitori_call::Receiver;
use nitori_io::{LentOutcome, Write, WriteLent};

thread_local! {
    static PANIC_URGENCY:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};
    static PANIC_CLONE:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};
    static PANIC_DEFAULT:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};
}
#[derive(Debug, PartialEq)]
struct Parameter {
    fail: bool,
    drops: Option<std::rc::Rc<std::cell::Cell<usize>>>,
}
impl Default for Parameter {
    fn default() -> Self {
        assert!(!PANIC_DEFAULT.take(), "default marker");
        Self {
            fail: false,
            drops: None,
        }
    }
}
impl Clone for Parameter {
    fn clone(&self) -> Self {
        assert!(!self.fail && !PANIC_CLONE.get(), "marker clone");
        Self {
            fail: false,
            drops: self.drops.clone(),
        }
    }
}
impl Drop for Parameter {
    fn drop(&mut self) {
        if let Some(drops) = &self.drops {
            drops.set(drops.get() + 1);
        }
    }
}
impl SendUrgency for Parameter {
    fn urgency(&self) -> Urgency {
        assert!(!PANIC_URGENCY.get(), "urgency");
        Urgency::default()
    }
}
type CustomSet = LockedStreamSet<(), Ticket, Intake, Rfc9000StreamResets, Parameter>;
type CustomWriter = WriterOf<(), Ticket, Rfc9000StreamResets, Parameter, Intake, NoEvents>;
type Options = SendOptions<Parameter, AnyActiveLinkPath>;
fn writers() -> [CustomWriter; 4] {
    let (source, _, _, _) = client_with_budget(
        10000,
        10000,
        fixed(2 * (10 + SharedSendBufferBudget::PIECE_OVERHEAD)),
    );
    let mut set = <CustomSet as StreamSet<(), TestTypes, Rfc9000StreamResets>>::new(
        source.shared.facts,
        source.shared.config,
        NoEvents,
        Intake::default(),
    );
    let lender = ShareLender(set.shared.clone());
    std::array::from_fn(|_| {
        <CustomSet as ApplicationStreams<_, (), kasen_handshake::role::Client>>::try_open_uni(
            &mut set,
            &mut (),
            &lender,
        )
        .unwrap()
    })
}

#[test]
fn option_preparation_panic_passes_the_budget_turn() {
    for fault in 0..4 {
        let [mut first, mut retained, mut next, mut last] = writers();
        let (a, wa) = counting();
        let (b, wb) = counting();
        let write = |writer: &mut CustomWriter, waker: &Waker| {
            let mut view = pin!(Pin::new(writer).view());
            <CustomWriter as Write<()>>::poll_write(
                view.as_mut(),
                &mut Context::from_waker(waker),
                &mut &b"0123456789"[..],
                &(),
            )
        };
        assert!(matches!(
            write(&mut first, Waker::noop()),
            Poll::Ready(Ok(Some(_)))
        ));
        // Keep a second piece charged: releasing the entire budget
        // broadcasts to everybody and masks a missed handoff.
        assert!(matches!(
            write(&mut retained, Waker::noop()),
            Poll::Ready(Ok(Some(_)))
        ));
        assert!(write(&mut next, &wa).is_pending());
        assert!(write(&mut last, &wb).is_pending());
        first.reset(ApplicationErrorCode::new(v(1))).unwrap();
        assert_eq!((a.count(), b.count()), (1, 0));
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if fault >= 2 {
                    FAIL_CLONE.set(fault == 2);
                    FAIL_HOLD.set(fault == 3);
                    let _ = write(&mut next, &wa);
                } else if fault == 1 {
                    PANIC_DEFAULT.set(true);
                    let view = pin!(Pin::new(&mut next).view());
                    let _ = <CustomWriter as WriteLent<Options>>::poll_write_lent(
                        view,
                        &mut Context::from_waker(&wa),
                        NonZeroUsize::MIN,
                        |_| Err::<Filled<(), Options>, _>(()),
                    );
                } else {
                    let param = Parameter {
                        fail: true,
                        drops: None,
                    };
                    *next.send_options_mut() = SendOptions::new(param, AnyActiveLinkPath);
                    let _ = write(&mut next, &wa);
                }
            }))
            .is_err()
        );
        FAIL_CLONE.set(false);
        FAIL_HOLD.set(false);
        assert_eq!(b.count(), 1);
        assert!(matches!(write(&mut last, &wb), Poll::Ready(Ok(Some(_)))));
    }
}

#[test]
fn not_kept_drops_options_before_return() {
    let [mut writer, ..] = writers();
    let mut view = pin!(Pin::new(&mut writer).view());
    for n in [0, 2] {
        let drops = std::rc::Rc::new(std::cell::Cell::new(0));
        let outcome = <CustomWriter as WriteLent<Options>>::poll_write_lent(
            view.as_mut(),
            &mut Context::from_waker(Waker::noop()),
            NonZeroUsize::MIN,
            |buf| {
                buf.buffer().get_mut().put_bytes(7, n);
                let marker = Parameter {
                    fail: false,
                    drops: Some(drops.clone()),
                };
                Ok::<_, ()>(Filled {
                    value: (),
                    options: SendOptions::new(marker, AnyActiveLinkPath),
                })
            },
        );
        assert!(matches!(
            outcome,
            Poll::Ready(Ok(Some(LentOutcome::NotKept(()))))
        ));
        assert_eq!(drops.get(), 1);
    }
}

#[test]
fn reported_short_write_never_closes_at_zero_on_urgency_panic() {
    check_failed_return(false);
}
#[test]
fn failed_return_resets_waiting_data_before_pending_close() {
    check_failed_return(true);
}
fn check_failed_return(waiting: bool) {
    let [w, ..] = writers();
    let mut writer = IntoShared::<nitori_sync::LocalShare>::into_shared(w);
    let mut closer = writer.clone();
    if waiting {
        let mut view = pin!(Pin::new(&mut writer).view());
        let result = <<CustomWriter as IntoShared<nitori_sync::LocalShare>>::Shared as Write<
                (),
            >>::poll_write(
                view.as_mut(),
                &mut Context::from_waker(Waker::noop()),
                &mut &b"abcdef"[..],
                &(),
            );
        assert!(matches!(result,Poll::Ready(Ok(Some(segment))) if segment.count.get()==6));
    }
    assert_eq!(
        closer
            .share
            .part
            .lock()
            .sender
            .next_segment(&AnyActiveLinkPath)
            .map(|s| s.len),
        waiting.then_some(6)
    );
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut view = pin!(Pin::new(&mut writer).view());
        let result = <<CustomWriter as IntoShared<nitori_sync::LocalShare>>::Shared as Write<
                (),
            >>::poll_write(
                view.as_mut(),
                &mut Context::from_waker(Waker::noop()),
                &mut &b"123456"[..],
                &(),
            );
        assert!(matches!(result,Poll::Ready(Ok(Some(segment))) if segment.count.get()==6));
        closer.close().unwrap();
        PANIC_URGENCY.set(true);
    }));
    PANIC_URGENCY.set(false);
    assert!(result.is_err());
    let end = closer.share.part.lock();
    assert!(matches!(
        end.sender.end_state(),
        sakuya_stream_v1::send::SendEndState::Reset {
            source: sakuya_stream_v1::send::EndSource::Policy,
            ..
        }
    ));
    assert!(end.sender.next_segment(&AnyActiveLinkPath).is_none());
    assert!(!end.sender.is_closing());
    assert_eq!(closer.share.shared.send_buffer_budget.used(), 0);
}

#[test]
fn default_fill_prepares_before_consumption_and_reuses_marker() {
    let [mut writer, ..] = writers();
    let mut view = pin!(Pin::new(&mut writer).view());
    let consumed = std::cell::Cell::new(0);
    let mut fill = || {
        <CustomWriter as WriteLent<()>>::poll_write_lent(
            view.as_mut(),
            &mut Context::from_waker(Waker::noop()),
            NonZeroUsize::MIN,
            |buf| {
                consumed.set(consumed.get() + 1);
                buf.buffer().get_mut().put_u8(7);
                Ok::<_, ()>(Filled {
                    value: (),
                    options: (),
                })
            },
        )
    };
    PANIC_CLONE.set(true);
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(&mut fill)).is_err());
    assert_eq!(consumed.get(), 0);
    PANIC_CLONE.set(false);
    assert!(matches!(
        fill(),
        Poll::Ready(Ok(Some(LentOutcome::Kept(_))))
    ));
    PANIC_CLONE.set(true);
    assert!(matches!(
        fill(),
        Poll::Ready(Ok(Some(LentOutcome::Kept(_))))
    ));
    PANIC_CLONE.set(false);
    assert_eq!(consumed.get(), 2);
}

#[test]
fn persistent_parameter_clone_after_fill_cannot_discard_the_write() {
    let [mut writer, ..] = writers();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let view = pin!(Pin::new(&mut writer).view());
        let outcome = <CustomWriter as WriteLent<()>>::poll_write_lent(
            view,
            &mut Context::from_waker(Waker::noop()),
            NonZeroUsize::MIN,
            |buf| {
                buf.buffer().get_mut().put_u8(19);
                PANIC_CLONE.set(true);
                Ok::<_, ()>(Filled {
                    value: (),
                    options: (),
                })
            },
        );
        assert!(matches!(
            outcome,
            Poll::Ready(Ok(Some(LentOutcome::Kept(_))))
        ));
    }));
    PANIC_CLONE.set(false);
    // The strategy needs its own copy for publication after commit.
    assert_eq!(
        result.unwrap_err().downcast_ref::<&str>(),
        Some(&"marker clone")
    );
    writer.close().unwrap();
    let mut end = writer.share.part.lock();
    assert_eq!(end.sender.end_state().final_size(), Some(v(1)));
    assert_eq!(
        end.sender
            .select(&AnyActiveLinkPath, 10)
            .unwrap()
            .bytes
            .as_ref(),
        [19]
    );
}
