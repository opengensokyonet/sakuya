//! A synchronous connection borrow can nest inside an application slot.
//! The outermost scope releases the batches after all borrows have ended.
//! This queue is thread local because receivers may be single-threaded.
use std::{cell::RefCell, marker::PhantomData, rc::Rc};

use super::set_state::Deferred;
use std::collections::HashMap;

#[derive(Default)]
struct Batches {
    queues: HashMap<usize, usize>,
    pending: Vec<Drain>,
}

struct Drain {
    release: Box<dyn FnOnce(bool)>,
    must_drain: bool,
    // Each distinct record barrier protects an entry in the bounded
    // backlog. All omitted batches share a single counter per queue.
    records: Vec<Deferred>,
    full: Option<Deferred>,
}
impl Drain {
    fn retain(&mut self, barrier: Option<Deferred>, full: bool, must_drain: bool) {
        // Both the last return and layer end can be the queue's last drain.
        self.must_drain |= must_drain;
        if full {
            if self.full.is_none() {
                self.full = barrier;
            }
        } else {
            self.records.extend(barrier);
        }
    }
}

thread_local! {
    static BATCHES: RefCell<Option<Batches>> = const { RefCell::new(None) };
}

#[must_use]
pub(crate) struct Scope {
    outermost: bool,
    required_only: bool,
    local: PhantomData<Rc<()>>,
}

pub(crate) fn scope() -> Scope {
    Scope {
        outermost: BATCHES
            .try_with(|slot| {
                let mut slot = slot.borrow_mut();
                if slot.is_some() {
                    return false;
                }
                *slot = Some(Batches::default());
                true
            })
            .unwrap_or(false),
        local: PhantomData,
        required_only: false,
    }
}
impl Drop for Scope {
    fn drop(&mut self) {
        if self.outermost {
            let batches = BATCHES
                .try_with(|slot| slot.borrow_mut().take())
                .ok()
                .flatten()
                .unwrap_or_default();
            // Never enter host code from a destructor already unwinding.
            // Dropping the batches releases their barriers. Even a full
            // queue schedules another drain on its next publication.
            if std::thread::panicking() {
                return;
            }
            let mut first = None;
            for Drain {
                release,
                records,
                full,
                must_drain,
            } in batches.pending
            {
                drop((records, full));
                // Another thread may have finished this queue while our
                // barriers held it back. Decide under its lock after release.
                let only_if_final = self.required_only && !must_drain;
                if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    release(only_if_final)
                })) {
                    first.get_or_insert(payload);
                }
            }
            if let Some(payload) = first {
                std::panic::resume_unwind(payload);
            }
        }
    }
}

pub(super) fn schedule(
    queue: usize,
    barrier: Option<Deferred>,
    full: bool,
    must_drain: bool,
    release: impl FnOnce(bool) + 'static,
) {
    let mut now = Some((release, barrier));
    let _ = BATCHES.try_with(|slot| {
        let mut slot = slot.borrow_mut();
        if let Some(batch) = slot.as_mut() {
            let index = *batch.queues.entry(queue).or_insert(batch.pending.len());
            if index == batch.pending.len() {
                let (release, barrier) = now.take().expect("first drain");
                let mut drain = Drain {
                    release: Box::new(release),
                    must_drain: false,
                    records: Vec::new(),
                    full: None,
                };
                drain.retain(barrier, full, must_drain);
                batch.pending.push(drain);
            } else {
                let (_, barrier) = now.as_mut().expect("additional barrier");
                batch.pending[index].retain(barrier.take(), full, must_drain);
            }
        }
    });
    if let Some((release, barrier)) = now {
        drop(barrier);
        let no_scope = BATCHES
            .try_with(|slot| slot.borrow().is_none())
            .unwrap_or(true);
        if !std::thread::panicking() && no_scope {
            release(false);
        }
    }
}

#[cfg(test)]
pub(super) fn after_borrow(release: impl FnOnce() + 'static) {
    schedule(0, None, false, true, move |_| release())
}

#[cfg(test)]
pub(super) fn pending_drains() -> usize {
    BATCHES.with_borrow(|s| s.as_ref().map_or(0, |b| b.pending.len()))
}

#[inline]
pub(crate) fn connection_scope<C: crate::connection_driver::ConnectionComposition>() -> Option<Scope>
{
    use crate::v1::{SharedEventsOf, events::SharedEvents};
    SharedEventsOf::<C::Choices, C::Protocol>::ENABLED.then(scope)
}

/// Catch outside the outer borrow. A loan return may have inherited the
/// last drain of another connection. Run those retries with no unwind in
/// flight and preserve the original panic even if a receiver fails.
pub(crate) fn within<R>(scope: Option<Scope>, op: impl FnOnce() -> R) -> R {
    let Some(mut outer) = scope.filter(|scope| scope.outermost) else {
        return op();
    };
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(op)) {
        Ok(result) => result,
        Err(payload) => {
            outer.required_only = true;
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(outer)));
            std::panic::resume_unwind(payload);
        }
    }
}
