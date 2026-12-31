//! One typed event queue per connection. Standalone sets own a queue too.
//! A guard lives in the synchronous lender, never in the shared state.
//! Only acquired scopes participate: a later concurrent scope cannot delay
//! or suppress events committed by an earlier scope.
use super::set_state::{Batch, Deferred};
use crate::{connection_driver::Retained, v1::events::SharedEvents};
use nitori_sync::unwinding::{Steps, catch};
use smallvec::SmallVec;
use std::collections::HashMap;

/// Typed pending batches shared by one connection and its stream sets.
pub struct Queue<E>(Option<Retained<Batches<E>>>);

impl<E> Clone for Queue<E> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

struct Batches<E> {
    active: SmallVec<[Borrow<E>; 3]>,
}
impl<E> Default for Batches<E> {
    fn default() -> Self {
        Self {
            active: SmallVec::new(),
        }
    }
}

struct Borrow<E> {
    id: u64,
    queues: HashMap<usize, usize>,
    pending: Vec<Drain<E>>,
    #[cfg(test)]
    callbacks: Vec<Box<dyn FnOnce() + Send>>,
}
impl<E> Borrow<E> {
    fn new(id: u64) -> Self {
        Self {
            id,
            queues: HashMap::new(),
            pending: Vec::new(),
            #[cfg(test)]
            callbacks: Vec::new(),
        }
    }

    fn merge(&mut self, incoming: Drain<E>) {
        let index = *self
            .queues
            .entry(incoming.queue_id)
            .or_insert(self.pending.len());
        if index == self.pending.len() {
            self.pending.push(incoming);
            return;
        }
        let target = &mut self.pending[index];
        target.must_drain |= incoming.must_drain;
        target.deliver_normal |= incoming.deliver_normal;
        if target.full.is_none() {
            target.full = incoming.full;
        }
        target.records.extend(incoming.records);
    }
}

struct Drain<E> {
    queue_id: usize,
    batch: Batch<E>,
    must_drain: bool,
    // Set when a nested or concurrent borrow exited normally and handed
    // its batch to an earlier enclosing borrow, so an outer panic or
    // unwind cannot suppress already-committed normal events.
    deliver_normal: bool,
    records: Vec<Deferred>,
    full: Option<Deferred>,
}

impl<E: SharedEvents> Queue<E> {
    pub(crate) fn new() -> Self {
        Self((E::ENABLED || cfg!(test)).then(Retained::new))
    }

    // The first batch owns the backlog Arc, so its address cannot be
    // reused while the queue index is live.
    pub(super) fn schedule(&self, id: usize, mut batch: Batch<E>) {
        let Some(state) = &self.0 else { return };
        let mut barrier = batch.barrier.take();
        let full = batch.full;
        let required = batch.must_drain;
        let mut next = Some(batch);
        let held = state.lend_filled(|pending| {
            let Some(owner) = pending.active.last_mut() else {
                return false;
            };
            let index = *owner.queues.entry(id).or_insert(owner.pending.len());
            if index == owner.pending.len() {
                owner.pending.push(Drain {
                    queue_id: id,
                    batch: next.take().expect("first batch"),
                    must_drain: false,
                    deliver_normal: false,
                    records: Vec::new(),
                    full: None,
                });
            }
            let drain = &mut owner.pending[index];
            drain.must_drain |= required;
            if full {
                // All omitted records use one counter for this queue.
                if drain.full.is_none() {
                    drain.full = barrier.take();
                }
            } else {
                drain.records.extend(barrier.take());
            }
            true
        });
        drop(barrier);
        if !held && !std::thread::panicking() {
            next.expect("standalone batch").deliver(false);
        }
    }

    pub(crate) fn scope(&self) -> Option<Scope>
    where
        E: 'static,
    {
        let state = self.0.as_ref()?.clone();
        let scope_id = state.lend_filled(|pending| {
            let id = pending
                .active
                .last()
                .map_or(Some(0), |entry| entry.id.checked_add(1))
                .expect("delivery scope identifiers exhausted");
            pending.active.push(Borrow::new(id));
            id
        });
        Some(Scope::new(move |required_only| {
            let normal_exit = !required_only && !std::thread::panicking();
            let ready = state.lend_filled(|pending| {
                let at = pending
                    .active
                    .iter()
                    .position(|entry| entry.id == scope_id)
                    .expect("each delivery scope exits once");
                let leaving = pending.active.remove(at);
                // At scheduling, every earlier live scope also protected these
                // batches. If one remains, hand them to the nearest earlier
                // scope while preserving normal-exit delivery intent. Later
                // concurrent entrants never inherit or delay earlier scopes.
                if at > 0 {
                    let target = &mut pending.active[at - 1];
                    #[cfg(test)]
                    target.callbacks.extend(leaving.callbacks);
                    for mut drain in leaving.pending {
                        if normal_exit {
                            drain.deliver_normal = true;
                        }
                        target.merge(drain);
                    }
                    None
                } else {
                    Some(leaving)
                }
            });
            let Some(ready) = ready else {
                return;
            };
            let mut steps = Steps::new();
            #[cfg(test)]
            for callback in ready.callbacks {
                steps.run(callback);
            }
            let unwinding = std::thread::panicking();
            for Drain {
                batch,
                records,
                full,
                must_drain,
                deliver_normal,
                ..
            } in ready.pending
            {
                drop((records, full));
                if !unwinding {
                    steps.run(|| batch.deliver(required_only && !must_drain && !deliver_normal));
                } else if deliver_normal {
                    // Already committed by a normal non-unwinding exit; run
                    // inside `Steps` (`catch_unwind`) so a failing observer
                    // cannot abort the active unwind.
                    steps.run(|| batch.deliver(false));
                }
            }
        }))
    }
}
#[cfg(test)]
impl<E> Queue<E> {
    pub(super) fn pending_drains(&self) -> usize {
        self.0.as_ref().map_or(0, |state| {
            state.lend_filled(|p| p.active.iter().map(|entry| entry.pending.len()).sum())
        })
    }
    pub(super) fn after_borrow(&self, callback: impl FnOnce() + Send + 'static) {
        let mut callback = Some(callback);
        self.0.as_ref().unwrap().lend_filled(|p| {
            if let Some(owner) = p.active.last_mut() {
                owner.callbacks.push(Box::new(callback.take().unwrap()));
            }
        });
        if let Some(callback) = callback {
            callback();
        }
    }
}

// Only the local guard erases E. The queue keeps its precise auto-traits.
#[must_use]
pub(crate) struct Scope(Option<Box<dyn FnOnce(bool)>>);
impl Scope {
    pub(crate) fn new(end: impl FnOnce(bool) + 'static) -> Self {
        Self(Some(Box::new(end)))
    }
    pub(crate) fn finish(mut self, required: bool) {
        self.0.take().expect("scope ends once")(required);
    }
}
impl Drop for Scope {
    fn drop(&mut self) {
        if let Some(end) = self.0.take() {
            end(false);
        }
    }
}

/// Unwind through the lender first. Retry mandatory drains outside the
/// borrow, preserving the original failure even if a receiver also fails.
pub(crate) fn within<R>(op: impl FnOnce(&mut Option<Scope>) -> R) -> R {
    let mut scope = None;
    let result = catch(|| op(&mut scope));
    let mut steps = Steps::new();
    if let Some(scope) = scope {
        steps.run(|| scope.finish(result.is_err()));
    }
    steps.finish_with(result)
}
