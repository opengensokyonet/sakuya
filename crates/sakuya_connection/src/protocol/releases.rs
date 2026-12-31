//! Values retained until their own enclosing connection borrows return.
//! A later concurrent borrow never delays retirement of an earlier borrow.
use crate::connection_driver::Retained;
use nitori_sync::unwinding::Steps;
use smallvec::SmallVec;

/// A connection-local retirement queue. The value type determines whether
/// the queue can cross threads, including for local endpoint handles.
#[doc(hidden)]
#[derive(Debug)]
pub struct Releases<T>(Retained<Pending<T>>);

struct Pending<T> {
    active: SmallVec<[Borrow<T>; 3]>,
}
struct Borrow<T> {
    id: u64,
    retired: Vec<T>,
}
impl<T> Default for Pending<T> {
    fn default() -> Self {
        Self {
            active: SmallVec::new(),
        }
    }
}
impl<T> Default for Releases<T> {
    fn default() -> Self {
        Self(Retained::new())
    }
}
impl<T> Clone for Releases<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}
impl<T> Releases<T> {
    /// Retire this value through the connection when removed.
    pub fn protect(&self, value: T) -> Retired<T> {
        Retired {
            value: Some(value),
            releases: self.clone(),
        }
    }
    pub(crate) fn hold(&self) -> ReleaseHold<T> {
        let id = self.0.lend_filled(|pending| {
            let id = pending
                .active
                .last()
                .map_or(Some(0), |entry| entry.id.checked_add(1))
                .expect("release borrow identifiers exhausted");
            pending.active.push(Borrow {
                id,
                retired: Vec::new(),
            });
            id
        });
        ReleaseHold {
            releases: self.clone(),
            id,
        }
    }
    /// Run a nested test loan without acquiring a connection lock.
    #[cfg(feature = "test-util")]
    pub fn with_loan<R>(&self, op: impl FnOnce() -> R) -> R {
        let _guard = self.hold();
        op()
    }
    pub(super) fn retire(&self, value: T) {
        let mut value = Some(value);
        self.0.lend_filled(|pending| {
            if let Some(owner) = pending.active.last_mut() {
                owner.retired.extend(value.take());
            }
        });
    }
}

pub(crate) struct ReleaseHold<T> {
    releases: Releases<T>,
    id: u64,
}
impl<T> Drop for ReleaseHold<T> {
    fn drop(&mut self) {
        let ready = self.releases.0.lend_filled(|pending| {
            let at = pending
                .active
                .iter()
                .position(|entry| entry.id == self.id)
                .expect("each release hold exits once");
            let mut leaving = pending.active.remove(at);
            if at > 0 {
                pending.active[at - 1].retired.append(&mut leaving.retired);
            }
            leaving.retired
        });
        let mut batch = Steps::new();
        for value in ready {
            batch.run(|| drop(value));
        }
    }
}

/// An identity whose destructor runs outside its connection's loan.
#[doc(hidden)]
#[derive(Debug)]
pub struct Retired<T> {
    value: Option<T>,
    releases: Releases<T>,
}
impl<T> core::ops::Deref for Retired<T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.value.as_ref().expect("live value")
    }
}
impl<T> Drop for Retired<T> {
    fn drop(&mut self) {
        if let Some(value) = self.value.take() {
            self.releases.retire(value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, rc::Rc};

    struct Counted(Rc<Cell<usize>>);
    impl Drop for Counted {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    #[test]
    fn earlier_release_hold_drops_retired_values_before_later_hold_ends() {
        let drops = Rc::new(Cell::new(0));
        let releases = Releases::default();
        let first = releases.hold();
        drop(releases.protect(Counted(Rc::clone(&drops))));
        let second = releases.hold();
        assert_eq!(drops.get(), 0);
        drop(first);
        assert_eq!(drops.get(), 1);
        drop(second);
        assert_eq!(drops.get(), 1);
    }
}
