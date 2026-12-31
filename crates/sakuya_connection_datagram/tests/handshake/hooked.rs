//! A shared connection that runs a hook each time a borrow of it ends, as
//! another task would that runs in between.

use std::{cell::RefCell, rc::Rc};

use nitori_sync::SharedState;

/// What runs after a borrow.
type Hook<'a> = Box<dyn FnMut() + 'a>;

/// The connection `S`, with the hook its clones share.
#[derive(Clone)]
pub(super) struct Hooked<'a, S> {
    connection: S,
    hook: Rc<RefCell<Option<Hook<'a>>>>,
}

impl<'a, S> Hooked<'a, S> {
    /// `connection`, with no hook yet.
    pub(super) fn new(connection: S) -> Self {
        Self {
            connection,
            hook: Rc::default(),
        }
    }

    /// From now on `hook` runs after each borrow, once the connection was
    /// let go; its own borrows run none.
    pub(super) fn after_each_borrow(&self, hook: impl FnMut() + 'a) {
        self.hook.replace(Some(Box::new(hook)));
    }

    /// `hook` runs after the next borrow alone.
    pub(super) fn after_the_next_borrow(&self, hook: impl FnOnce() + 'a) {
        let mut hook = Some(hook);
        self.after_each_borrow(move || {
            if let Some(hook) = hook.take() {
                hook();
            }
        });
    }

    /// No hook runs any more.
    pub(super) fn unhook(&self) {
        self.hook.replace(None);
    }
}

impl<S: SharedState> nitori_sync::MutState for Hooked<'_, S> {
    type State = S::State;

    fn with_mut<R>(&mut self, op: impl FnOnce(&mut Self::State) -> R) -> R {
        nitori_sync::SharedState::with(self, op)
    }
}

impl<S: SharedState> SharedState for Hooked<'_, S> {
    fn with<R>(&self, op: impl FnOnce(&mut S::State) -> R) -> R {
        let out = self.connection.with(op);
        let hook = self.hook.take();
        if let Some(mut hook) = hook {
            hook();
            self.hook.borrow_mut().get_or_insert(hook);
        }
        out
    }
}
