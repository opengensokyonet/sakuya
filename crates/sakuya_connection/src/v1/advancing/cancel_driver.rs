//! Cancel the native handshake after the connection records why it closed.

use frunk_core::{HList, hlist_pat};
use futures_util::future::AbortHandle;
#[cfg(feature = "test-util")]
use futures_util::future::AbortRegistration;
use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    need::{Pos, Ref, View},
    react::Reaction,
};

use crate::{
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, FindPartStart, part_start},
    v1::{Choices, DriverConnectionArgs, Part, component_events::CloseReasonWritten},
};

pub(in crate::v1) struct HandshakeCancellationStart {
    handle: Option<AbortHandle>,
    #[cfg(feature = "test-util")]
    registration: Option<AbortRegistration>,
}

impl HandshakeCancellationStart {
    pub(in crate::v1) fn new() -> Self {
        let (handle, registration) = AbortHandle::new_pair();
        #[cfg(not(feature = "test-util"))]
        drop(registration);
        Self {
            handle: Some(handle),
            #[cfg(feature = "test-util")]
            registration: Some(registration),
        }
    }

    #[cfg(feature = "test-util")]
    pub(super) fn take_registration(&mut self) -> AbortRegistration {
        self.registration
            .take()
            .expect("the handshake advances in one call")
    }
}

/// The connection's handle for cancelling its one advancing call.
#[derive(nitori_driver::id::Numbered)]
pub struct HandshakeCancellation(AbortHandle);

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>> for HandshakeCancellation
where
    T: Choices,
    P: LogicalPathKeys + FindPartStart<Part, T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        start: &mut ConnectionStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        let start = part_start::<Part, T, P>(start);
        Self(
            start
                .handshake_cancellation
                .handle
                .take()
                .expect("the root is built once"),
        )
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>> for HandshakeCancellation
where
    T: Choices,
    P: LogicalPathKeys + FindPartStart<Part, T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

/// Stop advancing the handshake when the connection closes.
pub struct CancelHandshake;

impl Reaction<CloseReasonWritten> for CancelHandshake {
    type Needs = HList![Ref<HandshakeCancellation>];

    fn run<I: Pos>(hlist_pat![cancellation]: View<'_, Self::Needs, I>, _: ()) {
        cancellation.0.abort();
    }
}
