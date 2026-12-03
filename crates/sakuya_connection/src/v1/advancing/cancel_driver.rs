//! Cancel the native handshake after the connection records why it closed.

use futures_util::future::{AbortHandle, AbortRegistration};
use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    need::{Pos, Ref, View},
    react::Reaction,
};
use nitori_hetero::list::{List, list_pat};

use crate::{
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, FindPartStart, part_start},
    v1::{Choices, DriverConnectionArgs, Part, component_events::CloseReasonWritten},
};

pub(in crate::v1) struct HandshakeCancellationStart {
    handle: Option<AbortHandle>,
    registration: Option<AbortRegistration>,
}

impl HandshakeCancellationStart {
    pub(in crate::v1) fn new() -> Self {
        let (handle, registration) = AbortHandle::new_pair();
        Self {
            handle: Some(handle),
            registration: Some(registration),
        }
    }

    pub(super) fn take_registration(&mut self) -> AbortRegistration {
        self.registration
            .take()
            .expect("the handshake advances in one call")
    }
}

/// The connection's handle for cancelling its one advancing call.
#[derive(nitori_driver::id::Numbered)]
pub struct HandshakeCancellation(AbortHandle);

impl HandshakeCancellation {
    test_util_pub! {
        /// Request cancellation of the handshake call.
        pub fn cancel(&self) {
            self.0.abort();
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for HandshakeCancellation
where
    T: Choices,
    P: LogicalPathKeys + FindPartStart<Part, T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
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

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for HandshakeCancellation
where
    T: Choices,
    P: LogicalPathKeys + FindPartStart<Part, T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

/// Stop advancing the handshake when the connection closes.
pub struct CancelHandshake;

#[nitori_driver::export_needs(export)]
impl Reaction<CloseReasonWritten> for CancelHandshake {
    type Needs = List![Ref<HandshakeCancellation>];

    fn run<I: Pos>(list_pat![cancellation]: View<'_, Self::Needs, I>, _: ()) {
        cancellation.cancel();
    }
}
