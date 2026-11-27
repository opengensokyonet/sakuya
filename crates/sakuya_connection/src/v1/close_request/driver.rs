//! The application's close request and whether the link accepted a datagram.

use frunk_core::hlist::HNil;
use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Pos, View},
};

use crate::{
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{Choices, DriverConnectionArgs, Part, common_choices::ApplicationErrorOf},
};

use super::{CloseRequestCell, DatagramAcceptance};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct CloseRequestCell;
    #[derive(nitori_driver::id::Numbered)]
    pub struct DatagramAcceptance;
}

impl<A> Numbered for CloseRequestCell<A> {
    type Number = <number::CloseRequestCell as Numbered>::Number;
}

impl Numbered for DatagramAcceptance {
    type Number = <number::DatagramAcceptance as Numbered>::Number;
}

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for CloseRequestCell<ApplicationErrorOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        args: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, HNil, I>,
    ) -> Self {
        args.common.close_request.clone()
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for CloseRequestCell<ApplicationErrorOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>> for DatagramAcceptance
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, HNil, I>,
    ) -> Self {
        Self::NoneAccepted
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>> for DatagramAcceptance
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[cfg(feature = "test-util")]
mod application {
    use core::task::{Context, Poll};
    use std::sync::Arc;

    use frunk_core::{HList, hlist_pat};
    use nitori_driver::{
        need::{Cap, Mut, Plus, PlusView, Ref, Requests},
        request::NodeRequest,
        structure::KeyAddress,
    };
    use sakuya_stream_v1::connection::CloseReason;
    use sakuya_wire_v1::role::Role;

    use crate::{
        error::ConnectionErrorsOf,
        kind::ConnectionRequest,
        v1::{
            CloseCauseOf,
            close::{CloseReasonRecord, LocalCloseCause},
            common_choices::CommonSide,
            component_events::CloseReasonWritten,
        },
    };

    use super::*;

    type Root<T, P> = kind::Connection<T, P>;
    type Cell<T> = Ref<CloseRequestCell<ApplicationErrorOf<T>>>;
    type Record<T, P> = HList![
        Mut<CloseReasonRecord<CloseCauseOf<T, P>>>,
        Ref<DatagramAcceptance>
    ];
    type End<T, P> = Requests<NodeRequest<Root<T, P>, Root<T, P>>>;
    type Apply<T, P> = HList![Cell<T>, Record<T, P>, Cap<CloseReasonWritten>, End<T, P>];

    /// The close request and its effects, taken before a driver poll.
    pub type ApplicationCloseNeeds<T, P> = Plus<Apply<T, P>>;

    /// Consume the first application close request before polling the driver.
    /// If a client has sent nothing, end the connection in the same operation.
    pub fn poll_application_close<T, P, I: Pos>(
        mut needs: PlusView<'_, Apply<T, P>, I>,
        cx: &mut Context<'_>,
    ) where
        T: Choices,
        P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    {
        let Poll::Ready(error) = needs.take::<Cell<T>, _>().poll_take(cx) else {
            return;
        };
        let end_at_once = {
            let hlist_pat![reason, acceptance] = needs.take::<Record<T, P>, _>();
            if reason.is_written() {
                return;
            }
            let written = reason.record(CloseReason::Local(Arc::new(
                LocalCloseCause::Application(error),
            )));
            debug_assert!(written.is_some());
            <T::Side as CommonSide>::ROLE == Role::Client
                && *acceptance == DatagramAcceptance::NoneAccepted
        };
        needs.take::<Cap<CloseReasonWritten>, _>().fire(());
        if end_at_once {
            needs.take::<End<T, P>, _>().push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::EndConnection,
            ));
        }
    }
}

#[cfg(feature = "test-util")]
pub use application::{ApplicationCloseNeeds, poll_application_close};
