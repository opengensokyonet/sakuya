//! Construct and finish the connection driver's event receiver.

use core::marker::PhantomData;

use nitori_driver::{
    component::{ArgsOf, Build, Component, EndCause, PartList},
    id::Numbered,
    need::{Clock, Mut, Pos, Ref, View, WakerOf, Wakes},
    react::{NodeStarted, Reaction},
};

use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_wire_v1::{header::LongHeaderVersion as _, role::Role};

use crate::{
    clock::{ConnectionChoices, InstantOf},
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    kind::{self, ConnectionPriority},
    part::DriverPart,
    protocol::{InitialKeysOf, ProtocolList, VersionOf},
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, CloseCauseOf, DriverConnectionArgs, EventsOf, Part,
        close::{CloseReasonRecord, TransportClose},
        common_choices::CommonSide,
        component_events::CloseReasonWritten,
        keys::InitialKeySlot,
        keys::timer::{DiscardedPreviousKey, PreviousKeyDiscarded},
    },
};

use super::{ConnectionEventSink, ConnectionEvents, KeyChange};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct ConnectionEventSink;
}

/// Put the sink ahead of the connection's first calls in the ready queue.
#[doc(hidden)]
pub struct ScheduleConnectionStart<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::Connection<T, P>>> for ScheduleConnectionStart<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    EventsOf<T, P>: 'static,
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        WakerOf<ConnectionEventSink<EventsOf<T, P>>>,
        Wakes<ConnectionPriority>,
    ];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![waker, wakes]: View<'_, Self::Needs, I>,
        _: (),
    ) {
        if <EventsOf<T, P> as ConnectionEvents<InstantOf<T>>>::ENABLED {
            // The root starts during construction. A wake records startup at
            // poll time and precedes the calls of paths added to the root.
            wakes.wake(&waker, ConnectionPriority::StartOrClose);
        }
    }
}

/// Report the expiration of the previous 1-RTT receiving generation.
#[doc(hidden)]
pub struct ReportPreviousKeyDiscarded<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P: 'static> Reaction<PreviousKeyDiscarded<InstantOf<T>>>
    for ReportPreviousKeyDiscarded<T, P>
where
    T: Choices,
    EventsOf<T, P>: 'static,
{
    type Needs = Mut<ConnectionEventSink<EventsOf<T, P>>>;

    fn run<I: Pos>(sink: View<'_, Self::Needs, I>, key: DiscardedPreviousKey<InstantOf<T>>) {
        if let Some(events) = sink.active() {
            let peer: Role = <T::Side as CommonSide>::ROLE.peer();
            events.key_discarded(key.at, KeyChange::generation(peer, key.generation));
        }
    }
}

/// Reports the connection’s first close reason to its event sink.
pub struct ReportCloseReason<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<CloseReasonWritten> for ReportCloseReason<T, P>
where
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf + 'static,
    ConnectionErrorOf<P>: TransportClose,
    EventsOf<T, P>: 'static,
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<ConnectionEventSink<EventsOf<T, P>>>,
        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
        Clock<<T as ConnectionChoices>::Clock>,
    ];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![sink, record, clock]: View<'_, Self::Needs, I>,
        _: (),
    ) {
        if let Some(reason) = record.reason() {
            sink.record_written(clock.now(), || crate::v1::connection_closed_event(reason));
        }
    }
}

impl<X> Numbered for ConnectionEventSink<X> {
    type Number = <number::ConnectionEventSink as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for ConnectionEventSink<EventsOf<T, P>>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    EventsOf<T, P>: 'static,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        args: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        let mut sink = super::configured_event_sink(&args.common);
        sink.start_versions.clone_from(&args.start_versions);
        sink
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for ConnectionEventSink<EventsOf<T, P>>
where
    T: Choices,
    P: ProtocolList + LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    ConnectionErrorOf<P>: TransportClose,
    L: PartList<L>,
    EventsOf<T, P>: 'static,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<ConnectionEventSink<EventsOf<T, P>>>,
        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
        Clock<<T as ConnectionChoices>::Clock>,
        Ref<InitialKeySlot<InitialKeysOf<T::Crypto, P>>>,
    ];

    fn wake<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![sink, _, clock, keys]: View<'_, Self::Needs, I>,
    ) {
        sink.poll_began(clock.now(), keys.original_version().version());
    }

    fn end<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![sink, record, clock, _]: View<'_, Self::Needs, I>,
        cause: EndCause<'_, ()>,
    ) {
        if <EventsOf<T, P> as ConnectionEvents<InstantOf<T>>>::ENABLED {
            if matches!(cause, EndCause::Dropped) {
                let reason = record.reason_at_end();
                sink.future_dropped::<InstantOf<T>>(crate::v1::connection_closed_event(&reason));
            }
            sink.node_ended(clock.now());
        }
    }
}
