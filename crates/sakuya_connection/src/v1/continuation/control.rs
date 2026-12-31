//! Return control notifications before lending the component for its next
//! operation. The publisher outlives an early layer that QUIC replaces.

use super::Application;
use crate::{
    SAKUYA_AUTH,
    connection_driver::{ConnectionComposition, ConnectionEntry},
    error::ConnectionErrorsOf,
    v1::{
        Choices,
        close_request::DatagramAcceptance,
        component_events::SendIntentsChanged,
        send::SendTypes,
        send_planning::{HostSendStrategyTypes, PublisherOf, SendStrategyPublisher},
        streams::access::InDriver,
    },
};
use nitori_driver::{
    driver::Lend,
    need::{At, Fire, Mut, SequentialNeeds},
    nitori_hetero::{List, list},
    structure::KeyAddress,
};

/// The control operations of a component selected at a layer boundary.
/// The owner invokes this before accessing the component and before
/// returning from a poll. A lost publisher can only be used to observe
/// the end and release waiters, never to publish a new send intent.
pub trait Participant<T: Choices, P>
where
    SendTypes<T, P>: HostSendStrategyTypes,
{
    /// Whether this component has been selected for this layer, including
    /// a selection that has not constructed its state yet.
    const SELECTED: bool;

    /// State left for the application after the live component ends.
    type Retained = ();

    /// Lend a component's remaining records after the layer has ended.
    fn retained_mut(&mut self) -> Option<&mut Self::Retained> {
        None
    }

    /// Transfer remaining records when the driver releases the component.
    fn take_retained(&mut self) -> Option<Self::Retained> {
        None
    }

    /// Keep the most recent driver task while an application operation
    /// can make work available from outside a connection borrow.
    fn register(&mut self, _waker: &core::task::Waker) {}

    /// Apply outstanding control notifications in the order they arrived.
    /// With no publisher, consult the retained layer end if the tree has
    /// not delivered it yet. Another thread may still own the discarded tree.
    fn synchronize(&mut self, publisher: Option<&mut PublisherOf<T, P>>);
}

impl<T: Choices, P> Participant<T, P> for InDriver
where
    SendTypes<T, P>: HostSendStrategyTypes,
{
    const SELECTED: bool = false;
    fn synchronize(&mut self, _: Option<&mut PublisherOf<T, P>>) {}
}

type Notifications<T, P> = SequentialNeeds<
    List![
        Mut<SendStrategyPublisher<PublisherOf<T,P>>>,
        At<DatagramAcceptance,Fire<SendIntentsChanged>>,
    ],
>;

/// A pair that can receive all the controls this composition sends.
#[doc(hidden)]
pub trait Layer<C: ConnectionComposition> {
    type ExtensionRecords;
    fn records_mut(&mut self) -> Option<&mut Self::ExtensionRecords>;
    fn take_records(&mut self) -> Option<Self::ExtensionRecords>;
    fn register(&mut self, waker: &core::task::Waker);
    /// Apply what the layer notified its components of through its
    /// publisher. `false` once that is gone: the components are to be told
    /// the end with [`ended`](Self::ended) after the connection is let go.
    fn flush(&mut self, driver: &mut ConnectionEntry<'_, '_, '_, C>) -> bool;
    /// Tell the components the end of the layer, if it was recorded and
    /// they were not told yet.
    fn ended(&mut self);
}

impl<C, T, P, S, D> Layer<C> for Application<S, D>
where
    C: ConnectionComposition<Choices = T, Protocol = P>,
    T: Choices,
    P: ConnectionErrorsOf
        + crate::share::LogicalPathKeys
        + crate::start::PartStarts<T, P>
        + 'static,
    C::Driver: Lend<crate::kind::BeforeDraining<T, P>, Notifications<T, P>>,
    SendTypes<T, P>: HostSendStrategyTypes,
    PublisherOf<T, P>: 'static,
    S: Participant<T, P>,
    D: Participant<T, P>,
{
    type ExtensionRecords = D::Retained;
    fn records_mut(&mut self) -> Option<&mut Self::ExtensionRecords> {
        self.datagrams.retained_mut()
    }
    fn take_records(&mut self) -> Option<Self::ExtensionRecords> {
        self.datagrams.take_retained()
    }
    fn register(&mut self, waker: &core::task::Waker) {
        self.streams.register(waker);
        self.datagrams.register(waker);
    }
    fn flush(&mut self, driver: &mut ConnectionEntry<'_, '_, '_, C>) -> bool {
        if !S::SELECTED && !D::SELECTED {
            return true;
        }
        let mut applied = false;
        let _ = driver.lend_authorized::<_, Notifications<T, P>, _>(
            &KeyAddress::child::<crate::kind::BeforeDraining<T, P>, _>(()),
            list![SAKUYA_AUTH, SAKUYA_AUTH],
            |steps| {
                let (changed, notice) = steps.next(|publisher| {
                    self.streams.synchronize(Some(publisher.publisher_mut()));
                    self.datagrams.synchronize(Some(publisher.publisher_mut()));
                    applied = true;
                    publisher.take_changed().is_some()
                });
                if changed {
                    notice.next(|mut firing| firing.fire(()));
                }
            },
        );
        applied
    }
    fn ended(&mut self) {
        // Mark each component before telling it the end: if one panics while
        // finishing, `Current::drop` during unwind does not tell it a second
        // time (which would abort), while still telling any component that has
        // not had its turn yet.
        if !core::mem::replace(&mut self.streams_ended, true) {
            self.streams.synchronize(None);
        }
        if !core::mem::replace(&mut self.datagrams_ended, true) {
            self.datagrams.synchronize(None);
        }
    }
}
