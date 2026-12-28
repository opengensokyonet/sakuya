//! Sharing the handles of a stream's parts, and what they tell of themselves:
//! whether they are the only ones, and the stream's ID.

use alloc::sync::Arc;
use core::marker::PhantomData;

use nitori_sync::{IntoShared, IsExclusive, LocalShare, SatisfiesShare, SendShare, SyncShare};
use sakuya_stream_sets::resets::StreamResets;
use sakuya_stream_v1::send_options::{destination::AnyActiveLinkPath, urgency::SendUrgency};
use sakuya_wire_v1::stream_id::StreamId;

use super::{LockedStreamReceiveShare, LockedStreamSendShare};
use crate::{
    send_strategy::{HoldWakes, IntentPublisher},
    v1::{
        application_handles::stream::{
            StreamIdAccess,
            holder::{ArcCounted, Exclusive, RcCounted, StreamHolder},
        },
        events::SharedEvents,
        streams::send::StreamIntent,
    },
};

impl<Lc, K, Rs: StreamResets, P, H, E> LockedStreamSendShare<Lc, K, Rs, P, H, E>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
{
    /// The same share, held as `C` says.
    fn held_by<C>(mut self) -> LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
    where
        C: StreamHolder + From<Exclusive>,
    {
        LockedStreamSendShare {
            part: Arc::clone(&self.part),
            stream_id: self.stream_id,
            shared: Arc::clone(&self.shared),
            holder: self.holder.take().map(C::from),
            write_slot: self.write_slot.take(),
            abandon: self.abandon.take(),
            final_size_wait: self.final_size_wait.take(),
        }
    }
}

/// The copies stay on one thread.
impl<Lc, K, Rs: StreamResets, P, H, E> IntoShared<LocalShare>
    for LockedStreamSendShare<Lc, K, Rs, P, H, E>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
{
    type Shared = LockedStreamSendShare<Lc, K, Rs, P, H, E, RcCounted>;

    fn into_shared(self) -> Self::Shared {
        self.held_by()
    }
}

/// Each copy may go to a thread of its own.
impl<Lc, K, Rs: StreamResets, P, H, E> IntoShared<SendShare>
    for LockedStreamSendShare<Lc, K, Rs, P, H, E>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    LockedStreamSendShare<Lc, K, Rs, P, H, E, ArcCounted>: SatisfiesShare<SendShare>,
{
    type Shared = LockedStreamSendShare<Lc, K, Rs, P, H, E, ArcCounted>;

    fn into_shared(self) -> Self::Shared {
        self.held_by()
    }
}

/// Several threads may use a copy at once.
impl<Lc, K, Rs: StreamResets, P, H, E> IntoShared<SyncShare>
    for LockedStreamSendShare<Lc, K, Rs, P, H, E>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    LockedStreamSendShare<Lc, K, Rs, P, H, E, ArcCounted>: SatisfiesShare<SyncShare>,
{
    type Shared = LockedStreamSendShare<Lc, K, Rs, P, H, E, ArcCounted>;

    fn into_shared(self) -> Self::Shared {
        self.held_by()
    }
}

impl<Lc, K, Rs: StreamResets, P, H, E, C> IsExclusive
    for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    fn is_exclusive(&self) -> bool {
        self.holder.as_ref().is_some_and(C::is_exclusive)
    }
}

impl<Lc, K, Rs: StreamResets, P, H, E, C> StreamIdAccess
    for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    fn stream_id(&self) -> StreamId {
        self.stream_id
    }
}

impl<Lc, K, Rs: StreamResets, P, H, Ro, E> LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
{
    /// The same share, held as `C` says.
    fn held_by<C>(mut self) -> LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
    where
        C: StreamHolder + From<Exclusive>,
    {
        LockedStreamReceiveShare {
            part: Arc::clone(&self.part),
            stream_id: self.stream_id,
            shared: Arc::clone(&self.shared),
            holder: self.holder.take().map(C::from),
            abandon: self.abandon.take(),
            read_slot: self.read_slot.take(),
            reset_wait: self.reset_wait.take(),
            final_size_wait: self.final_size_wait.take(),
            accounted_wait: self.accounted_wait.take(),
            role: PhantomData,
        }
    }
}

/// The copies stay on one thread.
impl<Lc, K, Rs: StreamResets, P, H, Ro, E> IntoShared<LocalShare>
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
{
    type Shared = LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, RcCounted>;

    fn into_shared(self) -> Self::Shared {
        self.held_by()
    }
}

/// Each copy may go to a thread of its own.
impl<Lc, K, Rs: StreamResets, P, H, Ro, E> IntoShared<SendShare>
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, ArcCounted>: SatisfiesShare<SendShare>,
{
    type Shared = LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, ArcCounted>;

    fn into_shared(self) -> Self::Shared {
        self.held_by()
    }
}

/// Several threads may use a copy at once.
impl<Lc, K, Rs: StreamResets, P, H, Ro, E> IntoShared<SyncShare>
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, ArcCounted>: SatisfiesShare<SyncShare>,
{
    type Shared = LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, ArcCounted>;

    fn into_shared(self) -> Self::Shared {
        self.held_by()
    }
}

impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> IsExclusive
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    fn is_exclusive(&self) -> bool {
        self.holder.as_ref().is_some_and(C::is_exclusive)
    }
}

impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> StreamIdAccess
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    fn stream_id(&self) -> StreamId {
        self.stream_id
    }
}
