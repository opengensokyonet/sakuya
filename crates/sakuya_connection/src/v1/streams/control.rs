//! Control notifications for a stream set or its owner.

use sakuya_stream_sets::resets::StreamResets;
use sakuya_stream_v1::{connection::LayerEnd, send_options::destination::Unfulfilled};

use super::{
    FlowControlParameters, StreamSet,
    send::{StreamIntent, StreamIntentKey, StreamSetFrameSummary},
};
use crate::v1::send_planning::{
    HostSendStrategyTypes, StrategyPublisherForTicket, StrategyPublisherOf,
};

/// The stream set receives notifications directly in the connection tree.
pub struct InTree;

/// The stream set's owner receives the notifications.
pub struct ByOwner;

/// Notifications that do not require a frame-processing result.
///
/// Each notification has the same contract as its [`StreamSet`] counterpart.
/// The placement distinguishes direct delivery from delivery through an owner.
pub trait Control<Lc, I: HostSendStrategyTypes, X: StreamResets, Placement>: Sized {
    /// The parameters of the stream intents published by this set.
    type SendParameters;

    /// Apply the peer's current limits and reset support.
    fn peer_transport_parameters_known<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        granted_by_peer: FlowControlParameters,
        peer_reset_support: X::PeerSupport,
    ) where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// End the layer and withdraw its intents.
    fn layer_ended<Ij, Kp>(&mut self, publish: &mut StrategyPublisherOf<I>, end: LayerEnd<Lc>)
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// Mark the layer ended and wake waiters without examining stream state.
    fn driver_panicked(&mut self, end: LayerEnd<Lc>);

    /// Update the congestion window used by the send buffer limit.
    fn update_congestion_window(&mut self, window: usize);

    /// Report that the packet carrying the frame was acknowledged. One
    /// summary may stand for several STREAM frames, as
    /// [`StreamSet::on_frame_delivered`] says.
    fn on_frame_delivered<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        summary: StreamSetFrameSummary,
    ) where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// Report a loss without ruling out a later acknowledgment.
    fn on_frame_lost<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        summary: StreamSetFrameSummary,
    ) where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// Report why an intent was not fulfilled.
    fn on_intent_unfulfilled<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        key: StreamIntentKey,
        cause: Unfulfilled,
    ) where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;
}

impl<Lc, I, X, S> Control<Lc, I, X, InTree> for S
where
    I: HostSendStrategyTypes,
    X: StreamResets,
    S: StreamSet<Lc, I, X>,
{
    type SendParameters = <S as StreamSet<Lc, I, X>>::SendParameters;

    fn peer_transport_parameters_known<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        granted_by_peer: FlowControlParameters,
        peer_reset_support: X::PeerSupport,
    ) where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<
                StreamIntent<<S as StreamSet<Lc, I, X>>::SendParameters>,
                Ij,
                Kp,
            >,
    {
        <S as StreamSet<Lc, I, X>>::peer_transport_parameters_known::<Ij, Kp>(
            self,
            publish,
            granted_by_peer,
            peer_reset_support,
        );
    }

    fn layer_ended<Ij, Kp>(&mut self, publish: &mut StrategyPublisherOf<I>, end: LayerEnd<Lc>)
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<
                StreamIntent<<S as StreamSet<Lc, I, X>>::SendParameters>,
                Ij,
                Kp,
            >,
    {
        <S as StreamSet<Lc, I, X>>::layer_ended::<Ij, Kp>(self, publish, end);
    }

    fn driver_panicked(&mut self, end: LayerEnd<Lc>) {
        <S as StreamSet<Lc, I, X>>::driver_panicked(self, end);
    }

    fn update_congestion_window(&mut self, window: usize) {
        <S as StreamSet<Lc, I, X>>::update_congestion_window(self, window);
    }

    fn on_frame_delivered<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        summary: StreamSetFrameSummary,
    ) where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<
                StreamIntent<<S as StreamSet<Lc, I, X>>::SendParameters>,
                Ij,
                Kp,
            >,
    {
        <S as StreamSet<Lc, I, X>>::on_frame_delivered::<Ij, Kp>(self, publish, summary);
    }

    fn on_frame_lost<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        summary: StreamSetFrameSummary,
    ) where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<
                StreamIntent<<S as StreamSet<Lc, I, X>>::SendParameters>,
                Ij,
                Kp,
            >,
    {
        <S as StreamSet<Lc, I, X>>::on_frame_lost::<Ij, Kp>(self, publish, summary);
    }

    fn on_intent_unfulfilled<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        key: StreamIntentKey,
        cause: Unfulfilled,
    ) where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<
                StreamIntent<<S as StreamSet<Lc, I, X>>::SendParameters>,
                Ij,
                Kp,
            >,
    {
        <S as StreamSet<Lc, I, X>>::on_intent_unfulfilled::<Ij, Kp>(self, publish, key, cause);
    }
}
