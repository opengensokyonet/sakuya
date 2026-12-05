//! The part that records handshake observations and applies test controls.
//!
//! Handshake targets define this part locally so each composition can
//! assign a number to its own part type.

use sakuya_connection::{
    dispatch::FrameFieldsErrorPart,
    frame_source::{FrameSourcePart, PacketKind},
    share::LogicalPathKeyShare,
};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{List0, Sum0};
use sakuya_wire_v1::{
    frame::set::{FrameSetPart, FrameTypeValues},
    parameters::ParametersPart,
    transport_parameters::TransportParameterSpace,
};

// The test-support library still builds its legacy client with this part.
#[cfg(not(test))]
#[path = "handshake_legacy_watch.rs"]
mod legacy;

/// The part that notes what the tests look at; it has nothing else.
pub struct Part<F = List0>(core::marker::PhantomData<fn() -> F>);
impl<F: sakuya_wire::parts::list::List> LogicalPathKeyShare for Part<F> {
    type Fields = F;
}
impl<L, F> sakuya_connection::error::ConnectionErrorPart<L> for Part<F> {
    type ConnectionError = core::convert::Infallible;
}
impl<F> sakuya_stream_sets::resets::StreamResetsPart for Part<F> {
    type Fold<Prev: sakuya_stream_sets::resets::StreamResets> = Prev;
}
impl<F> ParametersPart<TransportParameterSpace> for Part<F> {
    type Parameters = List0;
}
impl<F> sakuya_connection::send_strategy::SendIntentPart for Part<F> {
    type SendIntents = Sum0;
    type FrameSources = List0;

    fn intent_item(intent: &Sum0) -> Sum0 {
        match *intent {}
    }
}
const NO_FRAME_TYPES: FrameTypeValues = FrameTypeValues::new(&[]);

impl<F> FrameSetPart for Part<F> {
    type Run<D> = Sum0;
    type Kind = Sum0;
    type TypeValue = Sum0;
    type FieldsError = Sum0;

    const FRAME_TYPE_VALUES: &'static FrameTypeValues = &NO_FRAME_TYPES;

    fn type_value_of(_: VarInt) -> Option<Sum0> {
        None
    }

    fn kind_of(type_value: Sum0) -> Sum0 {
        match type_value {}
    }

    fn run_kind<D>(run: &Sum0) -> Sum0 {
        match *run {}
    }

    fn read_run<S: bytes::Buf + nitori_io::SplitTo>(
        _: &mut S,
        type_value: Sum0,
    ) -> Result<Sum0, Sum0> {
        match type_value {}
    }
}

impl<L, F> FrameFieldsErrorPart<L> for Part<F> {
    fn fields_error(error: Sum0) -> core::convert::Infallible {
        match error {}
    }
}

impl<K: PacketKind, F> FrameSourcePart<K> for Part<F> {
    fn item(intent: &Sum0) -> Option<Sum0> {
        match *intent {}
    }
}
