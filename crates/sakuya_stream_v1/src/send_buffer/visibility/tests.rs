//! The memory a settlement keeps.
use super::*;
use crate::connection_send_credit::{
    AtomicConnectionCreditReservation, AtomicConnectionSendFlowController,
};
use bytes::Bytes;
use sakuya_wire_v1::stream_id::StreamId;

const WRITES: u32 = 10_000;

/// The settlement of a stream with many writes of one byte.
fn covered() -> VisibilitySettlement<AtomicConnectionCreditReservation> {
    let credit = AtomicConnectionSendFlowController::new(VarInt::from_u32(WRITES));
    let mut settlement = VisibilitySettlement::new();
    for offset in 0..WRITES {
        let one = VarInt::from_u32(1);
        let reservation = credit
            .reserve(StreamId::from_var_int(VarInt::ZERO), one)
            .unwrap();
        let data = CoveredBytes::new(Bytes::from_static(b"x"), reservation, ()).unwrap();
        settlement.cover(VarInt::from_u32(offset), data).unwrap();
    }
    settlement
}

/// Credit that was spent leaves no room behind, for exposed data and for data
/// that a reset abandons.
#[test]
fn settled_credit_keeps_no_room() {
    let end = VarInt::from_u32(WRITES);
    let mut exposed = covered();
    assert!(exposed.coverage.capacity() >= WRITES as usize);
    exposed
        .expose_usage_through(end, ExposedContent::Data, end)
        .unwrap();
    assert_eq!(exposed.coverage.capacity(), 0);

    let mut reset = covered();
    reset.fix_final_size(VarInt::from_u32(1)).unwrap();
    assert_eq!(reset.coverage.len(), 1);
    assert!(reset.coverage.capacity() <= 18);
}
