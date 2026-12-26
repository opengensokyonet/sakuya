//! Filling the storage a sending part lent, with nothing of the stream set
//! locked or borrowed, for the writes of one poll ([`LentStorageView`]).

use sakuya_stream_sets::send::lending::StreamLoan;
use sakuya_stream_v1::{
    connection_send_credit::AtomicConnectionCreditReservation, send_buffer::offset_map::LentBlocks,
};

mod view;

use super::set_state::Deferred;

/// A loan being exchanged by a view. The old loan's events wait for the
/// view to finish the write, including any handover after a short grant.
pub struct LoanExchange<'a> {
    pub(super) loan: &'a mut Option<LoanOf>,
    pub(super) deferred: Option<Deferred>,
}

pub use view::{LentStorageView, StorageLender};

/// What a sending part of the default set lends.
pub(super) type LoanOf = StreamLoan<LentBlocks, AtomicConnectionCreditReservation>;
