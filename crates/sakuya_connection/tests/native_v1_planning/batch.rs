//! The datagrams of one batch measured, planned, filled and reported under
//! one fill loan: the conditions that end the loan, and what is done after.

use super::*;
use crate::congestion;

fn limits(path: usize) -> sakuya_connection::send_strategy::DatagramLimits {
    strategy::observed_limits(path).expect("the planner was told the datagram limits")
}

/// A server with two datagrams of CRYPTO to send in its first poll.
fn server_with_two_datagrams(validation: AddressValidation) -> Server {
    let mut server = Server::new(validation, MIN_DATAGRAM_SIZE, Some(initial(0, PING)));
    server.write_crypto(Bytes::from_static(&[0x42; 1500]));
    server
}

#[test]
fn a_pmtu_change_measured_for_the_next_datagram_keeps_the_batch_and_tells_the_planner() {
    let mut server = server_with_two_datagrams(AddressValidation::Validated);
    let link = server.link.clone();
    congestion::take();
    common::take_batch_sizes();
    // The link's ceiling rises while the first datagram is planned, so the
    // measurement for the second one under the loan sees a PMTU change.
    strategy::when_next_asked(move || common::set_link_ceiling(&link, 1452));
    assert!(server.poll(ms(5)).is_pending());
    assert_eq!(common::take_sent().len(), 2);
    assert_eq!(common::take_batch_sizes(), [2], "one batch");
    assert_eq!(limits(0).link_ceiling, Some(1452));
    assert_eq!(limits(0).pmtu_conclusion, MIN_DATAGRAM_SIZE);
}

/// The link's largest datagram is read once for the datagrams that follow the
/// first of a batch, not again for each.
#[test]
fn a_longer_batch_does_not_ask_the_link_for_its_largest_datagram_more_often() {
    let reads_for = |datagrams: usize| {
        let mut server = Server::new(
            AddressValidation::Validated,
            MIN_DATAGRAM_SIZE,
            Some(initial(0, PING)),
        );
        server.write_crypto(vec![0x42; (datagrams - 1) * MIN_DATAGRAM_SIZE].into());
        common::take_batch_sizes();
        common::take_ceiling_reads();
        assert!(server.poll(ms(5)).is_pending());
        assert_eq!(common::take_batch_sizes(), [datagrams], "one batch");
        common::take_ceiling_reads()
    };
    assert_eq!(reads_for(3), reads_for(8));
}

#[test]
fn room_below_the_minimum_found_under_the_loan_ends_the_batch_with_no_viable_path() {
    let mut server = server_with_two_datagrams(AddressValidation::Validated);
    let link = server.link.clone();
    common::take_batch_sizes();
    // The ceiling drops below the minimum while the first datagram is
    // planned: the second must not be planned for it, and the only link
    // path that cannot carry a datagram closes the connection.
    strategy::when_next_asked(move || common::set_link_ceiling(&link, 1172));
    assert!(server.poll(ms(5)).is_pending());
    let events = strategy_events("core: closed");
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(events[0].contains("NoViablePath"), "{events:?}");
    assert_eq!(
        limits(0).link_ceiling,
        Some(MIN_DATAGRAM_SIZE),
        "the planner was never asked for a datagram of the smaller room"
    );
}
