use super::*;

fn number(value: u64) -> PacketNumber {
    PacketNumber::new(value).unwrap()
}

/// Every selection of the numbers 1 to 7, looked up for every number around them.
#[test]
fn positions_are_those_of_a_search_whichever_packets_are_missing() {
    for selection in 0_u32..1 << 7 {
        let packets: VecDeque<PacketNumber> = (1..=7)
            .filter(|value| selection & (1 << (value - 1)) != 0)
            .map(number)
            .collect();
        for from in (0..=8).map(number) {
            let position = packets.partition_point(|packet| *packet < from);
            assert_eq!(
                position_from(&packets, from, |packet| *packet),
                position,
                "{from} in {packets:?}"
            );
            for to in (0..=8).map(number) {
                let end = packets.partition_point(|packet| *packet <= to);
                assert_eq!(
                    positions_in(&packets, &(from..=to), |packet| *packet),
                    position..end.max(position),
                    "{from} to {to} in {packets:?}"
                );
            }
        }
    }
}
