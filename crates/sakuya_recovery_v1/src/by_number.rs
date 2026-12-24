//! Finding a sent packet by its number among packets in the order of their
//! numbers.
use std::collections::VecDeque;

use sakuya_wire_v1::packet_number::PacketNumber;

#[cfg(test)]
mod tests;

/// The first position of `packets` whose number is at least `number`, or the
/// end. The packets are in the order of their numbers, which `number_of` gives,
/// and no two have the same.
///
/// Found at once if none is missing from `number` on, as for what was just sent,
/// or if it is the first.
pub(crate) fn position_from<T>(
    packets: &VecDeque<T>,
    number: PacketNumber,
    number_of: impl Fn(&T) -> PacketNumber,
) -> usize {
    let Some(last) = packets.back() else {
        return 0;
    };
    let Some(behind) = number_of(last).get().checked_sub(number.get()) else {
        return packets.len();
    };
    let guess = usize::try_from(behind)
        .ok()
        .and_then(|behind| (packets.len() - 1).checked_sub(behind));
    if let Some(guess) = guess
        && number_of(&packets[guess]) == number
    {
        return guess;
    }
    if number_of(&packets[0]) >= number {
        return 0;
    }
    packets.partition_point(|packet| number_of(packet) < number)
}

/// The positions of `packets` whose numbers are in `range`, as
/// [`position_from`] finds them.
pub(crate) fn positions_in<T>(
    packets: &VecDeque<T>,
    range: &core::ops::RangeInclusive<PacketNumber>,
    number_of: impl Fn(&T) -> PacketNumber,
) -> core::ops::Range<usize> {
    let start = position_from(packets, *range.start(), &number_of);
    let last = position_from(packets, *range.end(), &number_of);
    let has_last = packets
        .get(last)
        .is_some_and(|packet| number_of(packet) == *range.end());
    let end = last + usize::from(has_last);
    start..end.max(start)
}
