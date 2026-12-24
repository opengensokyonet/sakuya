//! What the datagrams a link holds count at a recovery layer.
//!
//! A sending call leaves its sealed datagrams with the link until the link
//! answers for them. Meanwhile the recovery layer they were sealed under can
//! move to another link path, and the call, with its datagrams, can end with
//! the one it runs on. So while the link holds the datagrams, the layer keeps
//! what they count at it, and it goes wherever the layer goes: the call takes
//! it back to settle them, and the end of the link path releases it.

use std::collections::VecDeque;

use sakuya_recovery_v1::loss_detection::InFlightCharge;

/// What one sealed datagram counts at the recovery layer it was sealed under.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::v1) struct DatagramCharges<S> {
    /// The charges of its Initial, Handshake and application data packets.
    pub(in crate::v1) in_flight: [Option<InFlightCharge<S>>; 3],
    /// Its size, when it is a datagram size probe.
    pub(in crate::v1) pmtu_probe: Option<usize>,
}

#[derive(Debug)]
struct HeldByLink<Id, S> {
    link: Id,
    /// In the order the datagrams were sealed in.
    datagrams: VecDeque<DatagramCharges<S>>,
}

/// What a recovery layer keeps for the datagrams that links hold, by the link
/// `Id` of the sending call that sealed them.
#[derive(Debug)]
pub(in crate::v1) struct HeldCharges<Id, S>(Vec<HeldByLink<Id, S>>);

impl<Id, S> HeldCharges<Id, S> {
    pub(in crate::v1) const fn new() -> Self {
        Self(Vec::new())
    }
}

impl<Id: Clone + PartialEq, S> HeldCharges<Id, S> {
    /// `link` holds datagrams that count `charges`, in their order; it holds
    /// none yet.
    pub(in crate::v1) fn hold(
        &mut self,
        link: &Id,
        charges: impl IntoIterator<Item = DatagramCharges<S>>,
    ) {
        let mut charges = charges.into_iter().peekable();
        if charges.peek().is_none() {
            return;
        }
        let index = self.position(link).unwrap_or_else(|| {
            self.0.push(HeldByLink {
                link: link.clone(),
                datagrams: VecDeque::new(),
            });
            self.0.len() - 1
        });
        let held = &mut self.0[index].datagrams;
        debug_assert!(held.is_empty(), "a sending call has one batch");
        held.extend(charges);
    }

    /// Take back what the datagrams `link` holds count, in their order. The
    /// room stays for the next ones.
    pub(in crate::v1) fn take_back(
        &mut self,
        link: &Id,
    ) -> impl Iterator<Item = DatagramCharges<S>> + '_ {
        self.0
            .iter_mut()
            .find(|held| held.link == *link)
            .into_iter()
            .flat_map(|held| held.datagrams.drain(..))
    }

    /// The sending call over `link` ended: what its datagrams count, which
    /// nothing settles any more.
    pub(in crate::v1) fn release(&mut self, link: &Id) -> VecDeque<DatagramCharges<S>> {
        self.position(link)
            .map(|index| self.0.swap_remove(index).datagrams)
            .unwrap_or_default()
    }

    fn position(&self, link: &Id) -> Option<usize> {
        self.0.iter().position(|held| held.link == *link)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn charges(bytes: usize) -> DatagramCharges<()> {
        DatagramCharges {
            in_flight: [
                None,
                None,
                Some(InFlightCharge {
                    bytes,
                    app_limited: false,
                    path_challenge_past_window: false,
                    sent_state: (),
                }),
            ],
            pmtu_probe: None,
        }
    }

    #[test]
    fn each_link_has_its_own_charges_in_the_order_they_came() {
        let mut held = HeldCharges::new();
        held.hold(&'a', [charges(1), charges(2)]);
        held.hold(&'b', [charges(3)]);
        assert!(held.take_back(&'c').next().is_none());
        assert_eq!(
            held.take_back(&'a').collect::<Vec<_>>(),
            [charges(1), charges(2)]
        );
        assert!(held.take_back(&'a').next().is_none());
        held.hold(&'a', [charges(4)]);
        assert_eq!(held.release(&'a'), [charges(4)]);
        assert!(held.release(&'a').is_empty());
        assert_eq!(held.take_back(&'b').collect::<Vec<_>>(), [charges(3)]);
    }
}
