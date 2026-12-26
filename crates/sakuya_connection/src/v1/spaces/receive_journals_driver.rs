//! The first flight's receive journals and the other spaces of a path.

use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Pos, Ref, View},
};
use nitori_hetero::list::List0;
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_recovery_v1::{
    packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaces},
    receive_journals::{MaxAckRanges, ReceiveJournals},
};
use sakuya_wire_v1::packet_number::PacketNumber;

use crate::{
    clock::InstantOf,
    kind::{self, PathEntryKey},
    part::DriverPart,
    protocol::{InitialKeysOf, ProtocolList, VersionOf},
    share::{InitialLogicalPathKey, LogicalPathKeys},
    start::{OpenStartOf, PartStarts},
    v1::{
        Choices, DriverConnectionArgs, Part,
        keys::{HandshakeKeys, InitialKeySlot},
        state_choices::StateMakerChoices,
    },
};

use super::driver::live_spaces;

/// The maximum number of ACK ranges retained in a receive journal.
#[derive(Numbered)]
pub struct AckRangeLimit(pub MaxAckRanges);

/// The packet number spaces' receive journals on a logical path.
pub struct PathReceiveJournals<I>(
    pub(in crate::v1) PacketNumberSpaces<ReceiveJournals<I>>,
    // 0-RTT and 1-RTT share this maximum, independent of retained ACK ranges.
    Option<PacketNumber>,
);

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct PathReceiveJournals;
}

impl<I> PathReceiveJournals<I> {
    /// Whether this successfully processed application packet is the
    /// highest-numbered non-probing one so far (RFC 9000 §9.3).
    pub(in crate::v1) fn record_non_probing(&mut self, number: PacketNumber) -> bool {
        if self.1.is_some_and(|largest| number <= largest) {
            return false;
        }
        self.1 = Some(number);
        true
    }

    /// The receive journal of each packet number space, for a test that
    /// stands in for packet arrivals the test's links cannot carry. Only
    /// tests use it: it bypasses the journals' invariants.
    #[cfg(any(test, feature = "test-util"))]
    #[doc(hidden)]
    pub fn spaces_mut(&mut self) -> &mut PacketNumberSpaces<ReceiveJournals<I>> {
        &mut self.0
    }
}

impl<I> Numbered for PathReceiveJournals<I> {
    type Number = <number::PathReceiveJournals as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Open<T, P>> for AckRangeLimit
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut OpenStartOf<T, P>,
        args: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self(args.state.max_ack_ranges)
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Open<T, P>>
    for AckRangeLimit
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for PathReceiveJournals<InstantOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + crate::v1::BaseConnectionStart<T, P> + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type BuildNeeds = ::nitori_driver::nitori_hetero::List![
        Ref<PathEntryKey<P>>,
        Ref<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
        Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>,
    ];

    fn build<I: Pos>(
        start: &mut crate::start::InitialPathStartOf<T, P>,
        args: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![key, initial, handshake]: View<
            '_,
            Self::BuildNeeds,
            I,
        >,
    ) -> Self {
        let is_initial_path = key.0 == P::initial_key();
        let mut read = start.as_mut().and_then(|first| {
            P::initial_path_start_mut(first)
                .first_flight
                .take_initial_journals()
        });
        // The first ACK may be due before another packet arrives. Apply
        // the accepted limit now, raising the duplicate floor with any
        // ranges removed from the preread journal (RFC 9000 §13.2.3).
        if let Some(journals) = &mut read {
            journals.limit(args.state.max_ack_ranges);
        }
        Self(
            live_spaces(
                is_initial_path,
                &initial.0,
                handshake,
                |space| match space {
                    PacketNumberSpaceKind::Initial => read.take().unwrap_or_default(),
                    PacketNumberSpaceKind::Handshake | PacketNumberSpaceKind::ApplicationData => {
                        ReceiveJournals::new()
                    }
                },
            ),
            None,
        )
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for PathReceiveJournals<InstantOf<T>>
where
    T: Choices,
    P: crate::start::PartStarts<T, P> + LogicalPathKeys + ProtocolList + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
