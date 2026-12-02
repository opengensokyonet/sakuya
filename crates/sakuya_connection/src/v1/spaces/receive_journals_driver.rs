//! The first flight's receive journals and the other spaces of a path.

use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Mut, Pos, Ref, View},
};
use nitori_hetero::list::List0;
use sakuya_recovery_v1::{
    packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaces},
    receive_journals::{MaxAckRanges, ReceiveJournals},
};

use crate::{
    clock::InstantOf,
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, DriverConnectionArgs, Part,
        first_flight::FirstFlightStart,
        keys::{HandshakeKeys, InitialKeys},
    },
};

use super::driver::live_spaces;

/// The maximum number of ACK ranges retained in a receive journal.
#[derive(Numbered)]
pub struct AckRangeLimit(pub MaxAckRanges);

/// The packet number spaces' receive journals on a logical path.
pub struct PathReceiveJournals<I>(pub(in crate::v1) PacketNumberSpaces<ReceiveJournals<I>>);

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct PathReceiveJournals;
}

impl<I> Numbered for PathReceiveJournals<I> {
    type Number = <number::PathReceiveJournals as Numbered>::Number;
}

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>> for AckRangeLimit
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        args: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self(args.state.max_ack_ranges)
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>> for AckRangeLimit
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::LogicalPath<T, P>>
    for PathReceiveJournals<InstantOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type BuildNeeds = ::nitori_driver::nitori_hetero::List![
        Ref<InitialKeys<T::Crypto>>,
        Ref<HandshakeKeys<T::Crypto>>,
        Mut<FirstFlightStart<T>>
    ];

    fn build<I: Pos>(
        _: &mut (),
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![initial, handshake, first_flight]: View<
            '_,
            Self::BuildNeeds,
            I,
        >,
    ) -> Self {
        let mut read = first_flight.take_initial_journals();
        Self(live_spaces(initial, handshake, |space| match space {
            PacketNumberSpaceKind::Initial => read.take().unwrap_or_default(),
            PacketNumberSpaceKind::Handshake | PacketNumberSpaceKind::ApplicationData => {
                ReceiveJournals::new()
            }
        }))
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::LogicalPath<T, P>>
    for PathReceiveJournals<InstantOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
