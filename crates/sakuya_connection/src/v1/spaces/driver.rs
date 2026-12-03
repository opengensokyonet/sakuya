//! Construct the packet-number state used by the driver.

use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Pos, Ref, View},
};
use sakuya_recovery_v1::packet_number_space::{
    PacketNumberSpaceKind, PacketNumberSpaceState, PacketNumberSpaces,
};

use crate::{
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    v1::{
        Choices, DriverConnectionArgs, Part,
        keys::{HandshakeKeys, InitialKeys},
        state_choices::StateMakerChoices,
    },
};

/// The packet number state of a logical path.
#[derive(Numbered)]
pub struct PacketNumbers(pub PacketNumberSpaces<PacketNumberSpaceState>);

/// A value for each space whose keys have not been discarded.
pub(in crate::v1) fn live_spaces<B: sakuya_packet_protection_v1::backend::CryptoBackend, S>(
    initial: &InitialKeys<B>,
    handshake: &HandshakeKeys<B>,
    mut make: impl FnMut(PacketNumberSpaceKind) -> S,
) -> PacketNumberSpaces<S> {
    PacketNumberSpaces {
        initial: (!matches!(initial, InitialKeys::Discarded))
            .then(|| make(PacketNumberSpaceKind::Initial)),
        handshake: (!matches!(handshake, HandshakeKeys::Discarded))
            .then(|| make(PacketNumberSpaceKind::Handshake)),
        application_data: make(PacketNumberSpaceKind::ApplicationData),
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for PacketNumbers
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type BuildNeeds = ::nitori_driver::nitori_hetero::List![
        Ref<InitialKeys<<T as StateMakerChoices>::Crypto>>,
        Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto>>
    ];

    fn build<I: Pos>(
        _: &mut (),
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![initial, handshake]: View<
            '_,
            Self::BuildNeeds,
            I,
        >,
    ) -> Self {
        Self(live_spaces(initial, handshake, |_| {
            PacketNumberSpaceState::new()
        }))
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for PacketNumbers
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
