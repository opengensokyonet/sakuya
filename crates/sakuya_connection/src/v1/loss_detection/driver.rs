//! The recovery component that keeps loss detection state.

use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Pos, Ref, View},
};
use sakuya_recovery_v1::{factory::LendCongestion, loss_detection::LossDetectionState};

use crate::{
    clock::InstantOf,
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    v1::{
        Choices, DriverConnectionArgs, Part,
        keys::{HandshakeKeys, InitialKeys},
        recovery::{CongestionPartOf, OthersOf, RecoveryFactoryOf},
        spaces::driver::live_spaces,
    },
};

use super::LossDetectionOf;

/// The live loss detection spaces of one recovery layer.
pub struct RecoveryLossDetection<T, P>(pub LossDetectionOf<T, P>)
where
    T: Choices,
    P: LogicalPathKeys,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>;

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct RecoveryLossDetection;
}

impl<T, P> Numbered for RecoveryLossDetection<T, P>
where
    T: Choices,
    P: LogicalPathKeys,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Number = <number::RecoveryLossDetection as Numbered>::Number;
}

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::Recovery<T, P>> for RecoveryLossDetection<T, P>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type BuildNeeds = ::nitori_driver::nitori_hetero::List![
        Ref<InitialKeys<T::Crypto>>,
        Ref<HandshakeKeys<T::Crypto>>
    ];

    fn build<I: Pos>(
        _: &mut kind::RecoveryBuildStart<T::Link>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![initial, handshake]: View<
            '_,
            Self::BuildNeeds,
            I,
        >,
    ) -> Self {
        Self(live_spaces(initial, handshake, |_| {
            LossDetectionState::new()
        }))
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Recovery<T, P>>
    for RecoveryLossDetection<T, P>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
}
