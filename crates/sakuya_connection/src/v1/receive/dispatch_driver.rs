//! Offer each frame of an opened packet to the part that read it.

use bytes::Bytes;

use nitori_driver::{
    capability::{BranchParts, CompositionContributions, DispatchByPart},
    need::{Need, Pos, View},
};
use nitori_hetero::{
    list::List,
    sum::{Alternative, Sum},
};
use sakuya_link::Link;
use sakuya_stream_sets::resets::StreamResetsOf;
use sakuya_wire_v1::frame::{FrameType, set::FrameSet};

use crate::{
    clock::InstantOf,
    dispatch::{DispatchFacts, FrameFieldsErrors, FrameReceivers, PacketFacts},
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    v1::{Choices, common_choices::CommonSide, error::V1ConnectionErrorOf},
};

use super::{OpenedPacket, read_close_frame, read_frames, received_protection};

type Facts<T, P> = DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>;

/// The canonical frame receiver selected by a composition.
#[doc(hidden)]
pub trait ReceiveFramePlans<T: Choices, P: LogicalPathKeys + FrameFieldsErrors<P> + StreamResetsOf>
{
    /// The input needed to lend any protocol branch.
    type Needs: Need;

    /// The branches in protocol-part order.
    type Branches: BranchParts<Parts = P>;

    /// Dispatch the active protocol branch with the current close state.
    fn dispatch<I: Pos>(
        loan: &mut View<'_, Self::Needs, I>,
        frame: <P as FrameSet>::Run<Bytes>,
        facts: &Facts<T, P>,
        closing: bool,
    ) -> Result<(), ConnectionErrorOf<P>>;
}

/// Dispatch a packet through the protocol's contribution branches in wire order.
/// Each frame gets a fresh close check after the previous contribution returns.
pub fn dispatch_frames_by_part<T, P, Loan, Branches, Ie, Ik>(
    loan: &mut Loan,
    packet: &OpenedPacket<T::Link>,
    path: &PathKey<P>,
    closing_link: bool,
    is_closing: impl Fn(&mut Loan) -> bool,
) -> Result<Option<PacketFacts>, ConnectionErrorOf<P>>
where
    T: Choices,
    P: LogicalPathKeys + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    P::Kind: Alternative<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
    <P as FrameSet>::Run<Bytes>: Sum,
    Branches: BranchParts<Parts = P>
        + for<'b> DispatchByPart<
            Loan,
            <P as FrameSet>::Run<Bytes>,
            (&'b Facts<T, P>, bool),
            Result<(), ConnectionErrorOf<P>>,
        >,
{
    dispatch_frames::<T, P, Ie, Ik>(packet, path, closing_link, |run, facts| {
        let closing = is_closing(loan);
        Branches::dispatch(loan, run, (facts, closing))
    })
}

/// Dispatch the frames of an opened packet in wire order. The callback
/// borrows the current state separately for each frame.
pub fn dispatch_frames<T, P, Ie, Ik>(
    packet: &OpenedPacket<T::Link>,
    path: &PathKey<P>,
    closing_link: bool,
    mut dispatch: impl FnMut(
        <P as FrameSet>::Run<Bytes>,
        &Facts<T, P>,
    ) -> Result<(), ConnectionErrorOf<P>>,
) -> Result<Option<PacketFacts>, ConnectionErrorOf<P>>
where
    T: Choices,
    P: LogicalPathKeys + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    P::Kind: Alternative<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
{
    let level = packet.level;
    let role = <T::Side as CommonSide>::ROLE;
    let facts = DispatchFacts::new(
        received_protection(level, packet.one_rtt),
        packet.destination(),
        packet.arrival().at(),
        P::link_path_identifier(path, packet.arrival().link().id()),
    );
    let payload = packet.bytes.slice(packet.opened.payload.clone());
    if closing_link {
        read_close_frame::<P, Ik, _>(payload, level, role, |run| dispatch(run, &facts))?;
        return Ok(None);
    }
    read_frames::<P, Ie, _>(payload, level, role, core::convert::identity, |_, run| {
        dispatch(run, &facts)
    })
    .map(Some)
}

/// Check that the dispatch branches name the contributions actually installed in part order.
#[doc(hidden)]
pub fn check_frame_contributions<Q, Receivers>()
where
    Q: CompositionContributions<FrameReceivers, Contributions = Receivers>,
    Receivers: List,
{
}

/// Keep the live path for the short loan of the selected receive branch.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_frame_dispatch {
    ($q:ty, $choices:ty, $parts:ty; $plan:ident, $loan:ident) => {
        $crate::__v1_bind_frame_dispatch!(@scope $q, $choices, $parts; [pub] $plan, $loan);

        impl ::nitori_driver::driver::PlanDepth<$q, $crate::kind::LogicalPath<$choices, $parts>>
            for $plan
        {
            const DEPTH: usize = 0;
        }
    };
    (@scope $q:ty, $choices:ty, $parts:ty; [$($fields:tt)*] $plan:ident, $loan:ident) => {
        #[doc(hidden)]
        pub struct $plan;

        #[doc(hidden)]
        pub struct $loan<'a> {
            $($fields)* root: ::nitori_driver::call::RootMut<'a, $q>,
            $($fields)* path: ::nitori_driver::structure::KeyAddress<
                $crate::kind::Connection<$choices, $parts>,
                $crate::kind::LogicalPath<$choices, $parts>,
            >,
            $($fields)* context: &'a mut ::nitori_driver::call::ContextOf<$q>,
        }
        impl ::nitori_driver::driver::ScopedOperation<$q, $crate::kind::LogicalPath<$choices, $parts>>
            for $plan
        {
            type View<'a> = $loan<'a>;

            fn lend<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    $crate::kind::Connection<$choices, $parts>,
                    $crate::kind::LogicalPath<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(Self::View<'a>) -> R,
            ) -> Option<R> {
                ::nitori_driver::structure::resolve_node(&root, at.route())?;
                Some(f($loan { root, path: at.clone(), context }))
            }
        }

    };
}

/// Lend the core contribution only for a v1 frame.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_core_receive_branch {
    ($q:ty, $choices:ty, $parts:ty; $branch:ident, $loan:ident) => {
        #[doc(hidden)]
        pub struct $branch;

        impl ::nitori_driver::capability::BranchOwner for $branch {
            type Part = $crate::v1::Part;
        }

        impl<'frame>
            ::nitori_driver::capability::DispatchBranch<
                $loan<'_>,
                ::sakuya_wire_v1::frame::FrameRun<::bytes::Bytes>,
                (
                    &'frame $crate::dispatch::DispatchFacts<
                        $crate::clock::InstantOf<$choices>,
                        $crate::share::LinkPathIdentifierOf<$choices, $parts>,
                    >,
                    bool,
                ),
                Result<(), $crate::error::ConnectionErrorOf<$parts>>,
            > for $branch
        {
            fn run(
                loan: &mut $loan<'_>,
                frame: ::sakuya_wire_v1::frame::FrameRun<::bytes::Bytes>,
                arg: (
                    &'frame $crate::dispatch::DispatchFacts<
                        $crate::clock::InstantOf<$choices>,
                        $crate::share::LinkPathIdentifierOf<$choices, $parts>,
                    >,
                    bool,
                ),
            ) -> Result<(), $crate::error::ConnectionErrorOf<$parts>> {
                use ::nitori_driver::{
                    capability::ContributionOf,
                    driver::{ScopedOperation, ShortContribution, expect_live_plan},
                };
                use $crate::{
                    dispatch::FrameReceivers,
                    kind::LogicalPath,
                    part::DriverPart,
                    v1::{Part, dispatch::frames_driver::V1FramePlans},
                };
                type Path = LogicalPath<$choices, $parts>;
                type Plan = <$q as V1FramePlans<$choices, $parts>>::Plan;
                type Receiver =
                    ContributionOf<DriverPart<Part, $choices, $parts>, FrameReceivers, $q>;
                let result = <Plan as ScopedOperation<$q, Path>>::lend(
                    loan.root.reborrow(),
                    &loan.path,
                    loan.context,
                    |fields| {
                        ShortContribution::<FrameReceivers, Receiver>::HANDLE
                            .dispatch(fields, frame, arg)
                    },
                );
                expect_live_plan::<Path, Plan, _>(result, "v1 frame")
            }
        }
    };
}
