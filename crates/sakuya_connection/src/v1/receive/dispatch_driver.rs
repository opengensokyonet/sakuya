//! Offer each frame of an opened packet to the part that read it.

use bytes::Bytes;

use nitori_driver::{
    capability::{BranchParts, DispatchByPart},
    need::{Need, Pos, View},
};
use nitori_hetero::sum::{Alternative, Sum};
use sakuya_link::Link;
use sakuya_stream_sets::resets::StreamResetsOf;
use sakuya_wire_v1::frame::{FrameType, set::FrameSet};

use crate::{
    clock::InstantOf,
    dispatch::{DispatchFacts, FrameFieldsErrors, PacketFacts},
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

/// Project the current logical path and retain its address for the selected frame branch.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_receive_v1_frame_fields {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty)
    ) => {
        /// The tree and address from which the active protocol branch borrows.
        pub struct ReceiveV1FrameLoan<'a> {
            root: ::nitori_driver::call::RootMut<'a, $q>,
            path: ::nitori_driver::structure::KeyAddress<
                $crate::kind::Connection<$choices, $parts>,
                $crate::kind::LogicalPath<$choices, $parts>,
            >,
            context: &'a mut ::nitori_driver::call::ContextOf<$q>,
        }

        $($callback)+! { $($state)* => [
            scoped [ReceiveV1FrameDispatch] [ReceiveV1FrameLoan<'a>]
                on [$crate::kind::LogicalPath<$choices, $parts>] {
                |root, at, context| {
                    Some(ReceiveV1FrameLoan { root, path: at.clone(), context })
                }
            }
        ] }
    };
}

/// Dispatch the canonical frame sum of a v1-only composition.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_receive_frames {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_receive_frames!($q, $choices, $parts; empty []);
    };
    ($q:ty, $choices:ty, $parts:ty; empty [$($part:ty),* $(,)?]) => {
        #[doc(hidden)]
        pub struct ReceiveV1Branch;

        impl ::nitori_driver::capability::BranchOwner for ReceiveV1Branch {
            type Part = $crate::v1::Part;
        }

        impl<'frame>
            ::nitori_driver::capability::DispatchBranch<
                ReceiveV1FrameLoan<'_>,
                ::sakuya_wire_v1::frame::FrameRun<::bytes::Bytes>,
                (
                    &'frame $crate::dispatch::DispatchFacts<
                        $crate::clock::InstantOf<$choices>,
                        $crate::share::LinkPathIdentifierOf<$choices, $parts>,
                    >,
                    bool,
                ),
                Result<(), $crate::error::ConnectionErrorOf<$parts>>,
            > for ReceiveV1Branch
        {
            fn run(
                loan: &mut ReceiveV1FrameLoan<'_>,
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
                    driver::{ScopedOperation, ShortContribution},
                };
                use $crate::{
                    dispatch::FrameReceivers,
                    kind::LogicalPath,
                    part::DriverPart,
                    v1::{Part, dispatch::frames_driver::V1FramePlans},
                };
                type Plan = <$q as V1FramePlans<$choices, $parts>>::Plan;
                type PartReceiver =
                    ContributionOf<DriverPart<Part, $choices, $parts>, FrameReceivers, $q>;
                // This branch borrows the logical path resolved by the receive call.
                <Plan as ScopedOperation<$q, LogicalPath<$choices, $parts>>>::lend(
                    loan.root.reborrow(),
                    &loan.path,
                    loan.context,
                    |fields| {
                        ShortContribution::<FrameReceivers, PartReceiver>::HANDLE
                            .dispatch(fields, frame, arg)
                    },
                )
                .expect("the receive call runs at a live logical path")
            }
        }

        impl $crate::v1::receive::dispatch_driver::ReceiveFramePlans<$choices, $parts> for $q {
            type Needs = ::nitori_driver::driver::ScopedNeed<
                $q,
                $crate::kind::LogicalPath<$choices, $parts>,
                ReceiveV1FrameDispatch,
            >;
            type Branches = ::nitori_driver::nitori_hetero::List![
                ReceiveV1Branch $(, ::nitori_driver::capability::EmptyBranch<$part>)*
            ];

            fn dispatch<I: ::nitori_driver::need::Pos>(
                loan: &mut ::nitori_driver::need::View<'_, Self::Needs, I>,
                frame: <$parts as ::sakuya_wire_v1::frame::set::FrameSet>::Run<::bytes::Bytes>,
                facts: &$crate::dispatch::DispatchFacts<
                    $crate::clock::InstantOf<$choices>,
                    $crate::share::LinkPathIdentifierOf<$choices, $parts>,
                >,
                closing: bool,
            ) -> Result<(), $crate::error::ConnectionErrorOf<$parts>> {
                use ::nitori_driver::capability::DispatchByPart;
                Self::Branches::dispatch(
                    loan,
                    frame,
                    (facts, closing),
                )
            }
        }
    };
}
