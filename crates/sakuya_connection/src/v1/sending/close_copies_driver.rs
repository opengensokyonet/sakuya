//! Fill a native link path's batch from its sealed close datagram.

use core::task::{Context, Poll};

use super::{DatagramBatchOf, close_copies::fill_close_copies};
use crate::{
    feedback::FeedbackSummariesOf,
    send_strategy::CloseResendFacts,
    share::LogicalPathKeys,
    v1::{
        Choices,
        amplification::{AddressValidation, AntiAmplification},
        close_packet::ClosePacket,
        link::LinkFacts,
        send::SendTypes,
        send_planning::{
            DriverLinkPathPlannerOf, HostSendStrategyTypes, PublisherOf, SendStrategyCore,
            SendStrategyOf, SendStrategyPublisher,
        },
    },
};

pub struct FillCloseCopies<'a, T: Choices, P>
where
    SendTypes<T, P>: HostSendStrategyTypes,
{
    pub core: &'a mut SendStrategyCore<SendStrategyOf<T, P>>,
    pub publisher: &'a mut SendStrategyPublisher<PublisherOf<T, P>>,
    pub planner: &'a mut DriverLinkPathPlannerOf<T, P>,
    pub packet: &'a ClosePacket,
    pub entry: Option<(&'a LinkFacts, &'a mut AntiAmplification)>,
}

pub struct CloseCopiesFilled {
    pub ready: Poll<()>,
    pub credit_changed: bool,
}

/// Fill close copies using only this link's credit. Notify the matching entry
/// after releasing these fields when the unvalidated address was charged.
pub fn poll_close_copies<T, P, S>(
    fields: FillCloseCopies<'_, T, P>,
    batch: &mut DatagramBatchOf<T, P, S>,
    cx: &mut Context<'_>,
) -> CloseCopiesFilled
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf,
    SendTypes<T, P>: HostSendStrategyTypes,
{
    let mut filled = CloseCopiesFilled {
        ready: Poll::Pending,
        credit_changed: false,
    };
    let Some(planner) = fields.planner.live_mut() else {
        return filled;
    };
    let Some(sealed) = fields.packet.sealed() else {
        planner.keep_waker(cx.waker());
        return filled;
    };
    let Some((facts, credit)) = fields.entry else {
        return filled;
    };
    let validation = facts.validation;
    filled.ready = fill_close_copies::<T, P, S>(
        nitori_hetero::list![fields.core, fields.publisher, planner],
        sealed.datagram(),
        CloseResendFacts {
            datagrams_received: sealed.datagrams_received(),
        },
        batch,
        cx,
        |len| {
            let len_u64 = u64::try_from(len).unwrap_or(u64::MAX);
            if credit
                .credit(validation)
                .is_some_and(|available| available < len_u64)
            {
                return false;
            }
            credit.sent(len);
            filled.credit_changed |= validation == AddressValidation::NotValidated;
            true
        },
    );
    filled
}

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_close_copy_fields {
    (operations [$($callback:tt)+] ($($state:tt)*) ($choices:ty, $parts:ty, $plan:ident)) => {
        $($callback)+! { $($state)* => [
            scoped [$plan] [$crate::v1::sending::close_copies_driver::FillCloseCopies<'a, $choices, $parts>]
                on [$crate::kind::LinkPath<$choices, $parts>] {
                |root, at, _context| {
                    let root = root.into_parts();
                    use ::nitori_driver::driver::child_key_step;
                    type Root = $crate::kind::Connection<$choices, $parts>;
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    type Link = $crate::kind::LinkPath<$choices, $parts>;
                    let path = child_key_step::<Root, Path, _>(at.route())?;
                    let over = child_key_step::<Path, Link, _>(path.below)?.key;
                    let ::nitori_driver::nitori_hetero::list_pat![_, entries, paths] = root.children.into_mut();
                    let path = paths.get_key_mut(path.key)?;
                    let ::nitori_driver::nitori_hetero::list_pat![links] = path.children.into_mut();
                    let path = links.get_key_mut(over)?;
                    let entry = entries.find(over).and_then(|handle| entries.get_mut(handle));
                    Some($crate::v1::sending::close_copies_driver::FillCloseCopies {
                        core: &mut root.data.send_strategy,
                        publisher: &mut root.data.send_strategy_publisher,
                        planner: &mut path.data.planner,
                        packet: &path.data.close_packet,
                        entry: entry.map(|node| (&node.data.link_facts, &mut node.data.anti_amplification)),
                    })
                }
            }
        ] }
    };
}
