//! Fill a native link path's batch from its sealed close datagram.

use core::task::{Context, Poll};

use nitori_driver::need::KeyedView;
use nitori_hetero::{List, list_pat};

use super::{DatagramBatchOf, close_copies::fill_close_copies};
use crate::{
    clock::LinkIdOf,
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

type LinkCredit<'a> = List![&'a LinkFacts, &'a mut AntiAmplification];

impl<'a, T: Choices, P> FillCloseCopies<'a, T, P>
where
    SendTypes<T, P>: HostSendStrategyTypes,
{
    /// Select the credit of the same link as the close packet.
    pub fn on_link(
        core: &'a mut SendStrategyCore<SendStrategyOf<T, P>>,
        publisher: &'a mut SendStrategyPublisher<PublisherOf<T, P>>,
        planner: &'a mut DriverLinkPathPlannerOf<T, P>,
        packet: &'a ClosePacket,
        over: &LinkIdOf<T>,
        entries: &'a mut KeyedView<'_, LinkIdOf<T>, LinkCredit<'_>>,
    ) -> Self {
        let entry = entries
            .get_mut(over)
            .map(|list_pat![facts, credit]| (*facts, &mut **credit));
        Self {
            core,
            publisher,
            planner,
            packet,
            entry,
        }
    }
}

pub struct CloseCopiesFilled {
    pub ready: Poll<()>,
    pub credit_changed: bool,
}

impl CloseCopiesFilled {
    /// Notify the entry after releasing its credit fields, if its credit changed.
    pub fn notify_credit_changed(self, notify: impl FnOnce()) -> Poll<()> {
        if self.credit_changed {
            notify();
        }
        self.ready
    }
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
    (operations [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty, $plan:ident)) => {

        $crate::__v1_bind_path_inputs! {
            $q, $choices, $parts;
            CloseCopyInputs on Link: [List![
                Mut<SendStrategyCore<SendStrategyOf<Choices, Protocol>>>,
                Mut<SendStrategyPublisher<PublisherOf<Choices, Protocol>>>,
                Mut<DriverLinkPathPlannerOf<Choices, Protocol>>,
                Ref<ClosePacket>, OwnKey<LinkIdOf<Choices>>,
                Under<HandshakeConfirmation, List![Ref<LinkFacts>, Mut<AntiAmplification>]>,
            ]];
        }
        $crate::__v1_send_loan! {
            $q, $crate::kind::LinkPath<$choices, $parts>; $plan from CloseCopyInputs;
            ['a => $crate::v1::sending::close_copies_driver::FillCloseCopies<'a, $choices, $parts>]
            |::nitori_driver::nitori_hetero::list_pat![core, publisher, planner, packet, over, mut entries], run| {
                run($crate::v1::sending::close_copies_driver::FillCloseCopies::on_link(
                    core, publisher, planner, packet, &over, &mut entries,
                ))
            }
        }
        $($callback)+! { $($state)* => [] }
    };
}
