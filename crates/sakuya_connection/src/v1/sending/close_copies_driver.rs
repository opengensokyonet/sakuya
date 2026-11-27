//! Fill a native link path's batch from its sealed close datagram.

use core::task::{Context, Poll};

use frunk_core::{HList, hlist, hlist_pat};
use nitori_driver::need::{
    At, Cap, Members, Mut, OneAtATime, OwnKey, Plus, PlusView, Pos, Ref, Under,
};

use crate::{
    clock::LinkIdOf,
    feedback::FeedbackSummariesOf,
    send_strategy::CloseResendFacts,
    share::LogicalPathKeys,
    v1::{
        Choices,
        amplification::{AddressValidation, AntiAmplification},
        close_packet::ClosePacket,
        component_events::AmplificationCreditChanged,
        confirmation::HandshakeConfirmation,
        link::LinkFacts,
        send::SendTypes,
        send_planning::{
            DriverLinkPathPlannerOf, HostSendStrategyTypes, PublisherOf, SendStrategyCore,
            SendStrategyOf, SendStrategyPublisher,
        },
    },
};

use super::{DatagramBatchOf, close_copies::fill_close_copies};

type Entry<T> = HList![OwnKey<LinkIdOf<T>>, Ref<LinkFacts>, Mut<AntiAmplification>];
type Credit<T> = At<HandshakeConfirmation, Under<HandshakeConfirmation, Entry<T>>>;
type CreditChanged<T> = At<
    HandshakeConfirmation,
    Under<
        HandshakeConfirmation,
        OneAtATime<At<LinkFacts, HList![OwnKey<LinkIdOf<T>>, Cap<AmplificationCreditChanged>]>>,
    >,
>;
type Fill<T, P> = HList![
    Mut<SendStrategyCore<SendStrategyOf<T, P>>>,
    Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
    Mut<DriverLinkPathPlannerOf<T, P>>,
    Ref<ClosePacket>,
    Credit<T>,
];
type Steps<T, P> = HList![OwnKey<LinkIdOf<T>>, Fill<T, P>, CreditChanged<T>];

/// The planner, sealed close, and credit of the corresponding link entry.
pub type FillCloseCopies<T, P> = Plus<Steps<T, P>>;

/// Fill a batch from the sealed close packet, as permitted by the planner
/// and the current anti-amplification credit. The close uses no send record.
pub fn poll_close_copies<T, P, S, I: Pos>(
    mut needs: PlusView<'_, Steps<T, P>, I>,
    batch: &mut DatagramBatchOf<T, P, S>,
    cx: &mut Context<'_>,
) -> Poll<()>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DriverLinkPathPlannerOf<T, P>: 'static,
    SendStrategyOf<T, P>: 'static,
    PublisherOf<T, P>: 'static,
{
    let link = needs.take::<OwnKey<LinkIdOf<T>>, _>();
    let mut charged = false;
    let ready = {
        let hlist_pat![core, publisher, planner, packet, mut credit] =
            needs.take::<Fill<T, P>, _>();
        let Some(planner) = planner.live_mut() else {
            return Poll::Pending;
        };
        let Some(sealed) = packet.sealed() else {
            planner.keep_waker(cx.waker());
            return Poll::Pending;
        };
        let Some((_, hlist_pat![_, facts, credit])) = credit
            .iter_mut()
            .find(|(_, hlist_pat![id, _, _])| id == &link)
        else {
            return Poll::Pending;
        };
        let validation = facts.validation;
        fill_close_copies::<T, P, S>(
            hlist![core, publisher, planner],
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
                    .is_some_and(|credit| credit < len_u64)
                {
                    return false;
                }
                credit.sent(len);
                charged |= validation == AddressValidation::NotValidated;
                true
            },
        )
    };
    if charged {
        needs
            .take::<CreditChanged<T>, _>()
            .for_each_mut(|_, hlist_pat![over, mut changed]| {
                if over == link {
                    changed.fire(());
                }
            });
    }
    ready
}
