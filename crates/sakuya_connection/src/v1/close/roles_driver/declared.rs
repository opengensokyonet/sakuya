//! The close disposition borrowed one step and one link at a time.

use core::marker::PhantomData;

use nitori_driver::{
    capability::Capability,
    need::{
        At, Clock, EachChild, Fire, Members, Mut, OwnKey, Pos, Ref, Requests, SequentialNeeds,
        Under, View,
    },
    nitori_hetero::{List, list_pat},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_stream_v1::connection::CloseReason;

use super::{
    CloseDisposition, CloseMode, ClosingLinkAction, Disposition, apply_link_role, close_deadline,
    close_rtt_estimate, disposition,
};
use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    kind::{
        self, Connection, ConnectionRequest, LinkPath, LinkPathRequest, LogicalPath,
        LogicalPathRequest,
    },
    role::{LinkPathRole, LinkPathRoleChanged},
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        close::CloseReasonRecord,
        close_request::DatagramAcceptance,
        component_events::CloseReasonWritten,
        confirmation::HandshakeConfirmation,
        idle::IdleTimeout,
        pto::driver::RecoveryThresholds,
        recovery::{RttOf, driver::RecoveryRtt, timeout_driver::RecoveryPeerLimits},
        spaces::driver::PacketNumbers,
    },
};

/// The fields and short loans used to close a connection from any of its nodes.
#[doc(hidden)]
pub struct CloseConnection<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Capability for CloseConnection<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    type Needs = At<
        HandshakeConfirmation,
        SequentialNeeds<
            List![
                Mut<CloseReasonRecord<CloseCauseOf<T, P>>>,
                Fire<CloseReasonWritten>,
                List![Ref<CloseReasonRecord<CloseCauseOf<T, P>>>, Ref<DatagramAcceptance>],
                List![
                    Ref<IdleTimeout<InstantOf<T>>>,
                    Ref<RecoveryPeerLimits>,
                    Ref<RecoveryThresholds>,
                    Under<HandshakeConfirmation, Ref<RecoveryRtt<RttOf<T, P>>>>,
                    Clock<<T as ConnectionChoices>::Clock>,
                ],
                EachChild<HandshakeConfirmation, PacketNumbers, SequentialNeeds<List![
                    OwnKey<PathKey<P>>,
                    EachChild<PacketNumbers, LinkPathRole<InstantOf<T>>, SequentialNeeds<List![
                        List![OwnKey<LinkIdOf<T>>, Mut<LinkPathRole<InstantOf<T>>>],
                        Fire<LinkPathRoleChanged>,
                        List![
                            Requests<NodeRequest<kind::Connection<T, P>, kind::LogicalPath<T, P>>>,
                            Requests<NodeRequest<kind::Connection<T, P>, kind::LinkPath<T, P>>>,
                        ],
                    ]>>,
                ]>>,
                Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
            ],
        >,
    >;

    type Object<'a, I: Pos> = impl CloseDisposition<T, P>;

    fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        CloseLoan::<T, P, I> { steps }
    }
}

struct CloseLoan<'a, T: Choices<Clock: 'static>, P, I: Pos>
where
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    steps: View<'a, <CloseConnection<T, P> as Capability>::Needs, I>,
}

impl<T, P, I: Pos> CloseDisposition<T, P> for CloseLoan<'_, T, P, I>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    fn write_reason(&mut self, reason: CloseReason<CloseCauseOf<T, P>>) -> bool {
        self.steps
            .reborrow()
            .next(|record| record.record(reason).is_some())
            .0
    }

    fn notify_close(&mut self) {
        self.steps
            .reborrow()
            .skip()
            .next(|mut firing| firing.fire(()));
    }

    fn begin_closing(&mut self) {
        let disposition = self
            .steps
            .reborrow()
            .skip()
            .skip()
            .next(|list_pat![record, acceptance]| disposition::<T, P>(record, *acceptance))
            .0;
        self.apply_close_period(
            disposition.expect("the connection remains live through the close batch"),
        );
    }

    fn begin_draining(&mut self) {
        self.apply_close_period(Disposition::Wait(CloseMode::Drain));
    }

    fn end_connection(&mut self) {
        self.steps
            .reborrow()
            .skip()
            .skip()
            .skip()
            .skip()
            .skip()
            .next(|requests| {
                requests.push(NodeRequest::new(
                    KeyAddress::here(),
                    ConnectionRequest::EndConnection,
                ));
            });
    }
}

impl<T, P, I: Pos> CloseLoan<'_, T, P, I>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    fn apply_close_period(&mut self, disposition: Disposition) {
        let Disposition::Wait(mode) = disposition else {
            self.end_connection();
            return;
        };
        let (end, steps) = self.steps.reborrow().skip().skip().skip().next(
            |list_pat![idle, peer, thresholds, rtts, clock]| {
                close_deadline::<T>(
                    idle,
                    peer,
                    thresholds,
                    rtts.iter().map(|(_, rtt)| close_rtt_estimate(rtt)),
                    clock,
                )
            },
        );
        let (keep, steps) = steps.next(|mut paths| {
            let mut keep = false;
            paths.for_each_mut(|_, steps| {
                let (path, steps) = steps.next(|key| key);
                steps.next(|mut links| {
                    links.for_each_mut(|_, steps| {
                        let ((link, action), steps) = steps.next(|list_pat![link, role]| {
                            (link, apply_link_role(role, mode, end))
                        });
                        match action {
                            ClosingLinkAction::End => {
                                let at = KeyAddress::<Connection<T, P>, Connection<T, P>>::child::<
                                    LogicalPath<T, P>, _,
                                >(path.clone());
                                steps.skip().next(|list_pat![requests, _]| {
                                    requests.push(NodeRequest::new(at, LogicalPathRequest::EndLinkPath(link)));
                                });
                            }
                            ClosingLinkAction::Keep { changed, end_recovery } => {
                                keep = true;
                                let steps = if changed {
                                    steps.next(|mut firing| firing.fire(())).1
                                } else {
                                    steps.skip()
                                };
                                if end_recovery {
                                    let at = KeyAddress::<Connection<T, P>, Connection<T, P>>::below::<LogicalPath<T, P>, _, _>(
                                        path.clone(),
                                        KeyAddress::<LogicalPath<T, P>, LogicalPath<T, P>>::child::<LinkPath<T, P>, _>(link),
                                    );
                                    steps.next(|list_pat![_, requests]| {
                                        requests.push(NodeRequest::new(at, LinkPathRequest::EndRecovery));
                                    });
                                }
                            }
                        }
                    });
                });
            });
            keep
        });
        steps.next(|requests| {
            requests.push(NodeRequest::new(
                KeyAddress::here(),
                if keep {
                    ConnectionRequest::EndEstablished
                } else {
                    ConnectionRequest::EndConnection
                },
            ));
        });
    }
}
