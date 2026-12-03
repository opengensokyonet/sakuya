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

// Declare the effects and their branch names in the same order.
macro_rules! close_branches {
    ($($branch:ident => [$($needs:tt)+];)+) => {
        #[nitori_driver::export_needs(export)]
        impl<T, P> Capability for CloseConnection<T, P>
        where
            T: Choices<Clock: 'static>,
            P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
        {
            type Needs = At<HandshakeConfirmation, SequentialNeeds<List![$($($needs)+),+]>>;
            type Object<'a, I: Pos> = impl CloseDisposition<T, P>;

            fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
                CloseLoan::<T, P, I> { steps }
            }
        }

        crate::__v1_receive_branches! {
            @access [
                impl<T, P, I: Pos> CloseLoan<'_, T, P, I>
                where
                T: Choices<Clock: 'static>,
                P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
            ] [<<I as Pos>::Inner as Pos>::Inner] [];
            $($branch => [$($needs)+];)+
        }
    };
}

close_branches! {
    reason => [Mut<CloseReasonRecord<CloseCauseOf<T, P>>>];
    close_reason_written => [Fire<CloseReasonWritten>];
    close_disposition => [List![Ref<CloseReasonRecord<CloseCauseOf<T, P>>>, Ref<DatagramAcceptance>]];
    deadline => [List![
        Ref<IdleTimeout<InstantOf<T>>>,
        Ref<RecoveryPeerLimits>,
        Ref<RecoveryThresholds>,
        Under<HandshakeConfirmation, Ref<RecoveryRtt<RttOf<T, P>>>>,
        Clock<<T as ConnectionChoices>::Clock>,
    ]];
    paths => [EachChild<HandshakeConfirmation, PacketNumbers, SequentialNeeds<List![
        OwnKey<PathKey<P>>,
        EachChild<PacketNumbers, LinkPathRole<InstantOf<T>>, SequentialNeeds<List![
            List![OwnKey<LinkIdOf<T>>, Mut<LinkPathRole<InstantOf<T>>>],
            Fire<LinkPathRoleChanged>,
            List![
                Requests<NodeRequest<kind::Connection<T, P>, kind::LogicalPath<T, P>>>,
                Requests<NodeRequest<kind::Connection<T, P>, kind::LinkPath<T, P>>>,
            ],
        ]>>,
    ]>>];
    root_requests => [Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>];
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
        self.reason(|record| record.record(reason).is_some())
    }

    fn notify_close(&mut self) {
        self.close_reason_written(|mut firing| firing.fire(()));
    }

    fn begin_closing(&mut self) {
        let disposition = self.close_disposition(|list_pat![record, acceptance]| {
            disposition::<T, P>(record, *acceptance)
        });
        self.apply_close_period(
            disposition.expect("the connection remains live through the close batch"),
        );
    }

    fn begin_draining(&mut self) {
        self.apply_close_period(Disposition::Wait(CloseMode::Drain));
    }

    fn end_connection(&mut self) {
        self.root_requests(|requests| {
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
        let end = self.deadline(|list_pat![idle, peer, thresholds, rtts, clock]| {
            close_deadline::<T>(
                idle,
                peer,
                thresholds,
                rtts.iter().map(|(_, rtt)| close_rtt_estimate(rtt)),
                clock,
            )
        });
        let keep = self.paths(|mut paths| {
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
        self.root_requests(|requests| {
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
