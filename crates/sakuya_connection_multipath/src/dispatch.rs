//! Dispatch each decoded frame during the current packet loan.

use core::marker::PhantomData;
use nitori_driver::{
    capability::{Contribute, DispatchRun},
    need::{
        At, Cap, Clock, Defer, EachChild, Fire, Members, Mut, OwnKey, Pos, Ref, Requests,
        SequentialNeeds, Under, View,
    },
    nitori_hetero::{List, list_pat},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    dispatch::{DispatchFacts, FrameReceivers},
    error::{ConnectionErrorOf, ConnectionErrorPosition, ConnectionErrorsOf},
    kind::{self, ConnectionRequest, LogicalPathAdmissions, LogicalPathRequest, PathEntryKey},
    role::{ActiveLinkPath, ActiveLinkPathChanged, LinkPathExpiryChanged},
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    start::PartStarts,
    v1::{
        Choices, LocalConnectionIdStrategyOf,
        close::roles_driver::close_rtt_estimate,
        close_request::DatagramAcceptance,
        confirmation::HandshakeConfirmation,
        connection_ids::{
            ConnectionIdFactoryOf, ConnectionIdFactoryStateOf, LocalConnectionIdRegistrationOf,
            PathDestinationConnectionIdsOf,
            receive_driver::{PendingPeerIds, retirement_pto},
        },
        dispatch::frames_driver::ReceiveAck,
        driver_declarations::{
            AskNoViablePathAfterAbandon, IdleTimeout, LinkPathExpiry, PacketNumbers,
            PendingProbePings, RecoveryPeerLimits, RecoveryRtt, RecoveryThresholds, RttOf,
        },
        events::EventInitiator,
        migration::{
            MigrationPolicy,
            rules::{
                ConnectionMigrationOf,
                native::{abandoned_settling, settle_abandoned_links},
            },
        },
        packet_service::{Application, frame::ReceiveWith},
        path_availability::driver::AbandonedPaths,
        state_choices::MigrationPolicyOf,
    },
};
use sakuya_wire::parts::{Alternative, PartsError};
use sakuya_wire_multipath::{frame::Frame, path_id::PathId};

use crate::{
    LinkPathId, MultipathChoices, Part,
    application::states::PathHandleStates,
    blocked::MultipathLocalConnectionIdStrategy,
    error::ConnectionError,
    feedback::member_key,
    paths::{
        MultipathConnectionIdFactory, PathAdmissions, PathStatus, PeerAbandonAction,
        PeerStatusChange,
    },
    preparation::PathTableOf,
    receiving::{ReceivePathAck, ReceivePathLocalIds, ReceivePathNewConnectionId},
    sending::PathControlPending,
};

/// This side's end of the links of the choices `T`.
type LocalOf<T> = <<T as ConnectionChoices>::Link as sakuya_link::Link>::Local;
/// The peer's end of the links of the choices `T`.
type PeerOf<T> = <<T as ConnectionChoices>::Link as sakuya_link::Link>::Peer;
type ReceiverTypes<T, P, A> = fn() -> (T, P, A);
type Facts<T, P> = DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>;

/// Frame receiver for the multipath protocol part.
pub struct ReceiveMultipath<T, P, A>(PhantomData<ReceiverTypes<T, P, A>>);

#[nitori_driver::export_needs(export)]
impl<T, P, A> Contribute<FrameReceivers> for ReceiveMultipath<T, P, A>
where
    T: Choices<Host: MultipathChoices, Clock: 'static>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + 'static,
    A: ReceiveAck<T, P>,
    MigrationPolicyOf<T>: MigrationPolicy<LocalOf<T>, PeerOf<T>, InstantOf<T>>,
{
    type Needs = SequentialNeeds<
        List![
            Cap<ReceivePathAck<T, P, A>>,
            Cap<ReceivePathNewConnectionId<T, P>>,
            Cap<ReceivePathLocalIds<T, P>>,
            EachChild<DatagramAcceptance, PathEntryKey<P>, SequentialNeeds<List![
                Under<PathEntryKey<P>, Ref<ActiveLinkPath<LinkIdOf<T>>>>,
                EachChild<
                    PathEntryKey<P>, PacketNumbers, EachChild<PacketNumbers, PendingProbePings,
                        List![
                            Ref<PathEntryKey<P>>,
                            OwnKey<LinkIdOf<T>>,
                            Under<PendingProbePings, Ref<RecoveryRtt<RttOf<T, P>>>>,
                        ]
                    >
                >,
            ]>>,
            List![
                Ref<RecoveryThresholds>,
                Ref<RecoveryPeerLimits>,
                Under<DatagramAcceptance, Ref<IdleTimeout<InstantOf<T>>>>,
            ],
            // The tree projection reads need types as spelled: no aliases.
            EachChild<DatagramAcceptance, PathEntryKey<P>,
                Under<PathEntryKey<P>, Ref<ConnectionMigrationOf<T>>>,
            >,
            Cap<HandshakeConfirmation>,
            List![
                Under<DatagramAcceptance, List![
                    Mut<PathTableOf<T>>, Mut<LogicalPathAdmissions<P>>, Mut<ConnectionIdFactoryStateOf<T, P>>,
                ]>,
                Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
                Clock<<T as ConnectionChoices>::Clock>,
                At<DatagramAcceptance, Defer<PathControlPending>>,
                Mut<PathHandleStates>,
            ],
            Cap<AskNoViablePathAfterAbandon<T, P>>,
            EachChild<DatagramAcceptance, PathEntryKey<P>, SequentialNeeds<List![
                Under<
                    PathEntryKey<P>,
                    List![Mut<ConnectionMigrationOf<T>>, Mut<ActiveLinkPath<LinkIdOf<T>>>],
                >,
                EachChild<PathEntryKey<P>, PacketNumbers, SequentialNeeds<List![
                    EachChild<PacketNumbers, PendingProbePings, SequentialNeeds<List![
                        List![
                            OwnKey<LinkIdOf<T>>,
                            Mut<LinkPathExpiry<InstantOf<T>>>,
                            Under<PendingProbePings, Ref<RecoveryRtt<RttOf<T, P>>>>,
                        ],
                        Fire<LinkPathExpiryChanged>,
                        Fire<ActiveLinkPathChanged>,
                    ]>>,
                ]>>,
            ]>>,
            Requests<NodeRequest<kind::Connection<T, P>, kind::LogicalPath<T, P>>>,
            Under<DatagramAcceptance, Mut<PathDestinationConnectionIdsOf<T>>>,
        ],
    >;
}

// Path control uses only the original receive view, independently of
// the stream set and datagram queues selected by the driver owner.
impl<T, P, A, S, D, Item, Arg, Output> ReceiveWith<Application<S, D>, Item, Arg, Output>
    for ReceiveMultipath<T, P, A>
where
    Self: DispatchRun<FrameReceivers, Item, Arg, Output>,
{
    fn receive_with<I: Pos>(
        view: View<'_, Self::Needs, I>,
        _: &mut Application<S, D>,
        item: Item,
        arg: Arg,
    ) -> Output {
        <Self as DispatchRun<FrameReceivers, Item, Arg, Output>>::dispatch_run::<I>(view, item, arg)
    }
}

impl<T, P, A>
    DispatchRun<FrameReceivers, Frame, (&Facts<T, P>, bool), Result<(), ConnectionErrorOf<P>>>
    for ReceiveMultipath<T, P, A>
where
    T: Choices<Host: MultipathChoices, Clock: 'static>,
    P: LogicalPathKeys<
            Key = PathId,
            Admission = PathAdmissions,
            LinkPathIdentifier<LinkIdOf<T>> = LinkPathId<LinkIdOf<T>>,
        > + PartStarts<T, P>
        + ConnectionErrorsOf
        + ConnectionErrorPosition<Part>
        + 'static,
    P::ConnectionErrors: Alternative<ConnectionError, <P as ConnectionErrorPosition<Part>>::Index>,
    A: ReceiveAck<T, P>,
    ConnectionIdFactoryOf<T>: MultipathConnectionIdFactory,
    LocalConnectionIdStrategyOf<T>:
        MultipathLocalConnectionIdStrategy<LocalConnectionIdRegistrationOf<T>>,
    MigrationPolicyOf<T>: MigrationPolicy<LocalOf<T>, PeerOf<T>, InstantOf<T>>,
{
    fn dispatch_run<I: Pos>(
        steps: View<'_, Self::Needs, I>,
        frame: Frame,
        (packet, closing): (&Facts<T, P>, bool),
    ) -> Result<(), ConnectionErrorOf<P>> {
        if closing {
            return Ok(());
        }
        let result = match frame {
            Frame::PathAck(frame) => steps.next(|ack| ack.receive(&frame, packet)).0,
            Frame::PathNewConnectionId(frame) => {
                steps.skip().next(|ids| ids.receive(&frame)).0.map(drop)
            }
            Frame::PathRetireConnectionId(frame) => steps
                .skip()
                .skip()
                .next(|ids| ids.retire(&frame, packet))
                .0
                .map(drop),
            Frame::PathCidsBlocked(frame) => steps
                .skip()
                .skip()
                .next(|ids| ids.blocked(&frame))
                .0
                .map(drop),
            Frame::PathAbandon(frame) => {
                let key = frame.path_id().get();
                // Use the active link on the target. If there is none, use
                // the carrying link's timeout, never an unrelated path's.
                let (estimate, next) = steps.skip().skip().skip().next(|mut paths| {
                    let mut target = None;
                    let mut carrier = None;
                    paths.for_each_mut(|_, steps| {
                        let (active_link, next) = steps.next(|sides| {
                            sides
                                .iter()
                                .next()
                                .and_then(|(_, active)| active.link().cloned())
                        });
                        next.next(|mut children| {
                            children.for_each_mut(|_, mut links| {
                                links.for_each_mut(|_, list_pat![entry, link, rtts]| {
                                    let estimate = || {
                                        rtts.iter().next().map(|(_, rtt)| close_rtt_estimate(rtt))
                                    };
                                    if entry.0 == key && active_link.as_ref() == Some(&link) {
                                        target = estimate();
                                    }
                                    if entry.0 == packet.link_path().path
                                        && link == packet.link_path().link
                                    {
                                        carrier = estimate();
                                    }
                                });
                            });
                        });
                    });
                    target.or(carrier)
                });
                let (pto, next) = next.next(|list_pat![thresholds, peer, timeouts]| {
                    timeouts.iter().next().map(|(_, idle)| {
                        retirement_pto(thresholds, peer, idle, estimate.into_iter())
                    })
                });
                let Some(pto) = pto else {
                    // The open phase and its path table have ended.
                    return Ok(());
                };
                let (settling, next) =
                    next.next(|mut entries| abandoned_settling::<T, P, _>(&mut entries, &key, pto));
                let (confirmation, next) = next.next(|confirmation| confirmation);
                let (settle, next) = next.next(|list_pat![mut tables, requests, clock, _, _]| {
                    let (_, list_pat![table, permissions, factory]) = tables
                        .iter_mut()
                        .next()
                        .ok_or_else(|| PathTableOf::<T>::not_negotiated(frame.type_value()))?;
                    let paths = table.negotiated_mut(frame.type_value())?;
                    let action = paths.receive_abandon(&mut permissions.paths, &frame)?;
                    if action == PeerAbandonAction::Ignore {
                        return Ok((false, None));
                    }
                    let push = |request| {
                        requests.push(NodeRequest::new(KeyAddress::here(), request));
                    };
                    if action == PeerAbandonAction::Respond {
                        PendingPeerIds::<T, P> {
                            factory,
                            admissions: permissions,
                        }
                        .cancel(&key);
                        // Answer first, so that the entry stays with the
                        // answer when its send side ends (§3.4).
                        push(ConnectionRequest::AnswerAbandon(key));
                        // The path sends nothing more: its send side ends
                        // with the peer's connection IDs for it (§3.4).
                        push(ConnectionRequest::EndSendSide(key));
                    }
                    // A logical path, if there is one, keeps receiving for
                    // three PTOs, or ends at once if the clock cannot
                    // represent that time (§3.4). One already retained
                    // keeps its retention.
                    push(ConnectionRequest::AddRetention {
                        path: key,
                        until: pto
                            .checked_mul(3)
                            .and_then(|by| clock.checked_add(packet.at(), by)),
                        error: frame.error_code().get(),
                    });
                    if action == PeerAbandonAction::Respond
                        && let Some(next) = table.prepare(confirmation, &mut permissions.paths)
                    {
                        push(ConnectionRequest::AddLogicalPath(next));
                    }
                    // Only a path that still had its send side changes its
                    // link paths. An end past what the instant type
                    // represents is none: the link path settles until now.
                    let respond = action == PeerAbandonAction::Respond;
                    Ok((
                        respond,
                        settling
                            .filter(|_| respond)
                            .map(|by| clock.checked_add(packet.at(), by).unwrap_or(packet.at())),
                    ))
                });
                settle.map(|(respond, until)| {
                    let next = match until {
                        // With its send side, the path loses its active link
                        // path and its candidates in the same change (§3.4).
                        Some(until) => {
                            // Without another usable path the policy decides
                            // before the link paths settle (RFC 10069 §3.4).
                            let ((), next) = next.next(|loss| {
                                loss.abandoned(AbandonedPaths {
                                    paths: &[(key, frame.error_code().get())],
                                    initiator: EventInitiator::Remote,
                                });
                            });
                            let (candidates, next) = next.next(|mut entries| {
                                settle_abandoned_links::<T, P, _>(&mut entries, &key, until)
                            });
                            next.next(|path_requests| {
                                for link in candidates {
                                    path_requests.push(NodeRequest::new(
                                        kind::LogicalPath::<T, P>::at(key),
                                        LogicalPathRequest::EndLinkPath(link),
                                    ));
                                }
                            })
                            .1
                        }
                        None => next.skip().skip().skip(),
                    };
                    // The send side ends after this packet. The frames for
                    // the path's connection IDs later in it, of version 1
                    // as of multipath, are ignored meanwhile (§4).
                    if respond {
                        next.next(|mut sides| {
                            if let Some(ids) = sides.get_mut(member_key(&key)) {
                                ids.end_after_loan();
                            }
                        });
                    }
                })
            }
            other => {
                let (confirmation, next) = steps
                    .skip()
                    .skip()
                    .skip()
                    .skip()
                    .skip()
                    .skip()
                    .next(|confirmation| confirmation);
                next.next(|list_pat![mut tables, requests, _, pending, states]| {
                    let (_, list_pat![table, permissions, factory]) = tables
                        .iter_mut()
                        .next()
                        .ok_or_else(|| PathTableOf::<T>::not_negotiated(other.type_value()))?;
                    match other {
                        Frame::MaxPathId(frame) => {
                            let paths = table.negotiated(frame.type_value())?;
                            let before = paths.peer_limit();
                            let cursor = paths.preparation_cursor();
                            if let Some(key) = table.receive_limit(
                                &frame,
                                confirmation,
                                &mut permissions.paths,
                                factory.factory_mut(),
                            )? {
                                requests.push(NodeRequest::new(
                                    KeyAddress::here(),
                                    ConnectionRequest::AddLogicalPath(key),
                                ));
                            } else if table.negotiated(frame.type_value())?.preparation_cursor()
                                > cursor
                            {
                                // Only abandoned IDs were crossed. No node will
                                // start to wake an open for its next limit hint.
                                states.wake_openers();
                            }
                            // Frames naming the newly allowed path IDs,
                            // such as an answer to the peer's
                            // abandonment, waited for it (§4).
                            if table.negotiated(frame.type_value())?.peer_limit() > before {
                                pending.defer();
                            }
                            Ok(())
                        }
                        Frame::PathsBlocked(frame) => {
                            let paths = table.negotiated_mut(frame.type_value())?;
                            let before = paths.pending_max_path_id();
                            paths.receive_paths_blocked(&frame)?;
                            if paths.pending_max_path_id() != before {
                                pending.defer();
                            }
                            Ok(())
                        }
                        Frame::PathStatusAvailable(frame) => {
                            // A changed status can move the path's link
                            // paths between the send strategy's tiers:
                            // every sender plans again.
                            let change = table
                                .negotiated_mut(frame.type_value())?
                                .receive_path_status(
                                    frame.path_id().get(),
                                    PathStatus::Available,
                                    frame.path_status_sequence_number().get(),
                                    frame.type_value(),
                                )?;
                            if change == PeerStatusChange::Changed {
                                pending.defer();
                            }
                            Ok(())
                        }
                        Frame::PathStatusBackup(frame) => {
                            // A changed status can move the path's link
                            // paths between the send strategy's tiers:
                            // every sender plans again.
                            let change = table
                                .negotiated_mut(frame.type_value())?
                                .receive_path_status(
                                    frame.path_id().get(),
                                    PathStatus::Backup,
                                    frame.path_status_sequence_number().get(),
                                    frame.type_value(),
                                )?;
                            if change == PeerStatusChange::Changed {
                                pending.defer();
                            }
                            Ok(())
                        }
                        _ => unreachable!("the other frames used their own target loans"),
                    }
                })
                .0
            }
        };
        result
            .map_err(P::ConnectionErrors::inject)
            .map_err(PartsError)
    }
}
