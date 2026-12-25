//! Reborrow each link during migration and validation.

use crate::kind::PathEntryKey;
use crate::v1::connection_ids::PathLocalConnectionIdsOf;
use core::marker::PhantomData;

use nitori_driver::{
    capability::Capability,
    need::{
        At, Clock, Defer, EachChild, Fire, LentClock, Members, Mut, OwnKey, Pos, Ref, Requests,
        SequentialNeeds, Under, View,
    },
    nitori_hetero::{List, list_pat},
    request::NodeRequest,
};
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_wire::version::Version;
use sakuya_wire_v1::{connection_id::ConnectionId, header::LongHeaderVersion as _};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    connection_id::DestinationConnectionIdStrategy,
    kind,
    protocol::{InitialKeysOf, ProtocolList, VersionOf},
    role::{
        ActiveLinkPath, ActiveLinkPathChanged, LinkPathExpiryChanged, derive_link_path_role,
        driver::LinkPathExpiry,
    },
    send_strategy::LinkPathRoleKind,
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices,
        advancing::cancel_driver::HandshakeCancellation,
        close_request::DatagramAcceptance,
        component_events::{
            DestinationConnectionIdsChanged, LocalConnectionIdsChanged, NewTokenPendingChanged,
            PathChallengePendingChanged,
        },
        connection_ids::{
            LocalConnectionIdIssuer, LocalConnectionIdUsedByPeer, LocalHandshakeConnectionId,
            PathDestinationConnectionIdsOf, ResetTokenRegistrarOf, receive_driver::LocalIdFields,
            timer::ConnectionIdDeadlinesChanged,
        },
        keys::InitialKeySlot,
        link::LinkFacts,
        migration::rules::{
            ConnectionMigrationOf, LinkPathMigrationOf,
            native::{
                ApplyProcessedPacket, ApplyValidation, MigrationMember, MigrationPath,
                MigrationRequests, RecoveryPath, RecoveryPaths,
            },
        },
        path_validation::{
            AdditionalPathValidationFailed, PathValidationOf, PathValidationOutcome,
        },
        pto::driver::RecoveryThresholds,
        recovery::{
            LinkPathCongestionState, RttOf, driver::RecoveryRtt, timeout_driver::RecoveryPeerLimits,
        },
        send::PendingProbePings,
        sending::LinkPathSendingLimits,
        spaces::driver::PacketNumbers,
        state_choices::{StateMakerChoices, StateSide},
    },
};

/// Reborrows link paths and connection migration state across a migration or validation batch.
#[doc(hidden)]
#[allow(
    clippy::type_complexity,
    reason = "the marker names the components and choices of the declared loan"
)]
pub struct V1ReceiveMigration<T, P, Tokens>(PhantomData<fn() -> (T, P, Tokens)>);

/// The lent short-loan state for one v1 migration or validation batch.
#[doc(hidden)]
#[allow(
    clippy::type_complexity,
    reason = "the loan retains the migration phase sequence"
)]
pub struct DeclaredMigration<'t, I: Pos, T, P, Tokens>
where
    T: Choices<Clock: 'static>,
    P: ProtocolList + LogicalPathKeys + PartStarts<T, P> + 'static,
    VersionOf<P>: VersionProtection<<T as StateMakerChoices>::Crypto>,
    Tokens: 'static,
{
    steps: View<'t, <V1ReceiveMigration<T, P, Tokens> as Capability>::Needs, I>,
}

crate::v1::input::driver::__v1_branch_tree! {
    cap [V1ReceiveMigration<T, P, Tokens>] [T, P, Tokens];
    loan [pub(self)] DeclaredMigration [T, P, Tokens];
    where [
        T: Choices<Clock: 'static>,
        P: ProtocolList + LogicalPathKeys + PartStarts<T, P> + 'static,
        VersionOf<P>: VersionProtection<<T as StateMakerChoices>::Crypto>,
        Tokens: 'static,
    ];
    branches {
        arrival_fields => [List![
            Under<PathEntryKey<P>, List![Ref<PathDestinationConnectionIdsOf<T>>, Ref<ActiveLinkPath<LinkIdOf<T>>>]>,
            Under<PacketNumbers, List![
                OwnKey<LinkIdOf<T>>, Ref<LinkPathExpiry<InstantOf<T>>>, Ref<LocalConnectionIdUsedByPeer>,
                Under<PendingProbePings, Ref<RecoveryRtt<RttOf<T, P>>>>,
            ]>,
            Ref<LocalHandshakeConnectionId>,
            Under<DatagramAcceptance, Ref<HandshakeCancellation>>,
            Under<DatagramAcceptance, Ref<LinkPathSendingLimits>>,
        ]];
        paths => [List![
            Ref<RecoveryPeerLimits>, Ref<RecoveryThresholds>,
            Under<PathEntryKey<P>, Ref<ActiveLinkPath<LinkIdOf<T>>>>,
            Under<DatagramAcceptance, Ref<HandshakeCancellation>>,
            Under<DatagramAcceptance, Ref<LinkPathSendingLimits>>,
            Under<PacketNumbers, List![
                OwnKey<LinkIdOf<T>>, Ref<LinkPathExpiry<InstantOf<T>>>,
                Ref<LinkPathMigrationOf<T>>, Ref<LocalConnectionIdUsedByPeer>,
            ]>,
            Under<DatagramAcceptance, List![OwnKey<LinkIdOf<T>>, Ref<LinkFacts>]>,
            Under<PacketNumbers, List![
                Ref<RecoveryRtt<RttOf<T, P>>>, At<PendingProbePings, OwnKey<LinkIdOf<T>>>,
            ]>,
        ]];
        state => [List![
            Under<PathEntryKey<P>, Mut<ConnectionMigrationOf<T>>>,
            Clock<<T as ConnectionChoices>::Clock>,
        ]];
        active_link => [Under<PathEntryKey<P>, Mut<ActiveLinkPath<LinkIdOf<T>>>>];
        links => [Under<PacketNumbers, List![OwnKey<LinkIdOf<T>>, Ref<PendingProbePings>]>];
        member => [List![
            Under<PacketNumbers, List![
                OwnKey<LinkIdOf<T>>, Mut<LinkPathExpiry<InstantOf<T>>>,
                Mut<LinkPathMigrationOf<T>>, Mut<LocalConnectionIdUsedByPeer>,
                Under<PendingProbePings, Mut<PathValidationOf<T>>>,
            ]>,
            Clock<<T as ConnectionChoices>::Clock>,
        ]];
        flights => [Under<PacketNumbers, List![
            Mut<LinkPathCongestionState<InstantOf<T>>>, At<PendingProbePings, OwnKey<LinkIdOf<T>>>,
        ]>];
        role_notices => [EachChild<PacketNumbers, PendingProbePings,
            SequentialNeeds<List![OwnKey<LinkIdOf<T>>, Fire<ActiveLinkPathChanged>]>,
        >];
        expiry_notices => [EachChild<PacketNumbers, PendingProbePings,
            SequentialNeeds<List![OwnKey<LinkIdOf<T>>, Fire<LinkPathExpiryChanged>]>,
        >];
        challenge_notices => [EachChild<PacketNumbers, PendingProbePings,
            SequentialNeeds<List![OwnKey<LinkIdOf<T>>, Fire<PathChallengePendingChanged>]>,
        >];
        failure_notices => [EachChild<PacketNumbers, PendingProbePings,
            SequentialNeeds<List![OwnKey<LinkIdOf<T>>, Fire<AdditionalPathValidationFailed>]>,
        >];
        used_id => [List![
            Mut<PathLocalConnectionIdsOf<T>>,
            Under<DatagramAcceptance, Mut<LocalConnectionIdIssuer<<T as StateMakerChoices>::ConnectionIdIssuer>>>,
        ]];
        destination_ids => [Under<PathEntryKey<P>, Mut<PathDestinationConnectionIdsOf<T>>>];
        destination_ids_changed => [Defer<DestinationConnectionIdsChanged>];
        id_deadlines => [Defer<ConnectionIdDeadlinesChanged>];
        local_ids => [Fire<LocalConnectionIdsChanged>];
        requests => [List![
            nitori_driver::need::At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
            Requests<NodeRequest<kind::Connection<T, P>, kind::LogicalPath<T, P>>>,
            Requests<NodeRequest<kind::Connection<T, P>, kind::LinkPath<T, P>>>,
        ]];
        initial_keys => [Ref<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>];
        tokens => [Mut<Tokens>];
        token_notice => [At<DatagramAcceptance, Fire<NewTokenPendingChanged>>];
    }
}

impl<I: Pos, T, P, Tokens> ApplyProcessedPacket<T, P> for DeclaredMigration<'_, I, T, P, Tokens>
where
    T: Choices<Clock: 'static>,
    P: ProtocolList + LogicalPathKeys + PartStarts<T, P> + 'static,
    VersionOf<P>: VersionProtection<<T as StateMakerChoices>::Crypto>,
    Tokens: 'static,
{
    fn arrival<R>(
        &mut self,
        over: &LinkIdOf<T>,
        read: impl FnOnce(
            &LocalHandshakeConnectionId,
            LinkPathRoleKind,
            &LocalConnectionIdUsedByPeer,
        ) -> R,
    ) -> Option<R> {
        self.arrival_fields(|list_pat![sides, paths, local, open, sending]| {
            // An abandoned path no longer migrates: without its send side,
            // the packet is processed as if over an unknown link.
            let (_, list_pat![_, active]) = sides.iter().next()?;
            let (_, list_pat![_, expiry, used, recovery]) =
                paths.iter().find(|(_, fields)| &fields.0 == over)?;
            let open_alive = !open.is_empty();
            let before_draining_alive = !sending.is_empty();
            let role = derive_link_path_role(
                over,
                active.link(),
                true,
                !recovery.is_empty(),
                expiry.is_settling(),
                open_alive,
                before_draining_alive,
            );
            Some(read(local, role, used))
        })
    }

    fn with_recovery_paths<R>(&mut self, read: impl FnOnce(RecoveryPaths<'_, T, P>) -> R) -> R {
        self.paths(
            |list_pat![
                peer, thresholds, sides, open, sending, links, entries, recoveries
            ]| {
                let side = sides.iter().next();
                let has_send_side = side.is_some();
                let active_link = side.and_then(|(_, active)| active.link());
                let open_alive = !open.is_empty();
                let before_draining_alive = !sending.is_empty();
                let paths = links
                    .iter()
                    .map(|(_, list_pat![link, expiry, migration, used])| {
                        let rtt = recoveries
                            .iter()
                            .find_map(|(_, list_pat![rtt, key])| (link == key).then_some(*rtt));
                        let entry = entries
                            .iter()
                            .find_map(|(_, list_pat![key, facts])| (link == key).then_some(*facts));
                        let role = derive_link_path_role(
                            link,
                            active_link,
                            has_send_side,
                            rtt.is_some(),
                            expiry.is_settling(),
                            open_alive,
                            before_draining_alive,
                        );
                        RecoveryPath {
                            path: MigrationPath {
                                link,
                                role,
                                migration,
                                used,
                                entry,
                            },
                            rtt,
                        }
                    })
                    .collect();
                read(RecoveryPaths {
                    paths,
                    peer,
                    thresholds,
                })
            },
        )
    }

    fn with_migration<R>(
        &mut self,
        run: impl FnOnce(&mut ConnectionMigrationOf<T>, &LentClock<T::Clock>) -> R,
    ) -> Option<R> {
        self.state(|list_pat![mut sides, clock]| {
            let (_, migration) = sides.iter_mut().next()?;
            Some(run(migration, clock))
        })
    }

    fn set_active_link(&mut self, link: Option<LinkIdOf<T>>) {
        self.active_link(|mut sides| {
            if let Some((_, active)) = sides.iter_mut().next() {
                active.set(link);
            }
        });
    }

    fn link_keys(&mut self) -> Vec<LinkIdOf<T>> {
        self.links(|links| {
            links
                .iter()
                .map(|(_, list_pat![key, _])| key.clone())
                .collect()
        })
    }

    fn with_member<R>(
        &mut self,
        over: &LinkIdOf<T>,
        run: impl FnOnce(MigrationMember<'_, T>) -> R,
    ) -> Option<R> {
        self.member(|list_pat![mut links, clock]| {
            let (_, list_pat![_, expiry, migration, used, validation]) =
                links.iter_mut().find(|(_, fields)| &fields.0 == over)?;
            Some(run(MigrationMember {
                expiry,
                migration,
                used,
                validation: validation.iter_mut().next().map(|(_, v)| &mut **v),
                clock,
            }))
        })
    }

    fn has_connection_id(&mut self, link: &LinkIdOf<T>) -> bool {
        self.arrival_fields(|list_pat![sides, _, _, _, _]| {
            sides.iter().next().is_some_and(|(_, list_pat![ids, _])| {
                ids.destination().offer(link).next().is_some()
            })
        })
    }

    fn peer_address_changed(&mut self, link: &LinkIdOf<T>, other: &LinkIdOf<T>) {
        let changed = self.destination_ids(|mut sides| {
            sides.iter_mut().next().is_some_and(|(_, ids)| {
                DestinationConnectionIdStrategy::<
                    LinkIdOf<T>,
                    InstantOf<T>,
                    ResetTokenRegistrarOf<T>,
                >::on_peer_address_changed(ids.destination_mut(), link, other)
            })
        });
        if changed {
            self.id_deadlines(|firing| firing.defer());
            self.destination_ids_changed(|firing| firing.defer());
        }
    }

    fn role_changed(&mut self, over: &LinkIdOf<T>) {
        self.role_notices(|mut links| {
            let mut found = false;
            links.for_each_mut(|_, steps| {
                let (key, steps) = steps.next(|key| key);
                if &key == over {
                    found = true;
                    steps.next(|mut firing| firing.fire(()));
                }
            });
            assert!(
                found,
                "the link path whose role changed must remain live through its reaction"
            );
        });
    }

    fn expiry_changed(&mut self, over: &LinkIdOf<T>) {
        self.expiry_notices(|mut links| {
            links.for_each_mut(|_, steps| {
                let (key, steps) = steps.next(|key| key);
                if &key == over {
                    steps.next(|mut firing| firing.fire(()));
                }
            });
        });
    }

    fn challenge_changed(&mut self, over: &LinkIdOf<T>) {
        self.challenge_notices(|mut links| {
            links.for_each_mut(|_, steps| {
                let (key, steps) = steps.next(|key| key);
                if &key == over {
                    steps.next(|mut firing| firing.fire(()));
                }
            });
        });
    }

    fn record_used_id(&mut self, id: &ConnectionId, over: &LinkIdOf<T>) {
        let changed = self.used_id(|list_pat![ids, mut issuers]| {
            issuers.iter_mut().next().is_some_and(|(_, issuer)| {
                LocalIdFields::<T> { ids, issuer }.record_used_id(id, over)
            })
        });
        self.id_deadlines(|firing| firing.defer());
        if changed {
            self.local_ids(|mut firing| firing.fire(()));
        }
    }

    fn recovery_layer_moves(&mut self, link: &LinkIdOf<T>) {
        self.flights(|mut recoveries| {
            let (_, list_pat![flight, _]) = recoveries
                .iter_mut()
                .find(|(_, fields)| &fields.1 == link)
                .expect("the recovery layer that moves is on the link path it moves from");
            flight.on_link_path_changed();
        });
    }

    fn with_requests<R>(&mut self, run: impl FnOnce(MigrationRequests<'_, T, P>) -> R) -> R {
        self.requests(|list_pat![path, requests, links]| {
            run(MigrationRequests {
                path,
                requests,
                links,
            })
        })
    }
}

impl<I: Pos, T, P, Tokens> ApplyValidation<T, P> for DeclaredMigration<'_, I, T, P, Tokens>
where
    T: Choices<Clock: 'static>,
    T::Side: StateSide<NewTokens = Tokens>,
    P: ProtocolList + LogicalPathKeys + PartStarts<T, P> + 'static,
    VersionOf<P>: VersionProtection<<T as StateMakerChoices>::Crypto>,
    Tokens: 'static,
{
    fn active_version(&mut self) -> Version {
        self.initial_keys(|keys| keys.active_version().version())
    }

    fn with_tokens<R>(&mut self, run: impl FnOnce(&mut Tokens) -> R) -> R {
        self.tokens(run)
    }

    fn new_token_pending_changed(&mut self) {
        self.token_notice(|mut firing| firing.fire(()));
    }

    fn additional_path_failed(&mut self, over: &LinkIdOf<T>, outcome: PathValidationOutcome) {
        self.failure_notices(|mut links| {
            links.for_each_mut(|_, steps| {
                let (key, steps) = steps.next(|key| key);
                if &key == over {
                    steps.next(|mut firing| firing.fire(outcome));
                }
            });
        });
    }

    fn next_concluding_member<R>(
        &mut self,
        cursor: &mut usize,
        visit: impl FnOnce(&LinkIdOf<T>, MigrationMember<'_, T>) -> R,
    ) -> Option<R> {
        self.member(|list_pat![mut links, clock]| {
            for (index, (_, list_pat![key, expiry, migration, used, validation])) in
                links.iter_mut().enumerate().skip(*cursor)
            {
                let Some((_, validation)) = validation.iter_mut().next() else {
                    continue;
                };
                if validation.has_conclusion() {
                    *cursor = index;
                    return Some(visit(
                        key,
                        MigrationMember {
                            expiry,
                            migration,
                            used,
                            validation: Some(validation),
                            clock,
                        },
                    ));
                }
            }
            None
        })
    }
}
