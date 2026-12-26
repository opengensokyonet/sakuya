//! Apply migration admission to the paths of the connection driver.

mod concluded;
mod processed;
pub use crate::v1::migration::driver::{
    ArrivalPath, check_address, check_current_address, check_old_address, note_address_arrival,
};
pub(crate) use concluded::apply_validation_at;
pub use concluded::{ApplyValidation, apply_validation};
pub(in crate::v1) use processed::apply_ordered_packet;
pub use processed::{
    ApplyProcessedPacket, MigrationMember, MigrationRequests, RecoveryPath, RecoveryPaths,
    apply_processed_packet,
};

use core::time::Duration;

use nitori_driver::{
    need::{
        EachChild, Fire, Members as _, Mut, OwnKey, Pos, Ref, RequestBox, Scope, SequentialNeeds,
        Under,
    },
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_hetero::{List, list_pat};
use sakuya_link::Link;

use crate::{
    kind::{
        Connection, ConnectionRequest, LinkPathStart, LogicalPath, LogicalPathRequest,
        PathEntryKey, entry_key,
    },
    role::{
        ActiveLinkPath, ActiveLinkPathChanged, LinkPathExpiryChanged, LinkPathInitialRole,
        driver::LinkPathExpiry,
    },
    send_strategy::LinkPathRoleKind,
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, Part,
        recovery::{RttOf, driver::RecoveryRtt},
        send::PendingProbePings,
        spaces::driver::PacketNumbers,
    },
};

use super::{
    AddressValidation, AdmittedLinkPath, ConnectionId, ConnectionMigrationOf,
    DisableActiveMigration, Gathered, InstantOf, LinkFacts, LinkIdOf, LinkPathMigrationOf,
    LocalConnectionIdUsedByPeer, LocalHandshakeConnectionId, LocalOf, LocalTransportParameters,
    Lookup, MigrationPolicy, MigrationPolicyOf, PeerOf, SettlingContext, admit_path,
};

/// A path entry's migration state, on its send side.
#[doc(hidden)]
pub type AbandonedPathMigration<T, P> = Under<PathEntryKey<P>, Ref<ConnectionMigrationOf<T>>>;

/// A path entry's migration state, then the link paths of its logical
/// path: what the abandonment of the path changes.
#[doc(hidden)]
pub type AbandonedPathLinks<T, P> = SequentialNeeds<
    List![
        Under<
            PathEntryKey<P>,
            List![
                Mut<ConnectionMigrationOf<T>>,
                Mut<ActiveLinkPath<LinkIdOf<T>>>
            ],
        >,
        EachChild<
            PathEntryKey<P>,
            PacketNumbers,
            SequentialNeeds<
                List![EachChild<
                    PacketNumbers,
                    PendingProbePings,
                    SequentialNeeds<
                        List![
                            List![
                                OwnKey<LinkIdOf<T>>,
                                Mut<LinkPathExpiry<InstantOf<T>>>,
                                Under<PendingProbePings, Ref<RecoveryRtt<RttOf<T, P>>>>,
                            ],
                            Fire<LinkPathExpiryChanged>,
                            Fire<ActiveLinkPathChanged>,
                        ],
                    >,
                >],
            >,
        >,
    ],
>;

/// How long the active link path of the path kept under `target` settles
/// once the path is abandoned (RFC 10069 §3.4): as long as the migration
/// policy keeps a link path that leaves the active role, given its probe
/// timeout `pto`. `None` when the path has no send side: it was abandoned
/// before, and its link paths changed then.
#[doc(hidden)]
pub fn abandoned_settling<T, P, I>(
    entries: &mut Scope<'_, AbandonedPathMigration<T, P>, I>,
    target: &PathKey<P>,
    pto: Duration,
) -> Option<Duration>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    I: Pos,
    MigrationPolicyOf<T>: MigrationPolicy<LocalOf<T>, PeerOf<T>, InstantOf<T>>,
{
    entries
        .with_key(entry_key::<P, _>(target), |sides| {
            sides
                .iter()
                .next()
                .map(|(_, migration)| migration.policy().settling_for(&SettlingContext { pto }))
        })
        .flatten()
}

/// The path kept under `target` is abandoned while it still has its send
/// side, which ends with the next structural change. Until then its
/// migration state switches nothing, so that the rest of the packet and
/// its validation conclusions do not make a link path active again. Its
/// active link path enters `Settling`, ending at `until`
/// ([`abandoned_settling`]); a link path settling, closing or draining
/// keeps its role. Returns the candidates, which the caller ends.
#[doc(hidden)]
pub fn settle_abandoned_links<T, P, I>(
    entries: &mut Scope<'_, AbandonedPathLinks<T, P>, I>,
    target: &PathKey<P>,
    until: InstantOf<T>,
) -> Vec<LinkIdOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    I: Pos,
{
    let mut candidates = Vec::new();
    entries.with_key(entry_key::<P, _>(target), |steps| {
        let (previous_active, steps) = steps.next(|mut sides| {
            if let Some((_, list_pat![migration, active])) = sides.iter_mut().next() {
                migration.abandon();
                let previous = active.link().cloned();
                active.set(None);
                previous
            } else {
                None
            }
        });
        steps.next(|mut paths| {
            paths.for_each_mut(|_, steps| {
                steps.next(|mut links| {
                    links.for_each_mut(|_, steps| {
                        let ((expiry_changed, active_changed), steps) =
                            steps.next(|list_pat![link, expiry, recovery]| {
                                if previous_active.as_ref() == Some(&link) {
                                    let expiry_changed = expiry.set_settling(until).is_some();
                                    (expiry_changed, true)
                                } else {
                                    if recovery.is_empty()
                                        && !expiry.is_settling()
                                        && !expiry.is_closing()
                                    {
                                        candidates.push(link.clone());
                                    }
                                    (false, false)
                                }
                            });
                        let steps = if expiry_changed {
                            steps.next(|mut firing| firing.fire(())).1
                        } else {
                            steps.skip()
                        };
                        if active_changed {
                            steps.next(|mut firing| firing.fire(()));
                        }
                    });
                });
            });
        });
    });
    candidates
}

/// The migration facts of a link path and its matching logical link entry.
#[doc(hidden)]
pub struct MigrationPath<'a, T: Choices> {
    pub link: &'a LinkIdOf<T>,
    pub role: LinkPathRoleKind,
    pub migration: &'a LinkPathMigrationOf<T>,
    pub used: &'a LocalConnectionIdUsedByPeer,
    pub entry: Option<&'a LinkFacts>,
}

impl<T: Choices> MigrationPath<'_, T> {
    fn gathered(&self) -> Gathered<T> {
        Gathered {
            link: self.link.clone(),
            role: self.role,
            since: self.migration.since(),
            awaits: self.migration.awaiting_kind(),
            used: self.used.get(),
            validation: self
                .entry
                .map_or(AddressValidation::NotValidated, |facts| facts.validation),
            pto: None,
        }
    }
}

/// The logical path's admission fields. Paths are in child storage order.
pub struct AdmitLinkPath<'a, T: Choices> {
    pub paths: Vec<MigrationPath<'a, T>>,
    pub local: &'a LocalHandshakeConnectionId,
    pub parameters: &'a LocalTransportParameters<Part>,
    pub migration: &'a mut ConnectionMigrationOf<T>,
}

type Root<T, P> = Connection<T, P>;

/// The admission phase and the two queues of the same driver batch.
pub struct RequestLinkPath<'a, T: Choices, P: LogicalPathKeys + PartStarts<T, P> + 'static> {
    pub admission: AdmitLinkPath<'a, T>,
    pub path: PathKey<P>,
    pub root_requests: RequestBox<'a, NodeRequest<Root<T, P>, Root<T, P>>>,
    pub path_requests: RequestBox<'a, NodeRequest<Root<T, P>, LogicalPath<T, P>>>,
}

/// Queue the candidate and evictions once a packet opened on a new link.
/// Resume after the driver settles these requests.
pub fn request_link_path<T, P, D>(
    fields: RequestLinkPath<'_, T, P>,
    link: T::Link,
    destination: ConnectionId,
    now: InstantOf<T>,
) -> bool
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    MigrationPolicyOf<T>: MigrationPolicy<LocalOf<T>, PeerOf<T>, InstantOf<T>>,
    crate::v1::parameters::PartSlots<Part>: Lookup<Option<DisableActiveMigration>, D>,
{
    let RequestLinkPath {
        admission,
        path,
        root_requests,
        path_requests,
    } = fields;
    let has_validated_active = admission.migration.is_active_path_validated()
        && admission.paths.iter().any(|path| {
            path.role == LinkPathRoleKind::Active
                && path
                    .entry
                    .is_some_and(|facts| facts.validation == AddressValidation::Validated)
        });
    let activate_on_validation = admission.migration.follows_peer()
        && (admission.migration.is_opening() || !has_validated_active);
    let Some(admitted) = admit_link_path::<T, D>(admission, link.id(), destination, now) else {
        return false;
    };
    let root = KeyAddress::<Root<T, P>, Root<T, P>>::here();
    let at = LogicalPath::<T, P>::at(path.clone());
    root_requests.push(NodeRequest::new(
        root,
        ConnectionRequest::AddLinkPath {
            path,
            link: link.id().clone(),
            start: LinkPathStart {
                link,
                role: LinkPathInitialRole::Candidate {
                    activate_on_validation,
                },
                peer_switched_local_id: admitted.peer_switched_local_id,
                // The peer's packet came first: what is sent answers it,
                // within three times what arrived (RFC 9000 §8, §9.3), for a
                // client on a path it follows the peer on too.
                amplification_prepayment: 0,
                validation: Some(AddressValidation::NotValidated),
                peer_address_may_change: false,
            },
        },
    ));
    for over in admitted.end {
        path_requests.push(NodeRequest::new(
            at.clone(),
            LogicalPathRequest::EndLinkPath(over),
        ));
    }
    true
}

/// Ask the policy about a new link after a packet on it has authenticated.
pub fn admit_link_path<T, D>(
    fields: AdmitLinkPath<'_, T>,
    link: &LinkIdOf<T>,
    destination: ConnectionId,
    now: InstantOf<T>,
) -> Option<AdmittedLinkPath<LinkIdOf<T>>>
where
    T: Choices,
    MigrationPolicyOf<T>: MigrationPolicy<LocalOf<T>, PeerOf<T>, InstantOf<T>>,
    crate::v1::parameters::PartSlots<Part>: Lookup<Option<DisableActiveMigration>, D>,
{
    let AdmitLinkPath {
        paths,
        local,
        parameters,
        migration,
    } = fields;
    let gathered: Vec<_> = paths.iter().map(MigrationPath::gathered).collect();
    let zero_length = local.get() == ConnectionId::EMPTY;
    let disabled = parameters
        .sent()
        .is_some_and(|slots| Lookup::<Option<DisableActiveMigration>, D>::get(slots).is_some());
    admit_path::<T>(
        migration,
        &gathered,
        link,
        destination,
        zero_length,
        disabled,
        now,
    )
}
