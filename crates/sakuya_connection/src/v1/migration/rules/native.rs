//! Apply migration admission to the paths of the connection driver.

mod concluded;
mod processed;
pub use crate::v1::migration::driver::{
    ArrivalPath, check_address, check_current_address, check_old_address, note_address_arrival,
};
pub use concluded::{ApplyValidation, apply_validation};
pub use processed::{
    ApplyProcessedPacket, MigrationMember, MigrationRequests, RecoveryPath, RecoveryPaths,
    apply_processed_packet,
};

use nitori_driver::{need::RequestBox, request::NodeRequest, structure::KeyAddress};
use sakuya_link::Link;

use crate::{
    kind::{Connection, ConnectionRequest, LinkPathStart, LogicalPath, LogicalPathRequest},
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{Choices, Part},
};

use super::{
    AddressValidation, AdmittedLinkPath, ConnectionId, ConnectionIdsOf, ConnectionMigrationOf,
    DisableActiveMigration, Gathered, InstantOf, LinkFacts, LinkIdOf, LinkPathMigrationOf,
    LinkPathRole, LocalConnectionIdUsedByPeer, LocalOf, LocalTransportParameters, Lookup,
    MigrationPolicy, MigrationPolicyOf, PeerOf, admit_path,
};

/// The migration facts of a link path and its matching logical link entry.
#[doc(hidden)]
pub struct MigrationPath<'a, T: Choices> {
    pub link: &'a LinkIdOf<T>,
    pub role: &'a LinkPathRole<InstantOf<T>>,
    pub migration: &'a LinkPathMigrationOf<T>,
    pub used: &'a LocalConnectionIdUsedByPeer,
    pub entry: Option<&'a LinkFacts>,
}

impl<T: Choices> MigrationPath<'_, T> {
    fn gathered(&self) -> Gathered<T> {
        Gathered {
            link: self.link.clone(),
            role: *self.role,
            since: self.migration.since(),
            awaits: self.migration.awaits_validation(),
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
    pub ids: &'a ConnectionIdsOf<T>,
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
    let Some(admitted) = admit_link_path::<T, D>(admission, link.id(), destination, now) else {
        return false;
    };
    let root = KeyAddress::<Root<T, P>, Root<T, P>>::here();
    let at = KeyAddress::<Root<T, P>, Root<T, P>>::child::<LogicalPath<T, P>, _>(path.clone());
    root_requests.push(NodeRequest::new(
        root,
        ConnectionRequest::AddLinkPath {
            path,
            link: link.id().clone(),
            start: LinkPathStart {
                link,
                role: LinkPathRole::Candidate,
                peer_switched_local_id: admitted.peer_switched_local_id,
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
        ids,
        parameters,
        migration,
    } = fields;
    let gathered: Vec<_> = paths.iter().map(MigrationPath::gathered).collect();
    let zero_length = ids.local() == ConnectionId::EMPTY;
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
