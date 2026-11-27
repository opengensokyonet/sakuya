//! Apply migration admission to the paths of the connection driver.

mod concluded;
mod processed;
pub use concluded::{ApplyValidation, apply_validation};
pub use processed::{ApplyProcessedPacket, apply_processed_packet};

use frunk_core::{HList, hlist_pat};
use nitori_driver::{
    need::{At, Members, Mut, OwnKey, Plus, PlusView, Pos, Ref, Requests, Under},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_link::Link;

use crate::{
    kind::{Connection, ConnectionRequest, LinkPathStart, LogicalPath, LogicalPathRequest},
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{Choices, Part, confirmation::HandshakeConfirmation, spaces::driver::PacketNumbers},
};

use super::{
    AddressValidation, AdmittedLinkPath, ConnectionId, ConnectionIdsOf, ConnectionMigrationOf,
    DisableActiveMigration, Gathered, InstantOf, LinkFacts, LinkIdOf, LinkPathMigrationOf,
    LinkPathRole, LocalConnectionIdUsedByPeer, LocalOf, LocalTransportParameters, MigrationPolicy,
    MigrationPolicyOf, PeerOf, Selector, admit_path,
};

type Paths<T> = Under<
    PacketNumbers,
    HList![
        OwnKey<LinkIdOf<T>>,
        Ref<LinkPathRole<InstantOf<T>>>,
        Ref<LinkPathMigrationOf<T>>,
        Ref<LocalConnectionIdUsedByPeer>
    ],
>;
type Entries<T> = At<
    HandshakeConfirmation,
    Under<HandshakeConfirmation, HList![OwnKey<LinkIdOf<T>>, Ref<LinkFacts>]>,
>;
type AdmissionFacts<T> = HList![
    Paths<T>,
    Entries<T>,
    Ref<ConnectionIdsOf<T>>,
    Ref<LocalTransportParameters<Part>>
];
type Admission<T> = HList![AdmissionFacts<T>, Mut<ConnectionMigrationOf<T>>];

/// The arrival path's peers, the link entries and the migration policy.
pub type AdmitLinkPath<T> = Plus<Admission<T>>;

type Root<T, P> = Connection<T, P>;
type QueueAdmission<T, P> = HList![
    OwnKey<PathKey<P>>,
    Requests<NodeRequest<Root<T, P>, Root<T, P>>>,
    Requests<NodeRequest<Root<T, P>, LogicalPath<T, P>>>
];
type RequestAdmission<T, P> = HList![AdmitLinkPath<T>, QueueAdmission<T, P>];

/// The policy and requests that admit and queue a new candidate link path.
pub type RequestLinkPath<T, P> = Plus<RequestAdmission<T, P>>;

/// Queue the candidate and evictions once a packet opened on a new link.
/// Resume after the driver settles these requests.
pub fn request_link_path<T, P, D, I: Pos>(
    mut needs: PlusView<'_, RequestAdmission<T, P>, I>,
    link: T::Link,
    destination: ConnectionId,
    now: InstantOf<T>,
) -> bool
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    MigrationPolicyOf<T>: MigrationPolicy<LocalOf<T>, PeerOf<T>, InstantOf<T>>,
    crate::v1::parameters::PartSlots<Part>: Selector<Option<DisableActiveMigration>, D>,
{
    let Some(admitted) = admit_link_path::<T, D, _>(
        needs.take::<AdmitLinkPath<T>, _>(),
        link.id(),
        destination,
        now,
    ) else {
        return false;
    };
    let hlist_pat![path, root_requests, path_requests] = needs.take::<QueueAdmission<T, P>, _>();
    let root = KeyAddress::<Root<T, P>, Root<T, P>>::here();
    let at = KeyAddress::<Root<T, P>, Root<T, P>>::child::<LogicalPath<T, P>, _>(path.clone());
    root_requests.push(NodeRequest::new(
        root,
        ConnectionRequest::AddLinkPath {
            path,
            link: link.id().clone(),
            start: LinkPathStart {
                link: Some(link),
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
pub fn admit_link_path<T, D, I: Pos>(
    mut needs: PlusView<'_, Admission<T>, I>,
    link: &LinkIdOf<T>,
    destination: ConnectionId,
    now: InstantOf<T>,
) -> Option<AdmittedLinkPath<LinkIdOf<T>>>
where
    T: Choices,
    MigrationPolicyOf<T>: MigrationPolicy<LocalOf<T>, PeerOf<T>, InstantOf<T>>,
    crate::v1::parameters::PartSlots<Part>: Selector<Option<DisableActiveMigration>, D>,
{
    let (gathered, zero_length, disabled) = {
        let hlist_pat![paths, entries, ids, parameters] = needs.take::<AdmissionFacts<T>, _>();
        let gathered: Vec<_> = paths
            .iter()
            .map(|(_, hlist_pat![link, role, migration, used])| {
                let validation = entries
                    .iter()
                    .find(|(_, hlist_pat![over, _])| over == link)
                    .map_or(
                        AddressValidation::NotValidated,
                        |(_, hlist_pat![_, facts])| facts.validation,
                    );
                Gathered::<T> {
                    link: link.clone(),
                    role: **role,
                    since: migration.since(),
                    awaits: migration.awaits_validation(),
                    used: used.get(),
                    validation,
                    pto: None,
                }
            })
            .collect();
        (
            gathered,
            ids.local() == ConnectionId::EMPTY,
            parameters.sent().is_some_and(|slots| {
                Selector::<Option<DisableActiveMigration>, D>::get(slots).is_some()
            }),
        )
    };
    admit_path::<T>(
        needs.take::<Mut<ConnectionMigrationOf<T>>, _>(),
        &gathered,
        link,
        destination,
        zero_length,
        disabled,
        now,
    )
}
