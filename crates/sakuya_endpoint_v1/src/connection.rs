//! Shared client and server startup, registering the first local
//! connection ID, making the issuer of the later ones and making the
//! connection.

use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::ConnectionComposition,
    connection_id::local::ConnectionIdGenerationError,
    protocol::{ProtocolList, VersionOf},
    share::InitialLogicalPathKey,
    v1::handshake::Started,
    v1::{
        connection_ids::{FirstLocalConnectionId, LocalConnectionIdIssuer},
        state_choices::StateMakerChoices,
    },
};
use sakuya_datagram_routing_v1::route::{
    association::MatchAssociation, recognizer::ConnectionIdGenerator,
};
use sakuya_link::Link as _;
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_wire::version::Version;
use sakuya_wire_v1::connection_id::{NonEmptyCid, StatelessResetToken};
use smallvec::SmallVec;

use std::sync::Arc;

use crate::{
    choices::{
        ConnectionDatagramReceiver, EndpointChoices, LinkOf, RegistrationOf, ZeroLengthOccupancyOf,
    },
    domain::Domain,
    endpoint::{BindingStoppedError, EndpointClosedError},
    issuer::{
        EndpointConnectionIdIssuer,
        generator::{ConnectionIdSequence, GeneratedConnectionId, IntoConnectionIdSequence},
    },
    part::{ConnectionFacts, ConnectionPartsOf, CoreFacts, PartConfigs, RootStart},
    role::EndpointPartList,
    zero_length::ZeroLengthRegistration,
};

#[derive(Debug, snafu::Snafu)]
pub(crate) enum RegisterFirstLocalError {
    #[snafu(transparent)]
    Closed { source: EndpointClosedError },
    #[snafu(transparent)]
    Generation { source: ConnectionIdGenerationError },
    #[snafu(transparent)]
    BindingStopped { source: BindingStoppedError },
}

/// The first local connection ID of a connection, as
/// [`register_first_local`] registered it, with what issues the later
/// ones.
pub(crate) struct RegisteredFirstLocal<E: EndpointChoices> {
    /// The connection ID.
    pub(crate) id: FirstLocalConnectionId,
    /// The issuer, with the registration of a connection ID that is not
    /// empty, which the connection's local connection ID strategy keeps.
    pub(crate) issuer: LocalConnectionIdIssuer<EndpointConnectionIdIssuer<E>>,
}

/// The entry of a first local connection ID, registered and not yet kept.
enum Registered<E: EndpointChoices> {
    /// The caller keeps the occupancy until this registration succeeds.
    ZeroLength(RegistrationOf<E>),
    /// A connection ID that is not empty.
    Issued {
        id: NonEmptyCid,
        reset_token: StatelessResetToken,
        registration: RegistrationOf<E>,
    },
}

/// Generates and registers the first local connection ID of a connection
/// over `link`, whose datagram receiver is `receiver`; with `zero_length`,
/// the connection uses zero-length local connection IDs on that local end.
/// The connection's generator, `generator` when given and otherwise one made
/// from the endpoint's configuration, generates it and goes into the issuer
/// of the later ones, which registers them for the same receiver.
///
/// The entry is registered before the connection ID is disclosed. The entry
/// of a connection ID that is not empty goes with the issuer, for the
/// connection's local connection ID strategy to keep; `receiver` keeps the
/// entry of a zero-length one, which is registered by the local end.
///
/// # Errors
///
/// [`EndpointClosedError`] once the endpoint has been closed; nothing is
/// registered then, and `zero_length` is left as it was.
/// The same holds for a stopped original driver ([`BindingStoppedError`]).
/// A failed first generation leaves no registration either.
pub(crate) fn register_first_local<E: EndpointChoices>(
    domain: &Arc<Domain<E>>,
    receiver: &mut ConnectionDatagramReceiver<E>,
    link: &LinkOf<E>,
    zero_length: &mut Option<ZeroLengthOccupancyOf<E>>,
    generator: &mut Option<E::ConnectionIds>,
    versions: SmallVec<[Version; 2]>,
) -> Result<RegisteredFirstLocal<E>, RegisterFirstLocalError> {
    // Check before taking the caller's generator, after generation, and
    // after publication. Never hold the binding registry while running
    // the generator or the route index.
    let check = || -> Result<(), RegisterFirstLocalError> {
        let stopped = link.binding_stopped();
        if domain.is_closed_after_registering() {
            return Err(EndpointClosedError.into());
        }
        if stopped {
            return Err(BindingStoppedError.into());
        }
        Ok(())
    };
    check()?;
    let mut generator = generator
        .take()
        .unwrap_or_else(|| E::ConnectionIds::new(&domain.connection_ids))
        .into_sequence();
    let register = |association| -> Result<_, RegisterFirstLocalError> {
        check()?;
        Ok(domain.register(association, receiver, versions.iter().copied()))
    };
    let registered: Registered<E> = if zero_length.is_some() {
        Registered::ZeroLength(register(MatchAssociation::ZeroCid(
            link.id().local.clone(),
        ))?)
    } else {
        let GeneratedConnectionId {
            id,
            token: reset_token,
        } = generator.generate_unique()?;
        Registered::Issued {
            id,
            reset_token,
            registration: register(MatchAssociation::LocalCid(id))?,
        }
    };
    // If the driver stopped or the endpoint closed during registration,
    // dropping the registration revokes its entry before disclosure. The
    // caller still holds the original zero-length occupancy.
    check()?;
    let (id, registration): (_, Option<RegistrationOf<E>>) = match registered {
        Registered::ZeroLength(registration) => {
            // Only the branch with an occupancy creates this variant.
            let occupancy = zero_length.take().expect("local end was reserved");
            receiver.keep_first_local(ZeroLengthRegistration::new(registration, occupancy));
            (FirstLocalConnectionId::ZeroLength, None)
        }
        Registered::Issued {
            id,
            reset_token,
            registration,
        } => (
            FirstLocalConnectionId::Issued { id, reset_token },
            Some(registration),
        ),
    };
    let issuer = EndpointConnectionIdIssuer::new(Arc::clone(domain), generator, receiver, versions);
    Ok(RegisteredFirstLocal {
        id,
        issuer: LocalConnectionIdIssuer::new(issuer, registration),
    })
}

/// The connection of the composition `C` and the list of parts the endpoint's
/// list of parts `EL` stands for, made from the configurations of its parts
/// and the connection facts, with its first link path over `link`: what the
/// host wraps and drives, and takes the application's handles from.
pub(crate) fn make_connection<EL, C>(
    clock: <C::Choices as ConnectionChoices>::Clock,
    configs: <EL as PartConfigs<C::Choices, C::Protocol>>::Configs,
    facts: ConnectionFacts<C::Choices, VersionOf<C::Protocol>>,
    core: CoreFacts<C::Choices, VersionOf<C::Protocol>>,
) -> Started<C>
where
    C: ConnectionComposition<Protocol = ConnectionPartsOf<EL>>,
    EL: EndpointPartList<C::Choices>,
    C::Protocol: ProtocolList,
    VersionOf<C::Protocol>: VersionProtection<<C::Choices as StateMakerChoices>::Crypto>,
{
    let RootStart { args, link } = EL::start(configs, &facts, core);
    C::connection(
        clock,
        args,
        <C::Protocol as InitialLogicalPathKey>::initial_key(),
        link,
    )
}
