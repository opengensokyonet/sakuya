//! Compatible version negotiation within the connection's transport
//! parameter exchange (RFC 9368 §§2.3, 4). The handshake driver supplies
//! the same short loan as for a fixed version.

use nitori_hetero::list::NonEmpty;
use sakuya_connection::{
    error::{
        ConnectionErrorOf, ConnectionErrorsIn, ConnectionErrorsOf, SecondConnectionErrorIndex,
        SumErrorSlotShift,
    },
    part::TransportParameterPosition,
    protocol::{Empty, Protocol, ProtocolFold, ProtocolList, VersionOf},
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices,
        advancing::HandshakeInputs,
        events::ConnectionEvents,
        handshake::version::{VersionExchange, VersionExchangeError},
        keys::InitialKeyStore,
    },
};
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_wire::{
    parts::{Alternative, Lookup, PartsError},
    version::Version,
};
use sakuya_wire_v1::{
    header::{LongHeaderVersion as _, VersionRecognizer as _},
    parameters::ParametersOf,
    role::Role,
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};
use sakuya_wire_version_negotiation::VersionInformation;
use smallvec::SmallVec;

use crate::{
    part::{Negotiation, Part, VnNegotiationArgs, VnVersionSpec, offered_versions},
    suite::{ServerNegotiation, VersionNegotiationError, VersionSuite},
};

type VersionInformationIndex<P, VS> =
    <P as TransportParameterPosition<Part<VS>, VersionInformation>>::Index;

/// Gives the connection's events the version it now uses. `local` is called
/// only when they are recorded.
fn report_version<T, P>(
    fields: &mut impl HandshakeInputs<T, P>,
    local: impl FnOnce() -> SmallVec<[Version; 4]>,
    chosen: Version,
) where
    T: Choices,
    P: ProtocolList
        + LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
{
    fields.with_events(|fields| {
        if let Some(events) = fields.events.active() {
            events.version_information(fields.clock.now(), &local(), chosen);
        }
    });
}

/// The versions of a server's version information: those it advertises that
/// `VS` reads, then those the connection used that are not among them.
fn server_versions<VS: VersionSuite>(
    advertised: Option<&VersionInformation>,
    used: [Version; 2],
) -> SmallVec<[Version; 4]> {
    let recognizer = VS::Recognizer::default();
    let mut versions: SmallVec<[Version; 4]> = advertised
        .into_iter()
        .flat_map(VersionInformation::available_versions)
        .copied()
        .filter(|&version| recognizer.recognize(version).is_some())
        .collect();
    for version in used {
        if !versions.contains(&version) {
            versions.push(version);
        }
    }
    versions
}

fn vn_error<P, VS>(error: VS::Error) -> VersionExchangeError<ConnectionErrorOf<P>>
where
    P: ConnectionErrorsOf + NonEmpty,
    <P as NonEmpty>::Tail: ConnectionErrorsIn<P, ConnectionErrors: SumErrorSlotShift>,
    P::ConnectionErrors: Alternative<VS::Error, SecondConnectionErrorIndex<P>>,
    VS: VersionSuite,
{
    VersionExchangeError::Transport {
        source: PartsError(<P::ConnectionErrors as Alternative<
            VS::Error,
            SecondConnectionErrorIndex<P>,
        >>::inject(error)),
    }
}

impl<T, P, VS> VersionExchange<T, P> for Negotiation<VS>
where
    T: Choices,
    VS: VersionSuite,
    VS::Version: VersionProtection<T::Crypto>,
    P: ProtocolList
        + ProtocolFold<Empty, Output: Protocol<Version = VnVersionSpec<VS>>>
        + LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + TransportParameterPosition<Part<VS>, VersionInformation>
        + NonEmpty<Tail: ConnectionErrorsIn<P, ConnectionErrors: SumErrorSlotShift>>
        + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    P::ConnectionErrors: Alternative<VS::Error, SecondConnectionErrorIndex<P>>,
    TransportParameterSlots<P>: Lookup<Option<VersionInformation>, VersionInformationIndex<P, VS>>,
{
    type Response = Option<VersionInformation>;

    fn client_local(
        &self,
        local: &mut TransportParameterSlots<P>,
    ) -> Result<(), VersionExchangeError<ConnectionErrorOf<P>>> {
        let VnNegotiationArgs::Client(args) = self.0.as_ref() else {
            return Err(VersionExchangeError::WrongRole);
        };
        *Lookup::<Option<VersionInformation>, VersionInformationIndex<P, VS>>::get_mut(local) =
            VS::local_client(args);
        Ok(())
    }

    fn client_handshake(
        &self,
        fields: &mut impl HandshakeInputs<T, P>,
    ) -> Result<(), VersionExchangeError<ConnectionErrorOf<P>>> {
        let VnNegotiationArgs::Client(args) = self.0.as_ref() else {
            return Err(VersionExchangeError::WrongRole);
        };
        let changed = fields
            .with_initial_keys_mut(|mut initial| {
                let original = initial.keys().original_version();
                let negotiated = initial.keys().active_version();
                initial.keys_mut().lock_negotiated(negotiated);
                (negotiated != original).then(|| negotiated.version())
            })
            .ok_or(VersionExchangeError::Ended)?;
        // The connection gave the first Initial packet's version as it started.
        if let Some(chosen) = changed {
            report_version(fields, || offered_versions::<VS>(args), chosen);
        }
        Ok(())
    }

    fn client_peer(
        &self,
        fields: &mut impl HandshakeInputs<T, P>,
        peer: &TransportParameterSlots<P>,
    ) -> Result<(), VersionExchangeError<ConnectionErrorOf<P>>> {
        let VnNegotiationArgs::Client(args) = self.0.as_ref() else {
            return Err(VersionExchangeError::WrongRole);
        };
        let info = Lookup::<Option<VersionInformation>, VersionInformationIndex<P, VS>>::get(peer);
        fields
            .with_initial_keys_mut(|mut initial| {
                let original = initial.keys().original_version();
                let negotiated = initial.keys().negotiated_version();
                VS::validate_client(args, original, negotiated, info.as_ref())
                    .map_err(vn_error::<P, VS>)?;
                initial.keys_mut().lock_negotiated(negotiated);
                Ok(())
            })
            .ok_or(VersionExchangeError::Ended)?
    }

    fn server_peer(
        &self,
        fields: &mut impl HandshakeInputs<T, P>,
        peer: &TransportParameterSlots<P>,
    ) -> Result<Self::Response, VersionExchangeError<ConnectionErrorOf<P>>> {
        let VnNegotiationArgs::Server {
            args,
            fully_deployed,
            ..
        } = self.0.as_ref()
        else {
            return Err(VersionExchangeError::WrongRole);
        };
        let info = Lookup::<Option<VersionInformation>, VersionInformationIndex<P, VS>>::get(peer);
        let original = fields.with_initial_keys(|keys| keys.original_version());
        let negotiation = info
            .as_ref()
            .map_or(Ok(()), |info| info.validate_for_sender(Role::Client))
            .map_err(|error| VS::Error::from(VersionNegotiationError::from(error)))
            .and_then(|()| VS::negotiate_server(args, original, info.as_ref(), fully_deployed));
        let ServerNegotiation {
            negotiated,
            local_info,
        } = match negotiation {
            Ok(negotiation) => negotiation,
            Err(error) => {
                let used = original.version();
                report_version(fields, || server_versions::<VS>(None, [used; 2]), used);
                return Err(vn_error::<P, VS>(error));
            }
        };
        let changed = fields
            .with_initial_keys_mut(|mut initial| {
                initial.with_store_and_backend(|keys, backend, dcid| {
                    keys.on_server_negotiated(backend, dcid, negotiated)
                })
            })
            .ok_or(VersionExchangeError::Ended)?;
        if changed {
            fields.notify_send_keys();
        }
        let chosen = negotiated.version();
        let local = || server_versions::<VS>(local_info.as_ref(), [original.version(), chosen]);
        report_version(fields, local, chosen);
        Ok(local_info)
    }

    fn server_local(response: Self::Response, local: &mut TransportParameterSlots<P>) {
        *Lookup::<Option<VersionInformation>, VersionInformationIndex<P, VS>>::get_mut(local) =
            response;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{OnlyV1, OnlyV1ClientArgs};
    use nitori_hetero::List;
    use sakuya_test_support::common::Mine;
    use sakuya_wire_v1::{header::VERSION, transport_parameters::TransportParameters};
    use std::sync::Arc;

    type Parts = List![Part<OnlyV1>];

    #[test]
    fn client_writes_the_suite_offer_into_the_combined_slots() {
        let args = OnlyV1ClientArgs::new();
        let offer = OnlyV1::local_client(&args);
        let settings = Negotiation::<OnlyV1>(Arc::new(VnNegotiationArgs::Client(args)));
        let mut parameters = TransportParameters::<Vec<u8>, Parts>::new();
        <Negotiation<OnlyV1> as VersionExchange<Mine, Parts>>::client_local(
            &settings,
            &mut parameters.known,
        )
        .unwrap();
        assert_eq!(parameters.get::<VersionInformation, _>(), offer.as_ref());
    }

    #[test]
    fn rejection_retains_the_version_error_in_the_second_slot() {
        let failure = VersionNegotiationError::NoCompatibleVersion { original: VERSION };
        let VersionExchangeError::Transport { source } = vn_error::<Parts, OnlyV1>(failure.clone())
        else {
            panic!("negotiation failure lost its transport error")
        };
        assert_eq!(
            <<Parts as ConnectionErrorsOf>::ConnectionErrors as Alternative<
                VersionNegotiationError,
                SecondConnectionErrorIndex<Parts>,
            >>::get(&source.0),
            Some(&failure)
        );
    }
}
