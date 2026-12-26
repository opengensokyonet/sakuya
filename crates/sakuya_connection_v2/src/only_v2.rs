//! Single-version QUIC v2 suite ([`OnlyV2`], [RFC 9369 §4]).
//!
//! [RFC 9369 §4]: https://www.rfc-editor.org/rfc/rfc9369.html#section-4

use sakuya_packet_protection_v2::V2;
use sakuya_wire::version::Version;
use sakuya_wire_v1::header::LongHeaderVersion as _;
use sakuya_wire_version_negotiation::VersionInformation;
use smallvec::{SmallVec, smallvec};

use sakuya_connection_version_negotiation::{
    FullyDeployedVersions, ServerNegotiation, SuiteVersionMissingError, VersionNegotiationError,
    VersionSuite, check_available_versions,
};

/// Client arguments for [`OnlyV2`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OnlyV2ClientArgs {
    /// The versions the client would use, most preferred first, when this
    /// attempt reacted to a Version Negotiation packet.
    version_preference: Option<Vec<Version>>,
}

impl OnlyV2ClientArgs {
    /// The arguments of an attempt that reacted to no Version Negotiation
    /// packet.
    pub fn new() -> Self {
        Self::default()
    }

    /// The arguments of an attempt made in reaction to an incompatible
    /// Version Negotiation packet ([RFC 9368 §2.1]).
    ///
    /// `version_preference` lists every version the application would have
    /// used, most preferred first, QUIC v2 among them. The handshake checks the
    /// server's `available_versions` against it: a version preferred over QUIC v2
    /// there means that the Version Negotiation packet hid it, and closes the
    /// connection ([RFC 9368 §4]).
    ///
    /// # Errors
    ///
    /// [`SuiteVersionMissingError`] when `version_preference` does not list
    /// QUIC v2.
    ///
    /// [RFC 9368 §2.1]: https://www.rfc-editor.org/rfc/rfc9368.html#section-2.1
    /// [RFC 9368 §4]: https://www.rfc-editor.org/rfc/rfc9368.html#section-4
    pub fn reacting_to_version_negotiation(
        version_preference: Vec<Version>,
    ) -> Result<Self, SuiteVersionMissingError> {
        let version = V2.version();
        if !version_preference.contains(&version) {
            return Err(SuiteVersionMissingError::new(version));
        }
        Ok(Self {
            version_preference: Some(version_preference),
        })
    }

    /// Whether this attempt reacted to an incompatible Version Negotiation
    /// packet.
    pub fn reacted_to_vn(&self) -> bool {
        self.version_preference.is_some()
    }

    /// The versions the client would use, most preferred first, if this
    /// attempt reacted to a Version Negotiation packet.
    pub fn version_preference(&self) -> Option<&[Version]> {
        self.version_preference.as_deref()
    }
}

/// Server arguments for [`OnlyV2`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OnlyV2ServerArgs;

/// Single-version QUIC version 2 suite ([RFC 9369 §4]).
///
/// Both client and server MUST send `version_information` (`0x11`) with
/// `chosen_version == V2` and reject peers that omit it or advertise a
/// different `chosen_version` with `VERSION_NEGOTIATION_ERROR`.
///
/// [RFC 9369 §4]: https://www.rfc-editor.org/rfc/rfc9369.html#section-4
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OnlyV2;

fn v2_version_information(available: Vec<Version>) -> VersionInformation {
    // Both callers supply only v2 or the validated server deployment.
    VersionInformation::new(V2.version(), available).expect("all versions are non-zero")
}

impl VersionSuite for OnlyV2 {
    type Version = V2;
    type Recognizer = V2;
    type ServerArgs = OnlyV2ServerArgs;
    type ClientArgs = OnlyV2ClientArgs;
    type Error = VersionNegotiationError;

    fn original_version(_: &Self::ClientArgs) -> V2 {
        V2
    }

    fn compatible_targets(original: V2, _: &Self::ClientArgs) -> SmallVec<[V2; 4]> {
        smallvec![original]
    }

    fn reacted_to_vn(args: &Self::ClientArgs) -> bool {
        args.reacted_to_vn()
    }

    fn local_client(_: &Self::ClientArgs) -> Option<VersionInformation> {
        Some(v2_version_information(vec![V2.version()]))
    }

    fn negotiate_server(
        _: &Self::ServerArgs,
        original: V2,
        peer_info: Option<&VersionInformation>,
        fully_deployed: &FullyDeployedVersions,
    ) -> Result<ServerNegotiation<V2>, VersionNegotiationError> {
        let Some(vi) = peer_info else {
            return Err(VersionNegotiationError::ClientVersionInformationMissing {
                original: original.version(),
            });
        };
        let chosen = vi.chosen_version();
        if chosen != original.version() {
            return Err(VersionNegotiationError::ClientChosenVersionMismatch {
                original: original.version(),
                chosen,
            });
        }
        Ok(ServerNegotiation {
            negotiated: V2,
            local_info: Some(v2_version_information(fully_deployed.as_slice().to_vec())),
        })
    }

    fn validate_client(
        args: &Self::ClientArgs,
        original: V2,
        negotiated: V2,
        peer_info: Option<&VersionInformation>,
    ) -> Result<(), VersionNegotiationError> {
        let Some(vi) = peer_info else {
            return Err(VersionNegotiationError::ServerVersionInformationMissing {
                original: original.version(),
                negotiated: negotiated.version(),
            });
        };
        let chosen = vi.chosen_version();
        if chosen != negotiated.version() {
            return Err(VersionNegotiationError::ServerChosenVersionMismatch {
                negotiated: negotiated.version(),
                chosen,
            });
        }
        if let Some(preference) = args.version_preference() {
            check_available_versions(
                preference,
                original.version(),
                negotiated.version(),
                vi.available_versions(),
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sakuya_connection::v1::close::TransportClose as _;
    use sakuya_wire_v1::role::Role;
    use sakuya_wire_version_negotiation::VERSION_NEGOTIATION_ERROR;

    const V1_WIRE: Version = Version::new(1);

    #[test]
    fn only_v2_accepts_valid_v2_peers() {
        let client_vi = OnlyV2::local_client(&OnlyV2ClientArgs::new()).unwrap();
        client_vi.validate_for_sender(Role::Client).unwrap();

        let deployed = FullyDeployedVersions::new(vec![V1_WIRE]).unwrap();
        let neg =
            OnlyV2::negotiate_server(&OnlyV2ServerArgs, V2, Some(&client_vi), &deployed).unwrap();
        assert_eq!(neg.negotiated, V2);
        let server_vi = neg.local_info.unwrap();
        assert_eq!(server_vi.available_versions(), &[V1_WIRE]);

        OnlyV2::validate_client(&OnlyV2ClientArgs::new(), V2, V2, Some(&server_vi)).unwrap();
    }

    #[test]
    fn only_v2_rejects_missing_version_information_on_either_side() {
        let deployed = FullyDeployedVersions::new(vec![V1_WIRE]).unwrap();
        let err = OnlyV2::negotiate_server(&OnlyV2ServerArgs, V2, None, &deployed).unwrap_err();
        assert_eq!(err.code(), VERSION_NEGOTIATION_ERROR);
        assert!(matches!(
            err,
            VersionNegotiationError::ClientVersionInformationMissing { .. }
        ));

        let err = OnlyV2::validate_client(&OnlyV2ClientArgs::new(), V2, V2, None).unwrap_err();
        assert_eq!(err.code(), VERSION_NEGOTIATION_ERROR);
        assert!(matches!(
            err,
            VersionNegotiationError::ServerVersionInformationMissing { .. }
        ));
    }

    #[test]
    fn only_v2_rejects_mismatched_chosen_version() {
        let wrong_chosen = VersionInformation::new(V1_WIRE, vec![V2.version(), V1_WIRE]).unwrap();
        let deployed = FullyDeployedVersions::new(vec![V1_WIRE]).unwrap();
        let err = OnlyV2::negotiate_server(&OnlyV2ServerArgs, V2, Some(&wrong_chosen), &deployed)
            .unwrap_err();
        assert_eq!(err.code(), VERSION_NEGOTIATION_ERROR);

        let err = OnlyV2::validate_client(&OnlyV2ClientArgs::new(), V2, V2, Some(&wrong_chosen))
            .unwrap_err();
        assert_eq!(err.code(), VERSION_NEGOTIATION_ERROR);
    }

    #[test]
    fn only_v2_checks_available_versions_after_version_negotiation() {
        let v2 = V2.version();
        let prefers_v2 =
            OnlyV2ClientArgs::reacting_to_version_negotiation(vec![v2, V1_WIRE]).unwrap();
        let prefers_v1 =
            OnlyV2ClientArgs::reacting_to_version_negotiation(vec![V1_WIRE, v2]).unwrap();
        // A server rolling v2 out may leave it out of the list.
        let v1_alone = VersionInformation::new(v2, vec![V1_WIRE]).unwrap();
        OnlyV2::validate_client(&prefers_v2, V2, V2, Some(&v1_alone)).unwrap();
        assert_eq!(
            OnlyV2::validate_client(&prefers_v1, V2, V2, Some(&v1_alone)).unwrap_err(),
            VersionNegotiationError::VersionNegotiationDowngrade {
                negotiated: v2,
                expected: V1_WIRE,
            }
        );

        let empty = VersionInformation::new(v2, vec![]).unwrap();
        let err = OnlyV2::validate_client(&prefers_v2, V2, V2, Some(&empty)).unwrap_err();
        assert_eq!(err.code(), VERSION_NEGOTIATION_ERROR);
        assert_eq!(
            err,
            VersionNegotiationError::ServerAvailableVersionsEmpty { negotiated: v2 }
        );
        OnlyV2::validate_client(&OnlyV2ClientArgs::new(), V2, V2, Some(&empty)).unwrap();

        let error = OnlyV2ClientArgs::reacting_to_version_negotiation(vec![V1_WIRE]).unwrap_err();
        assert_eq!(error.version(), v2);
    }
}
