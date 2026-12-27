//! Version-negotiation suites ([`VersionSuite`]), errors
//! ([`VersionNegotiationError`]), and the single-version [`OnlyV1`] suite.

use core::{error::Error, fmt::Debug};
use std::sync::Arc;

use bytes::Bytes;
use sakuya_connection::v1::close::TransportClose;
use sakuya_var_int::VarInt;
use sakuya_wire::version::Version;
use sakuya_wire_v1::{
    header::{
        LongHeaderVersion, V1, VERSION as V1_VERSION, VersionRecognizer, is_reserved_version,
    },
    parameters::ParameterSpace as _,
    transport_error::TransportErrorCode,
    transport_parameters::TransportParameterSpace,
};
use sakuya_wire_version_negotiation::{
    ClientChosenVersionMissingError, VERSION_NEGOTIATION_ERROR, VersionInformation,
};
use smallvec::{SmallVec, smallvec};
use snafu::{Snafu, ensure};

/// The server's Available Versions (RFC 9368 §3). The list can be empty
/// and need not contain the version selected for a particular connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FullyDeployedVersions(Arc<[Version]>);

impl FullyDeployedVersions {
    /// Preserves order and duplicates, including versions unknown to this instance.
    ///
    /// # Errors
    ///
    /// Rejects the Version Negotiation sentinel and reserved versions.
    pub fn new(versions: Vec<Version>) -> Result<Self, FullyDeployedVersionsError> {
        for &version in &versions {
            ensure!(version != Version::NEGOTIATION, DeployedNegotiationSnafu);
            ensure!(
                !is_reserved_version(version),
                DeployedReservedSnafu { version }
            );
        }
        Ok(Self(versions.into()))
    }

    /// Returns the versions in their configured order.
    pub fn as_slice(&self) -> &[Version] {
        &self.0
    }
}

/// A list of fully deployed versions containing invalid entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(visibility(pub(crate)))]
pub enum FullyDeployedVersionsError {
    /// The list contains the Version Negotiation sentinel `0x00000000`.
    #[snafu(display("version 0x00000000 is the Version Negotiation sentinel"))]
    DeployedNegotiation,
    /// The list holds a reserved version (`0x?a?a?a?a`).
    #[snafu(display("version {:#010x} is reserved", version.get()))]
    DeployedReserved {
        /// The version.
        version: Version,
    },
}

/// Outcome of a server's version negotiation check during the handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerNegotiation<V> {
    /// The version selected for the remainder of the connection.
    pub negotiated: V,
    /// The server's `version_information` (`0x11`) transport parameter to send,
    /// if any.
    pub local_info: Option<VersionInformation>,
}

/// Errors produced by compatible version negotiation ([RFC 9368], [RFC 9369]).
///
/// [RFC 9368]: https://www.rfc-editor.org/rfc/rfc9368.html
/// [RFC 9369]: https://www.rfc-editor.org/rfc/rfc9369.html
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
pub enum VersionNegotiationError {
    /// An invalid version_information transport parameter (RFC 9368 §3).
    #[snafu(display("invalid version_information transport parameter {id}"))]
    ReadVersionInformation {
        /// Wire parameter identifier.
        id: VarInt,
        /// The precise decoding failure.
        source: sakuya_wire_v1::parameters::ReadValueError<
            sakuya_wire_version_negotiation::ReadVersionInformationError,
        >,
    },
    /// A client's `version_information` omitted its `chosen_version` from
    /// `available_versions` ([RFC 9368 §4]).
    #[snafu(transparent)]
    ClientChosenVersionMissing {
        /// The missing chosen version failure.
        source: ClientChosenVersionMissingError,
    },
    /// A client omitted the required `version_information` transport parameter.
    #[snafu(display("client version_information is missing for initial version {original}"))]
    ClientVersionInformationMissing {
        /// The version of the client's first Initial packet.
        original: Version,
    },
    /// A server omitted the required `version_information` transport parameter.
    #[snafu(display(
        "server version_information is missing (original {original}, negotiated {negotiated})"
    ))]
    ServerVersionInformationMissing {
        /// The version of the client's first Initial packet.
        original: Version,
        /// The negotiated version in use.
        negotiated: Version,
    },
    /// The client's `version_information.chosen_version` differs from the
    /// version of its first Initial packet.
    #[snafu(display(
        "client version_information chosen_version {chosen} differs from initial version {original}"
    ))]
    ClientChosenVersionMismatch {
        /// The version of the client's first Initial packet.
        original: Version,
        /// The `chosen_version` reported by the client.
        chosen: Version,
    },
    /// The server's `version_information.chosen_version` differs from the
    /// negotiated version in use.
    #[snafu(display(
        "server version_information chosen_version {chosen} differs from negotiated version {negotiated}"
    ))]
    ServerChosenVersionMismatch {
        /// The negotiated version in use.
        negotiated: Version,
        /// The `chosen_version` reported by the server.
        chosen: Version,
    },
    /// The client's initial version is not acceptable to this server.
    #[snafu(display("initial version {original} is not supported"))]
    UnsupportedInitialVersion {
        /// The version of the client's first Initial packet.
        original: Version,
    },
    /// No mutually acceptable compatible version exists between client and server.
    #[snafu(display("no compatible version available for initial version {original}"))]
    NoCompatibleVersion {
        /// The version of the client's first Initial packet.
        original: Version,
    },
    /// The negotiated version differs from `original` and was not offered by
    /// the client.
    #[snafu(display(
        "negotiated version {negotiated} (from {original}) was not offered by the client"
    ))]
    NegotiatedVersionNotOffered {
        /// The version of the client's first Initial packet.
        original: Version,
        /// The version negotiated by the server.
        negotiated: Version,
    },
    /// Re-applying the client's Version Negotiation selection algorithm to the
    /// server's `available_versions` selected a different version ([RFC 9368 §4]).
    #[snafu(display(
        "version downgrade detected: negotiated {negotiated}, expected {expected} from server available_versions"
    ))]
    VersionNegotiationDowngrade {
        /// The version currently in use.
        negotiated: Version,
        /// The version selected from the server's `available_versions`.
        expected: Version,
    },
    /// The client reacted to a Version Negotiation packet and the server's
    /// `available_versions` is empty, so the client cannot check for a
    /// downgrade ([RFC 9368 §4]).
    #[snafu(display(
        "server version_information available_versions is empty after a Version Negotiation packet (negotiated {negotiated})"
    ))]
    ServerAvailableVersionsEmpty {
        /// The version currently in use.
        negotiated: Version,
    },
}

impl TransportClose for VersionNegotiationError {
    fn code(&self) -> TransportErrorCode {
        match self {
            Self::ReadVersionInformation { .. } | Self::ClientChosenVersionMissing { .. } => {
                TransportParameterSpace::ERROR_CODE
            }
            Self::ClientVersionInformationMissing { .. }
            | Self::ServerVersionInformationMissing { .. }
            | Self::ClientChosenVersionMismatch { .. }
            | Self::ServerChosenVersionMismatch { .. }
            | Self::UnsupportedInitialVersion { .. }
            | Self::NoCompatibleVersion { .. }
            | Self::NegotiatedVersionNotOffered { .. }
            | Self::VersionNegotiationDowngrade { .. }
            | Self::ServerAvailableVersionsEmpty { .. } => VERSION_NEGOTIATION_ERROR,
        }
    }

    fn frame_type(&self) -> Option<VarInt> {
        None
    }

    fn reason_phrase(&self) -> Bytes {
        Bytes::from(self.to_string())
    }
}

/// A QUIC version negotiation policy suite driving [`crate::Part<Self>`].
///
/// Implementations specify the recognized wire version tag type, pre-derived
/// client Initial key targets, client and server `version_information`
/// construction, server version selection, and client validation (including
/// [RFC 9368 §4] downgrade checks).
///
/// [RFC 9368 §4]: https://www.rfc-editor.org/rfc/rfc9368.html#section-4
pub trait VersionSuite: Sized + 'static {
    /// Recognized QUIC long-header version tag type.
    type Version: LongHeaderVersion + Copy + Eq + Debug + Send + Sync + 'static;
    /// Stateless recognizer mapping 32-bit wire versions to [`Self::Version`].
    type Recognizer: VersionRecognizer<Version = Self::Version>
        + Default
        + Copy
        + Send
        + Sync
        + 'static;
    /// Per-connection server configuration for version negotiation.
    type ServerArgs: Send + Sync + 'static;
    /// Per-connection client configuration for version negotiation.
    type ClientArgs: Send + Sync + 'static;
    /// Version negotiation error injected into the connection's error sum.
    type Error: From<VersionNegotiationError>
        + TransportClose
        + Error
        + Debug
        + Send
        + Sync
        + 'static;

    /// Returns the version used for the client's first Initial packet.
    fn original_version(args: &Self::ClientArgs) -> Self::Version;

    /// Lists all compatible target versions (necessarily including `original`,
    /// with no duplicates) for which the client pre-derives Initial receive
    /// keys before the negotiated version is locked.
    fn compatible_targets(
        original: Self::Version,
        args: &Self::ClientArgs,
    ) -> SmallVec<[Self::Version; 4]>;

    /// Returns whether this client attempt was initiated in response to an
    /// incompatible Version Negotiation packet ([RFC 9368 §2.2]).
    fn reacted_to_vn(args: &Self::ClientArgs) -> bool;

    /// Returns the `version_information` parameter to include in the client's
    /// transport parameters, if any.
    fn local_client(args: &Self::ClientArgs) -> Option<VersionInformation>;

    /// Selects the negotiated version on the server from the client's
    /// `original` Initial version and validated `peer_info`. Use `fully_deployed`
    /// unchanged for the server's Available Versions, independently of selection.
    ///
    /// When `peer_info` is `Some`, the caller has already verified
    /// `validate_for_sender(Role::Client)`.
    fn negotiate_server(
        args: &Self::ServerArgs,
        original: Self::Version,
        peer_info: Option<&VersionInformation>,
        fully_deployed: &FullyDeployedVersions,
    ) -> Result<ServerNegotiation<Self::Version>, Self::Error>;

    /// Validates the negotiated version and server `version_information` on the
    /// client ([RFC 9368 §4], [RFC 9368 §8]).
    fn validate_client(
        args: &Self::ClientArgs,
        original: Self::Version,
        negotiated: Self::Version,
        peer_info: Option<&VersionInformation>,
    ) -> Result<(), Self::Error>;
}

/// The version preference given for an attempt that reacts to a Version
/// Negotiation packet does not list a version the attempt may use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("version preference does not contain {version}"))]
pub struct SuiteVersionMissingError {
    version: Version,
}

impl SuiteVersionMissingError {
    /// The error of a preference that does not list `version`, which the
    /// attempt may use.
    pub const fn new(version: Version) -> Self {
        Self { version }
    }

    /// The version missing from the preference.
    pub const fn version(&self) -> Version {
        self.version
    }
}

/// Checks, as a client that reacted to a Version Negotiation packet, the
/// server's `available` versions for a downgrade ([RFC 9368 §4]).
///
/// `preference` lists the versions the client would use, most preferred
/// first; `original` is the version of this attempt's first Initial packet
/// and `negotiated` the version in use. The server supports `negotiated` even
/// when `available` does not list it. A server that sent no
/// `version_information` is not checked here.
///
/// # Errors
///
/// - [`ServerAvailableVersionsEmpty`](VersionNegotiationError::ServerAvailableVersionsEmpty)
///   when `available` is empty.
/// - [`VersionNegotiationDowngrade`](VersionNegotiationError::VersionNegotiationDowngrade)
///   when the client would have started with a version it prefers over
///   `original` and that is not `negotiated`.
///
/// [RFC 9368 §4]: https://www.rfc-editor.org/rfc/rfc9368.html#section-4
pub fn check_available_versions(
    preference: &[Version],
    original: Version,
    negotiated: Version,
    available: &[Version],
) -> Result<(), VersionNegotiationError> {
    if available.is_empty() {
        return Err(VersionNegotiationError::ServerAvailableVersionsEmpty { negotiated });
    }
    let preferred = preference
        .iter()
        .copied()
        .take_while(|&version| version != original)
        .find(|version| *version == negotiated || available.contains(version));
    match preferred {
        Some(expected) if expected != negotiated => {
            Err(VersionNegotiationError::VersionNegotiationDowngrade {
                negotiated,
                expected,
            })
        }
        _ => Ok(()),
    }
}

/// Client arguments for [`OnlyV1`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OnlyV1ClientArgs {
    /// The versions the client would use, most preferred first, when this
    /// attempt reacted to a Version Negotiation packet.
    version_preference: Option<Vec<Version>>,
}

impl OnlyV1ClientArgs {
    /// The arguments of an attempt that reacted to no Version Negotiation
    /// packet.
    pub fn new() -> Self {
        Self::default()
    }

    /// The arguments of an attempt made in reaction to an incompatible
    /// Version Negotiation packet ([RFC 9368 §2.2]).
    ///
    /// `version_preference` lists every version the application would have
    /// used, most preferred first, QUIC v1 among them. The handshake checks the
    /// server's `available_versions` against it: a version preferred over QUIC v1
    /// there means that the Version Negotiation packet hid it, and closes the
    /// connection ([RFC 9368 §4]).
    ///
    /// # Errors
    ///
    /// [`SuiteVersionMissingError`] when `version_preference` does not list
    /// QUIC v1.
    ///
    /// [RFC 9368 §2.2]: https://www.rfc-editor.org/rfc/rfc9368.html#section-2.2
    /// [RFC 9368 §4]: https://www.rfc-editor.org/rfc/rfc9368.html#section-4
    pub fn reacting_to_version_negotiation(
        version_preference: Vec<Version>,
    ) -> Result<Self, SuiteVersionMissingError> {
        let version = V1_VERSION;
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

/// Server arguments for [`OnlyV1`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OnlyV1ServerArgs;

/// Single-version QUIC v1 suite implementing Compatible Version Negotiation
/// (`0x11`) while interoperating with pure RFC 9000 v1 peers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OnlyV1;

impl VersionSuite for OnlyV1 {
    type Version = V1;
    type Recognizer = V1;
    type ServerArgs = OnlyV1ServerArgs;
    type ClientArgs = OnlyV1ClientArgs;
    type Error = VersionNegotiationError;

    fn original_version(_: &Self::ClientArgs) -> V1 {
        V1
    }

    fn compatible_targets(original: V1, _: &Self::ClientArgs) -> SmallVec<[V1; 4]> {
        smallvec![original]
    }

    fn reacted_to_vn(args: &Self::ClientArgs) -> bool {
        args.reacted_to_vn()
    }

    fn local_client(_: &Self::ClientArgs) -> Option<VersionInformation> {
        Some(
            VersionInformation::new(V1_VERSION, vec![V1_VERSION])
                .expect("QUIC v1 version is non-zero"),
        )
    }

    fn negotiate_server(
        _: &Self::ServerArgs,
        original: V1,
        peer_info: Option<&VersionInformation>,
        fully_deployed: &FullyDeployedVersions,
    ) -> Result<ServerNegotiation<V1>, VersionNegotiationError> {
        if let Some(vi) = peer_info {
            let chosen = vi.chosen_version();
            if chosen != V1_VERSION {
                return Err(VersionNegotiationError::ClientChosenVersionMismatch {
                    original: original.version(),
                    chosen,
                });
            }
            if !vi.available_versions().contains(&V1_VERSION) {
                return Err(VersionNegotiationError::NoCompatibleVersion {
                    original: original.version(),
                });
            }
        }
        Ok(ServerNegotiation {
            negotiated: V1,
            local_info: Some(
                VersionInformation::new(V1_VERSION, fully_deployed.as_slice().to_vec())
                    .expect("v1 and the validated deployment contain no zero version"),
            ),
        })
    }

    fn validate_client(
        args: &Self::ClientArgs,
        original: V1,
        negotiated: V1,
        peer_info: Option<&VersionInformation>,
    ) -> Result<(), VersionNegotiationError> {
        let Some(vi) = peer_info else {
            // Pure RFC 9000 v1 servers omit `version_information` (RFC 9368 §8).
            return Ok(());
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
    use sakuya_wire_v1::role::Role;

    const V2_WIRE: Version = Version::new(0x6b33_43cf);

    #[test]
    fn fully_deployed_versions_allow_an_empty_list() {
        assert!(
            FullyDeployedVersions::new(vec![])
                .unwrap()
                .as_slice()
                .is_empty()
        );
    }

    #[test]
    fn fully_deployed_versions_preserve_order_and_duplicates() {
        let versions = vec![V2_WIRE, V1_VERSION, V2_WIRE];
        let deployed = FullyDeployedVersions::new(versions.clone()).unwrap();
        assert_eq!(deployed.as_slice(), versions.as_slice());
    }

    #[test]
    fn fully_deployed_versions_reject_the_negotiation_sentinel() {
        assert_eq!(
            FullyDeployedVersions::new(vec![V1_VERSION, Version::NEGOTIATION]).unwrap_err(),
            FullyDeployedVersionsError::DeployedNegotiation
        );
    }

    #[test]
    fn fully_deployed_versions_reject_reserved_versions() {
        let version = Version::new(0x1a2a_3a4a);
        assert_eq!(
            FullyDeployedVersions::new(vec![V1_VERSION, version]).unwrap_err(),
            FullyDeployedVersionsError::DeployedReserved { version }
        );
    }

    #[test]
    fn only_v1_server_accepts_client_with_and_without_version_information() {
        let deployed = FullyDeployedVersions::new(vec![V1_VERSION]).unwrap();
        let bare = OnlyV1::negotiate_server(&OnlyV1ServerArgs, V1, None, &deployed).unwrap();
        assert_eq!(bare.negotiated, V1);
        assert_eq!(
            bare.local_info,
            Some(VersionInformation::new(V1_VERSION, vec![V1_VERSION]).unwrap())
        );

        let vi = VersionInformation::new(V1_VERSION, vec![V2_WIRE, V1_VERSION]).unwrap();
        vi.validate_for_sender(Role::Client).unwrap();
        let deployed = FullyDeployedVersions::new(vec![V2_WIRE]).unwrap();
        let with_vi =
            OnlyV1::negotiate_server(&OnlyV1ServerArgs, V1, Some(&vi), &deployed).unwrap();
        assert_eq!(with_vi.negotiated, V1);
        assert_eq!(with_vi.local_info.unwrap().available_versions(), &[V2_WIRE]);
    }

    #[test]
    fn only_v1_server_rejects_mismatched_chosen_version() {
        let vi = VersionInformation::new(V2_WIRE, vec![V2_WIRE, V1_VERSION]).unwrap();
        let deployed = FullyDeployedVersions::new(vec![]).unwrap();
        let err =
            OnlyV1::negotiate_server(&OnlyV1ServerArgs, V1, Some(&vi), &deployed).unwrap_err();
        assert_eq!(err.code(), VERSION_NEGOTIATION_ERROR);
        assert!(matches!(
            err,
            VersionNegotiationError::ClientChosenVersionMismatch { .. }
        ));
    }

    #[test]
    fn only_v1_client_allows_pure_v1_server_and_checks_vn_downgrade() {
        let no_vn = OnlyV1ClientArgs::new();
        OnlyV1::validate_client(&no_vn, V1, V1, None).unwrap();

        let bad_chosen = VersionInformation::new(V2_WIRE, vec![V1_VERSION]).unwrap();
        let err = OnlyV1::validate_client(&no_vn, V1, V1, Some(&bad_chosen)).unwrap_err();
        assert_eq!(err.code(), VERSION_NEGOTIATION_ERROR);

        // A first attempt does not look at the server's versions.
        for available in [vec![], vec![V2_WIRE]] {
            let vi = VersionInformation::new(V1_VERSION, available).unwrap();
            OnlyV1::validate_client(&no_vn, V1, V1, Some(&vi)).unwrap();
        }

        let only_v1 = OnlyV1ClientArgs::reacting_to_version_negotiation(vec![V1_VERSION]).unwrap();
        let prefers_v2 =
            OnlyV1ClientArgs::reacting_to_version_negotiation(vec![V2_WIRE, V1_VERSION]).unwrap();
        let prefers_v1 =
            OnlyV1ClientArgs::reacting_to_version_negotiation(vec![V1_VERSION, V2_WIRE]).unwrap();
        for args in [&only_v1, &prefers_v2, &prefers_v1] {
            // Pure RFC 9000 v1 server (RFC 9368 §8).
            OnlyV1::validate_client(args, V1, V1, None).unwrap();

            let empty = VersionInformation::new(V1_VERSION, vec![]).unwrap();
            let err = OnlyV1::validate_client(args, V1, V1, Some(&empty)).unwrap_err();
            assert_eq!(err.code(), VERSION_NEGOTIATION_ERROR);
            assert_eq!(
                err,
                VersionNegotiationError::ServerAvailableVersionsEmpty {
                    negotiated: V1_VERSION
                }
            );

            let v1_alone = VersionInformation::new(V1_VERSION, vec![V1_VERSION]).unwrap();
            OnlyV1::validate_client(args, V1, V1, Some(&v1_alone)).unwrap();
        }

        // The server may leave the negotiated version out of the list.
        for available in [vec![V2_WIRE], vec![V1_VERSION, V2_WIRE]] {
            let vi = VersionInformation::new(V1_VERSION, available).unwrap();
            OnlyV1::validate_client(&only_v1, V1, V1, Some(&vi)).unwrap();
            OnlyV1::validate_client(&prefers_v1, V1, V1, Some(&vi)).unwrap();
            assert_eq!(
                OnlyV1::validate_client(&prefers_v2, V1, V1, Some(&vi)).unwrap_err(),
                VersionNegotiationError::VersionNegotiationDowngrade {
                    negotiated: V1_VERSION,
                    expected: V2_WIRE,
                }
            );
        }
    }

    #[test]
    fn a_preference_without_the_suites_version_is_refused() {
        for preference in [vec![], vec![V2_WIRE]] {
            let error = OnlyV1ClientArgs::reacting_to_version_negotiation(preference).unwrap_err();
            assert_eq!(error.version(), V1_VERSION);
        }
    }

    #[test]
    fn error_maps_client_chosen_missing_to_transport_parameter_error() {
        let vi = VersionInformation::new(V1_VERSION, vec![]).unwrap();
        let missing = vi.validate_for_sender(Role::Client).unwrap_err();
        let err = VersionNegotiationError::from(missing);
        assert_eq!(err.code(), TransportParameterSpace::ERROR_CODE);
    }
}
