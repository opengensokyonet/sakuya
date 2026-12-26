//! Compatible QUIC v1 / v2 negotiation suite ([`CompatibleV1V2`], [RFC 9368],
//! [RFC 9369]).
//!
//! [RFC 9368]: https://www.rfc-editor.org/rfc/rfc9368.html
//! [RFC 9369]: https://www.rfc-editor.org/rfc/rfc9369.html

use sakuya_packet_protection_v2::V1OrV2;
use sakuya_wire::version::Version;
use sakuya_wire_v1::header::LongHeaderVersion as _;
use sakuya_wire_version_negotiation::{VersionInformation, VersionInformationError};
use smallvec::SmallVec;
use snafu::{ResultExt, Snafu, ensure};

use sakuya_connection_version_negotiation::{
    ServerNegotiation, SuiteVersionMissingError, VersionNegotiationError, VersionSuite,
    check_available_versions,
};

/// Errors constructing [`CompatibleV1V2ClientArgs`] or [`CompatibleV1V2ServerArgs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
pub enum CompatibleV1V2ArgsError {
    /// The acceptable compatible version list is empty.
    #[snafu(display("acceptable version list must not be empty"))]
    EmptyAcceptable,
    /// The acceptable compatible version list contains duplicate entries.
    #[snafu(display("acceptable version list contains duplicate version {version:?}"))]
    DuplicateAcceptable {
        /// The duplicated version.
        version: V1OrV2,
    },
    /// The client's `original` version is missing from `acceptable`.
    #[snafu(display("client original version {original:?} must appear in acceptable versions"))]
    OriginalMissingFromAcceptable {
        /// The missing original version.
        original: V1OrV2,
    },
    /// The server's `fully_deployed` list contains `0x00000000`.
    #[snafu(display("fully_deployed version list is invalid"))]
    InvalidFullyDeployed {
        /// The broken version rule.
        source: VersionInformationError,
    },
}

fn validate_acceptable(acceptable: &[V1OrV2]) -> Result<(), CompatibleV1V2ArgsError> {
    ensure!(!acceptable.is_empty(), EmptyAcceptableSnafu);
    for (idx, &ver) in acceptable.iter().enumerate() {
        ensure!(
            !acceptable[..idx].contains(&ver),
            DuplicateAcceptableSnafu { version: ver }
        );
    }
    Ok(())
}

/// Client arguments for [`CompatibleV1V2`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompatibleV1V2ClientArgs {
    original: V1OrV2,
    acceptable: Vec<V1OrV2>,
    /// The versions the client would use, most preferred first, when this
    /// attempt reacted to a Version Negotiation packet.
    version_preference: Option<Vec<Version>>,
}

/// Starts with QUIC v1, the version most servers can read, and prefers to
/// negotiate v2. If the server supports both versions and also prefers
/// v2, the connection moves to v2 without another round trip.
///
/// A server that speaks only v2 ends the attempt with Version Negotiation,
/// which the application has to react to. If the previous connection
/// negotiated v2, a first packet in v1 cannot use its ticket for resumption
/// or 0-RTT, or reuse its address validation token ([RFC 9369 §5]).
/// To start with v2 for a server known to support it, use
/// [`CompatibleV1V2ClientArgs::new`] with [`V1OrV2::V2`] as `original`.
///
/// [RFC 9369 §5]: https://www.rfc-editor.org/rfc/rfc9369.html#section-5
impl Default for CompatibleV1V2ClientArgs {
    fn default() -> Self {
        Self {
            original: V1OrV2::V1,
            acceptable: vec![V1OrV2::V2, V1OrV2::V1],
            version_preference: None,
        }
    }
}

impl CompatibleV1V2ClientArgs {
    /// Constructs validated client arguments.
    ///
    /// `acceptable` defines the client's ordered preference list of compatible
    /// target versions, sent in `version_information.available_versions`. It
    /// must be non-empty, duplicate-free, and contain `original`.
    ///
    /// An attempt that reacts to a Version Negotiation packet also needs
    /// [`reacting_to_version_negotiation`](Self::reacting_to_version_negotiation).
    pub fn new(original: V1OrV2, acceptable: Vec<V1OrV2>) -> Result<Self, CompatibleV1V2ArgsError> {
        validate_acceptable(&acceptable)?;
        ensure!(
            acceptable.contains(&original),
            OriginalMissingFromAcceptableSnafu { original }
        );
        Ok(Self {
            original,
            acceptable,
            version_preference: None,
        })
    }

    /// These arguments for an attempt made in reaction to an incompatible
    /// Version Negotiation packet ([RFC 9368 §2.1]).
    ///
    /// `version_preference` lists every version the application would have
    /// used, most preferred first: each of [`acceptable`](Self::acceptable),
    /// and those of other suites. The handshake checks the server's
    /// `available_versions` against it: a version preferred there over
    /// [`original`](Self::original), and over the one negotiated, means that the
    /// Version Negotiation packet hid it, and closes the connection
    /// ([RFC 9368 §4]).
    ///
    /// # Errors
    ///
    /// [`SuiteVersionMissingError`] with the first version of `acceptable`
    /// that `version_preference` does not list.
    ///
    /// [RFC 9368 §2.1]: https://www.rfc-editor.org/rfc/rfc9368.html#section-2.1
    /// [RFC 9368 §4]: https://www.rfc-editor.org/rfc/rfc9368.html#section-4
    pub fn reacting_to_version_negotiation(
        mut self,
        version_preference: Vec<Version>,
    ) -> Result<Self, SuiteVersionMissingError> {
        let missing = self
            .acceptable
            .iter()
            .map(|version| version.version())
            .find(|version| !version_preference.contains(version));
        if let Some(version) = missing {
            return Err(SuiteVersionMissingError::new(version));
        }
        self.version_preference = Some(version_preference);
        Ok(self)
    }

    /// The version of the client's first Initial packet.
    pub const fn original(&self) -> V1OrV2 {
        self.original
    }

    /// The client's ordered compatible target versions.
    pub fn acceptable(&self) -> &[V1OrV2] {
        &self.acceptable
    }

    /// Whether this attempt reacted to an incompatible Version Negotiation
    /// packet.
    pub const fn reacted_to_vn(&self) -> bool {
        self.version_preference.is_some()
    }

    /// The versions the client would use, most preferred first, if this
    /// attempt reacted to a Version Negotiation packet.
    pub fn version_preference(&self) -> Option<&[Version]> {
        self.version_preference.as_deref()
    }
}

/// Server arguments for [`CompatibleV1V2`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompatibleV1V2ServerArgs {
    acceptable: Vec<V1OrV2>,
    fully_deployed: Vec<Version>,
}

impl Default for CompatibleV1V2ServerArgs {
    fn default() -> Self {
        Self {
            acceptable: vec![V1OrV2::V2, V1OrV2::V1],
            fully_deployed: vec![V1OrV2::V2.version(), V1OrV2::V1.version()],
        }
    }
}

impl CompatibleV1V2ServerArgs {
    /// Constructs server arguments with `acceptable` in preference order and
    /// `fully_deployed` derived from `acceptable`.
    pub fn new(acceptable: Vec<V1OrV2>) -> Result<Self, CompatibleV1V2ArgsError> {
        validate_acceptable(&acceptable)?;
        let fully_deployed = acceptable.iter().map(|v| v.version()).collect();
        Ok(Self {
            acceptable,
            fully_deployed,
        })
    }

    /// Constructs server arguments with an explicit `fully_deployed` list for
    /// `version_information.available_versions`.
    pub fn with_fully_deployed(
        acceptable: Vec<V1OrV2>,
        fully_deployed: Vec<Version>,
    ) -> Result<Self, CompatibleV1V2ArgsError> {
        validate_acceptable(&acceptable)?;
        // Reuse VersionInformation::new to validate no entry is Version::NEGOTIATION.
        VersionInformation::new(acceptable[0].version(), fully_deployed.clone())
            .context(InvalidFullyDeployedSnafu)?;
        Ok(Self {
            acceptable,
            fully_deployed,
        })
    }

    /// The server's ordered compatible versions.
    pub fn acceptable(&self) -> &[V1OrV2] {
        &self.acceptable
    }

    /// The full deployed version list advertised in the server's
    /// `version_information.available_versions`.
    pub fn fully_deployed(&self) -> &[Version] {
        &self.fully_deployed
    }
}

/// Selects the first version in `client_preference` present in `offered`
/// after a Version Negotiation packet ([RFC 9368 §2.1], §4).
///
/// [RFC 9368 §2.1]: https://www.rfc-editor.org/rfc/rfc9368.html#section-2.1
pub fn select_vn_version(client_preference: &[V1OrV2], offered: &[Version]) -> Option<V1OrV2> {
    client_preference
        .iter()
        .copied()
        .find(|candidate| offered.contains(&candidate.version()))
}

/// Server compatible version selection ([RFC 9368 §2.3]): selects the first
/// version in `server_preference` present in `client_available`.
pub fn select_server_compatible_version(
    server_preference: &[V1OrV2],
    client_available: &[Version],
) -> Option<V1OrV2> {
    server_preference
        .iter()
        .copied()
        .find(|candidate| client_available.contains(&candidate.version()))
}

/// Validate client-side RFC 9368 §4 & §8 rules against the server's
/// `version_information`.
pub fn validate_compatible_client(
    args: &CompatibleV1V2ClientArgs,
    original: V1OrV2,
    negotiated: V1OrV2,
    peer_info: Option<&VersionInformation>,
) -> Result<(), VersionNegotiationError> {
    if !args.acceptable.contains(&negotiated) {
        return Err(VersionNegotiationError::NegotiatedVersionNotOffered {
            original: original.version(),
            negotiated: negotiated.version(),
        });
    }
    let Some(vi) = peer_info else {
        // RFC 9368 §8 / RFC 9369 §4: only a pure RFC 9000 v1 server when the
        // connection already used v1 from the start may omit version_information.
        if original == V1OrV2::V1 && negotiated == V1OrV2::V1 {
            return Ok(());
        }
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

/// Compatible QUIC v1 / v2 version negotiation suite ([RFC 9368], [RFC 9369]).
///
/// Supports starting in either `V1` or `V2` and seamlessly negotiating
/// between them during the Initial handshake without an extra round trip.
///
/// [RFC 9368]: https://www.rfc-editor.org/rfc/rfc9368.html
/// [RFC 9369]: https://www.rfc-editor.org/rfc/rfc9369.html
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CompatibleV1V2;

impl VersionSuite for CompatibleV1V2 {
    type Version = V1OrV2;
    type Recognizer = sakuya_packet_protection_v2::V1OrV2Recognizer;
    type ServerArgs = CompatibleV1V2ServerArgs;
    type ClientArgs = CompatibleV1V2ClientArgs;
    type Error = VersionNegotiationError;

    fn original_version(args: &Self::ClientArgs) -> V1OrV2 {
        args.original
    }

    fn compatible_targets(_: V1OrV2, args: &Self::ClientArgs) -> SmallVec<[V1OrV2; 4]> {
        args.acceptable.iter().copied().collect()
    }

    fn reacted_to_vn(args: &Self::ClientArgs) -> bool {
        args.reacted_to_vn()
    }

    fn local_client(args: &Self::ClientArgs) -> Option<VersionInformation> {
        let available = args.acceptable.iter().map(|v| v.version()).collect();
        Some(
            VersionInformation::new(args.original.version(), available)
                .expect("V1OrV2 versions are non-zero"),
        )
    }

    fn negotiate_server(
        args: &Self::ServerArgs,
        original: V1OrV2,
        peer_info: Option<&VersionInformation>,
    ) -> Result<ServerNegotiation<V1OrV2>, VersionNegotiationError> {
        let Some(vi) = peer_info else {
            // Pure RFC 9000 v1 client omits version_information; v2 clients MUST send it (RFC 9369 §4).
            if original == V1OrV2::V2 {
                return Err(VersionNegotiationError::ClientVersionInformationMissing {
                    original: original.version(),
                });
            }
            if !args.acceptable.contains(&V1OrV2::V1) {
                return Err(VersionNegotiationError::UnsupportedInitialVersion {
                    original: original.version(),
                });
            }
            return Ok(ServerNegotiation {
                negotiated: V1OrV2::V1,
                local_info: Some(
                    VersionInformation::new(V1OrV2::V1.version(), args.fully_deployed.clone())
                        .expect("server fully_deployed versions are validated non-zero"),
                ),
            });
        };

        let chosen = vi.chosen_version();
        if chosen != original.version() {
            return Err(VersionNegotiationError::ClientChosenVersionMismatch {
                original: original.version(),
                chosen,
            });
        }

        let Some(negotiated) =
            select_server_compatible_version(&args.acceptable, vi.available_versions())
        else {
            return Err(VersionNegotiationError::NoCompatibleVersion {
                original: original.version(),
            });
        };

        Ok(ServerNegotiation {
            negotiated,
            local_info: Some(
                VersionInformation::new(negotiated.version(), args.fully_deployed.clone())
                    .expect("server fully_deployed versions are validated non-zero"),
            ),
        })
    }

    fn validate_client(
        args: &Self::ClientArgs,
        original: V1OrV2,
        negotiated: V1OrV2,
        peer_info: Option<&VersionInformation>,
    ) -> Result<(), VersionNegotiationError> {
        validate_compatible_client(args, original, negotiated, peer_info)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sakuya_connection::v1::close::TransportClose as _;
    use sakuya_wire_v1::role::Role;
    use sakuya_wire_version_negotiation::VERSION_NEGOTIATION_ERROR;

    #[test]
    fn args_validation_rejects_invalid_inputs() {
        assert_eq!(
            CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![]).unwrap_err(),
            CompatibleV1V2ArgsError::EmptyAcceptable
        );
        assert_eq!(
            CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V1, V1OrV2::V1]).unwrap_err(),
            CompatibleV1V2ArgsError::DuplicateAcceptable {
                version: V1OrV2::V1
            }
        );
        assert_eq!(
            CompatibleV1V2ClientArgs::new(V1OrV2::V2, vec![V1OrV2::V1]).unwrap_err(),
            CompatibleV1V2ArgsError::OriginalMissingFromAcceptable {
                original: V1OrV2::V2
            }
        );
        assert_eq!(
            CompatibleV1V2ServerArgs::new(vec![]).unwrap_err(),
            CompatibleV1V2ArgsError::EmptyAcceptable
        );
        assert!(matches!(
            CompatibleV1V2ServerArgs::with_fully_deployed(
                vec![V1OrV2::V2],
                vec![Version::NEGOTIATION],
            )
            .unwrap_err(),
            CompatibleV1V2ArgsError::InvalidFullyDeployed { .. }
        ));
    }

    /// QUIC v2 preferred over v1.
    fn both() -> Vec<Version> {
        vec![V1OrV2::V2.version(), V1OrV2::V1.version()]
    }

    #[test]
    fn a_version_preference_lists_every_acceptable_version() {
        let args = CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V2, V1OrV2::V1]).unwrap();
        assert!(!args.reacted_to_vn());
        assert_eq!(args.version_preference(), None);
        for (listed, missing) in [(V1OrV2::V1, V1OrV2::V2), (V1OrV2::V2, V1OrV2::V1)] {
            let error = args
                .clone()
                .reacting_to_version_negotiation(vec![listed.version()])
                .unwrap_err();
            assert_eq!(error.version(), missing.version());
        }
        let args = args.reacting_to_version_negotiation(both()).unwrap();
        assert!(args.reacted_to_vn());
        assert_eq!(args.version_preference(), Some(both().as_slice()));
    }

    /// Hiding a version preferred over those of the suite is a downgrade all
    /// the same.
    #[test]
    fn a_hidden_version_the_suite_does_not_speak_is_a_downgrade() {
        let third = Version::new(0x0000_0003);
        let versions = [vec![third], both()].concat();
        let args = CompatibleV1V2ClientArgs::new(V1OrV2::V2, vec![V1OrV2::V2, V1OrV2::V1])
            .unwrap()
            .reacting_to_version_negotiation(versions.clone())
            .unwrap();
        let server_vi = VersionInformation::new(V1OrV2::V2.version(), versions).unwrap();
        assert_eq!(
            CompatibleV1V2::validate_client(&args, V1OrV2::V2, V1OrV2::V2, Some(&server_vi)),
            Err(VersionNegotiationError::VersionNegotiationDowngrade {
                negotiated: V1OrV2::V2.version(),
                expected: third,
            })
        );
    }

    #[test]
    fn server_upgrades_v1_initial_to_v2_and_accepts_bare_v1_client() {
        let server_args = CompatibleV1V2ServerArgs::default();
        let client_args =
            CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V2, V1OrV2::V1]).unwrap();
        let client_vi = CompatibleV1V2::local_client(&client_args).unwrap();
        client_vi.validate_for_sender(Role::Client).unwrap();

        let neg =
            CompatibleV1V2::negotiate_server(&server_args, V1OrV2::V1, Some(&client_vi)).unwrap();
        assert_eq!(neg.negotiated, V1OrV2::V2);
        let server_vi = neg.local_info.unwrap();
        assert_eq!(server_vi.chosen_version(), V1OrV2::V2.version());
        CompatibleV1V2::validate_client(&client_args, V1OrV2::V1, V1OrV2::V2, Some(&server_vi))
            .unwrap();

        // Pure RFC 9000 v1 client without version_information.
        let bare = CompatibleV1V2::negotiate_server(&server_args, V1OrV2::V1, None).unwrap();
        assert_eq!(bare.negotiated, V1OrV2::V1);

        // Bare v2 client MUST be rejected (RFC 9369 §4).
        let err = CompatibleV1V2::negotiate_server(&server_args, V1OrV2::V2, None).unwrap_err();
        assert_eq!(err.code(), VERSION_NEGOTIATION_ERROR);
    }

    #[test]
    fn client_rejects_missing_server_vi_on_v2_or_upgraded_v1() {
        let client_args =
            CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V2, V1OrV2::V1]).unwrap();
        // Pure v1 server when no upgrade occurred (RFC 9368 §8).
        CompatibleV1V2::validate_client(&client_args, V1OrV2::V1, V1OrV2::V1, None).unwrap();
        // The same exemption applies after VN even without a recorded version list.
        let reacted = client_args
            .clone()
            .reacting_to_version_negotiation(both())
            .unwrap();
        CompatibleV1V2::validate_client(&reacted, V1OrV2::V1, V1OrV2::V1, None).unwrap();

        // Missing server VI when v2 was used -> error.
        let err = CompatibleV1V2::validate_client(&client_args, V1OrV2::V2, V1OrV2::V2, None)
            .unwrap_err();
        assert_eq!(err.code(), VERSION_NEGOTIATION_ERROR);
        let err = CompatibleV1V2::validate_client(&client_args, V1OrV2::V1, V1OrV2::V2, None)
            .unwrap_err();
        assert_eq!(err.code(), VERSION_NEGOTIATION_ERROR);
    }

    #[test]
    fn client_detects_vn_downgrade_per_rfc9368_section_4_and_allows_rfc9368_section_8() {
        // Client prefers V2 over V1, reacted to an attacker-stripped VN packet `[V1]`,
        // so it retried with original=V1, negotiated=V1, but server reports available=[V2, V1].
        let downgraded_client =
            CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V2, V1OrV2::V1])
                .unwrap()
                .reacting_to_version_negotiation(both())
                .unwrap();
        let server_vi = VersionInformation::new(
            V1OrV2::V1.version(),
            vec![V1OrV2::V2.version(), V1OrV2::V1.version()],
        )
        .unwrap();
        let err = CompatibleV1V2::validate_client(
            &downgraded_client,
            V1OrV2::V1,
            V1OrV2::V1,
            Some(&server_vi),
        )
        .unwrap_err();
        assert_eq!(err.code(), VERSION_NEGOTIATION_ERROR);
        assert!(matches!(
            err,
            VersionNegotiationError::VersionNegotiationDowngrade { .. }
        ));

        // Phased rollout / decommissioning: client reacted to VN to V2 (`acceptable=[V2, V1]`),
        // server reports `available=[V1]` while choosing V2 -> allowed (no downgrade).
        let v2_vn_client = CompatibleV1V2ClientArgs::new(V1OrV2::V2, vec![V1OrV2::V2, V1OrV2::V1])
            .unwrap()
            .reacting_to_version_negotiation(both())
            .unwrap();
        let rollout_server_vi =
            VersionInformation::new(V1OrV2::V2.version(), vec![V1OrV2::V1.version()]).unwrap();
        CompatibleV1V2::validate_client(
            &v2_vn_client,
            V1OrV2::V2,
            V1OrV2::V2,
            Some(&rollout_server_vi),
        )
        .unwrap();

        // An empty list leaves nothing to check after VN (RFC 9368 §4).
        let empty_server_vi = VersionInformation::new(V1OrV2::V2.version(), vec![]).unwrap();
        assert_eq!(
            CompatibleV1V2::validate_client(
                &v2_vn_client,
                V1OrV2::V2,
                V1OrV2::V2,
                Some(&empty_server_vi),
            )
            .unwrap_err(),
            VersionNegotiationError::ServerAvailableVersionsEmpty {
                negotiated: V1OrV2::V2.version()
            }
        );
        CompatibleV1V2::validate_client(
            &CompatibleV1V2ClientArgs::new(V1OrV2::V2, vec![V1OrV2::V2, V1OrV2::V1]).unwrap(),
            V1OrV2::V2,
            V1OrV2::V2,
            Some(&empty_server_vi),
        )
        .unwrap();

        // VN + server preference compatible reselection: client (`acceptable=[V2, V1]`,
        // `original=V2`) receives server preference `available=[V1, V2]` and server
        // compatibly negotiates `V1` -> allowed (RFC 9368 §4).
        let reselected_server_vi = VersionInformation::new(
            V1OrV2::V1.version(),
            vec![V1OrV2::V1.version(), V1OrV2::V2.version()],
        )
        .unwrap();
        CompatibleV1V2::validate_client(
            &v2_vn_client,
            V1OrV2::V2,
            V1OrV2::V1,
            Some(&reselected_server_vi),
        )
        .unwrap();

        // Legitimate VN reaction to V2 with server supporting [V2, V1].
        let valid_vn_client =
            CompatibleV1V2ClientArgs::new(V1OrV2::V2, vec![V1OrV2::V2, V1OrV2::V1])
                .unwrap()
                .reacting_to_version_negotiation(both())
                .unwrap();
        let valid_server_vi = VersionInformation::new(
            V1OrV2::V2.version(),
            vec![V1OrV2::V2.version(), V1OrV2::V1.version()],
        )
        .unwrap();
        CompatibleV1V2::validate_client(
            &valid_vn_client,
            V1OrV2::V2,
            V1OrV2::V2,
            Some(&valid_server_vi),
        )
        .unwrap();

        // RFC 9368 §8: pure RFC 9000 v1 server omits version_information after VN to v1.
        CompatibleV1V2::validate_client(&downgraded_client, V1OrV2::V1, V1OrV2::V1, None).unwrap();
    }

    #[test]
    fn select_vn_version_returns_none_without_a_shared_version_and_follows_client_preference() {
        let both = [V1OrV2::V2, V1OrV2::V1];
        let reserved = Version::new(0x0a0a_0a0a);
        let unknown = Version::new(0x1a2a_3a4a);

        // No shared version: empty offer, unknown/reserved/zero only, disjoint sets, or empty preference.
        assert_eq!(select_vn_version(&both, &[]), None);
        assert_eq!(
            select_vn_version(&both, &[Version::NEGOTIATION, reserved, unknown]),
            None
        );
        assert_eq!(
            select_vn_version(&[V1OrV2::V2], &[V1OrV2::V1.version(), reserved]),
            None
        );
        assert_eq!(
            select_vn_version(&[V1OrV2::V1], &[V1OrV2::V2.version(), unknown]),
            None
        );
        assert_eq!(
            select_vn_version(&[], &[V1OrV2::V1.version(), V1OrV2::V2.version()]),
            None
        );

        // With multiple shared versions, client preference order wins over the offered order.
        assert_eq!(
            select_vn_version(
                &[V1OrV2::V2, V1OrV2::V1],
                &[reserved, V1OrV2::V1.version(), V1OrV2::V2.version()],
            ),
            Some(V1OrV2::V2)
        );
        assert_eq!(
            select_vn_version(
                &[V1OrV2::V1, V1OrV2::V2],
                &[V1OrV2::V2.version(), V1OrV2::V1.version()],
            ),
            Some(V1OrV2::V1)
        );
    }
}
