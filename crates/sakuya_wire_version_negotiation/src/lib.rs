//! Compatible Version Negotiation for QUIC ([RFC 9368]): the
//! `version_information` transport parameter (`0x11`, [`VersionInformation`])
//! and the [`VERSION_NEGOTIATION_ERROR`] transport error code (`0x11`).
//!
//! [`Part`] registers [`VersionInformation`] in
//! [`TransportParameterSpace`]. Transport parameters composed without it keep
//! parameter `0x11` as an unknown parameter.
//!
//! [RFC 9368]: https://www.rfc-editor.org/rfc/rfc9368.html
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use bytes::{Buf, BufMut};
use nitori_io::error::IncompleteError;
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{In, List, List0};
use sakuya_wire::source::read_array;
use sakuya_wire::version::Version;
use sakuya_wire_v1::parameters::{
    KeyedParameter, ParameterOffset, ParametersPart, ReadValueError, ValueSource,
};
use sakuya_wire_v1::role::Role;
use sakuya_wire_v1::transport_error::TransportErrorCode;
use sakuya_wire_v1::transport_parameters::{
    RememberedForZeroRtt, SentBy, TransportParameterAttributes, TransportParameterSpace,
};
use snafu::{ResultExt, Snafu};

/// `VERSION_NEGOTIATION_ERROR` (`0x11`, [RFC 9368 §10.2]): error negotiating
/// QUIC version.
///
/// [RFC 9368 §10.2]: https://www.rfc-editor.org/rfc/rfc9368.html#section-10.2
pub const VERSION_NEGOTIATION_ERROR: TransportErrorCode =
    TransportErrorCode::new(VarInt::from_u32(0x11));

/// The Compatible Version Negotiation extension as a parameter-set [`Part`].
///
/// Its transport parameter type is [`VersionInformation`] (`0x11`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Part;

impl ParametersPart<TransportParameterSpace> for Part {
    type Parameters = List![VersionInformation];
}

impl ParameterOffset<TransportParameterSpace, VersionInformation> for Part {
    type Offset = List0;
    type LocalIndex = In<0>;
}

/// `version_information`, `0x11` ([RFC 9368 §3]): the Chosen Version and
/// Available Versions exchanged during the handshake.
///
/// Neither `chosen_version` nor any entry of `available_versions` may be
/// [`Version::NEGOTIATION`] (`0x00000000`); reserved versions (`0x?a?a?a?a`)
/// are allowed. A server MAY send an empty `available_versions` list and MAY
/// omit `chosen_version` from `available_versions` ([RFC 9368 §3]); use
/// [`VersionInformation::contains_chosen`] or
/// [`VersionInformation::validate_for_sender`] when validating a client's
/// `version_information`.
///
/// [RFC 9368 §3]: https://www.rfc-editor.org/rfc/rfc9368.html#section-3
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VersionInformation {
    chosen_version: Version,
    available_versions: Vec<Version>,
}

impl VersionInformation {
    /// Constructs a `version_information` parameter value.
    ///
    /// # Errors
    ///
    /// - [`VersionInformationError::ChosenVersionZero`] if `chosen_version` is
    ///   [`Version::NEGOTIATION`] (`0x00000000`).
    /// - [`VersionInformationError::AvailableVersionZero`] if any entry in
    ///   `available_versions` is [`Version::NEGOTIATION`] (`0x00000000`).
    pub fn new(
        chosen_version: Version,
        available_versions: Vec<Version>,
    ) -> Result<Self, VersionInformationError> {
        if chosen_version == Version::NEGOTIATION {
            return Err(VersionInformationError::ChosenVersionZero);
        }
        if let Some(index) = available_versions
            .iter()
            .position(|&version| version == Version::NEGOTIATION)
        {
            return Err(VersionInformationError::AvailableVersionZero { index });
        }
        Ok(Self {
            chosen_version,
            available_versions,
        })
    }

    /// The version the sender chose for this connection.
    pub const fn chosen_version(&self) -> Version {
        self.chosen_version
    }

    /// The versions listed in the Available Versions field.
    pub fn available_versions(&self) -> &[Version] {
        &self.available_versions
    }

    /// Whether `chosen_version` appears in `available_versions`.
    pub fn contains_chosen(&self) -> bool {
        self.available_versions.contains(&self.chosen_version)
    }

    /// Checks sender-role constraints ([RFC 9368 §3], [RFC 9368 §4]).
    ///
    /// A client MUST include its `chosen_version` in `available_versions`. A
    /// server MAY omit `chosen_version` and MAY send an empty
    /// `available_versions` list.
    ///
    /// # Errors
    ///
    /// Returns [`ClientChosenVersionMissingError`] when `sender` is
    /// [`Role::Client`] and [`contains_chosen`](Self::contains_chosen) is
    /// `false`.
    ///
    /// [RFC 9368 §3]: https://www.rfc-editor.org/rfc/rfc9368.html#section-3
    /// [RFC 9368 §4]: https://www.rfc-editor.org/rfc/rfc9368.html#section-4
    pub fn validate_for_sender(&self, sender: Role) -> Result<(), ClientChosenVersionMissingError> {
        if matches!(sender, Role::Client) && !self.contains_chosen() {
            return Err(ClientChosenVersionMissingError {
                chosen_version: self.chosen_version,
            });
        }
        Ok(())
    }
}

impl KeyedParameter for VersionInformation {
    type Space = TransportParameterSpace;
    type ValueError = ReadValueError<ReadVersionInformationError>;

    const ID: VarInt = VarInt::from_u32(0x11);
    const ATTRIBUTES: TransportParameterAttributes = TransportParameterAttributes {
        sent_by: SentBy::Either,
        remembered_for_zero_rtt: RememberedForZeroRtt::Prohibited,
    };

    fn read_value<D: Buf>(value: &mut ValueSource<D>) -> Result<Self, Self::ValueError> {
        read_version_information(value).map_err(|source| ReadValueError::Content { source })
    }

    fn value_len(&self) -> usize {
        4 + self.available_versions.len() * 4
    }

    fn write_value<B: BufMut>(&self, dst: &mut B) {
        dst.put_slice(&self.chosen_version.to_be_bytes());
        for &version in &self.available_versions {
            dst.put_slice(&version.to_be_bytes());
        }
    }
}

fn read_version_information(
    src: &mut impl Buf,
) -> Result<VersionInformation, ReadVersionInformationError> {
    let total_len = src.remaining();
    let chosen_bytes =
        read_array::<4>(src).context(read_version_information_error::ChosenVersionSnafu)?;
    let chosen_version = Version::new(u32::from_be_bytes(chosen_bytes));

    let available_bytes = src.remaining();
    if !available_bytes.is_multiple_of(4) {
        return Err(ReadVersionInformationError::UnalignedLength { length: total_len });
    }
    let count = available_bytes / 4;
    let mut available_versions = Vec::with_capacity(count);
    for _ in 0..count {
        // invariant: `available_bytes` is a multiple of 4 and `src.remaining() >= 4`.
        let bytes =
            read_array::<4>(src).expect("remaining bytes were checked to be a multiple of 4");
        available_versions.push(Version::new(u32::from_be_bytes(bytes)));
    }
    Ok(VersionInformation::new(chosen_version, available_versions)?)
}

/// Invalid version value in [`VersionInformation::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
pub enum VersionInformationError {
    /// Chosen Version is `0x00000000` (`Version::NEGOTIATION`).
    #[snafu(display("version_information Chosen Version must not be 0"))]
    ChosenVersionZero,
    /// An Available Version entry is `0x00000000` (`Version::NEGOTIATION`).
    #[snafu(display("version_information Available Versions entry {index} must not be 0"))]
    AvailableVersionZero {
        /// Zero-based index of the invalid entry.
        index: usize,
    },
}

/// A client-sent `version_information` omitted its `chosen_version` from
/// `available_versions` ([RFC 9368 §4]).
///
/// [RFC 9368 §4]: https://www.rfc-editor.org/rfc/rfc9368.html#section-4
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display(
    "client version_information Chosen Version {chosen_version} is missing from Available Versions"
))]
pub struct ClientChosenVersionMissingError {
    chosen_version: Version,
}

impl ClientChosenVersionMissingError {
    /// The Chosen Version that was missing from Available Versions.
    pub const fn chosen_version(self) -> Version {
        self.chosen_version
    }
}

/// Failures of reading a `version_information` transport parameter value.
#[derive(Debug, Snafu)]
#[snafu(module(read_version_information_error), visibility(pub(crate)))]
pub enum ReadVersionInformationError {
    /// The parameter value has fewer than 4 bytes for Chosen Version.
    #[snafu(display("version_information Chosen Version read failed"))]
    ChosenVersion {
        /// The incomplete read failure.
        source: IncompleteError,
    },
    /// The parameter value length is not a multiple of 4 bytes.
    #[snafu(display("version_information length {length} is not a multiple of 4 bytes"))]
    UnalignedLength {
        /// Total parameter value length in bytes.
        length: usize,
    },
    /// Chosen Version or an Available Version is `0x00000000`.
    #[snafu(transparent)]
    InvalidVersion {
        /// The broken version rule.
        source: VersionInformationError,
    },
}

// IncompleteError exposes both counts but does not derive Clone or Eq.
// Preserve them when a version suite clones or compares its diagnostics.
impl Clone for ReadVersionInformationError {
    fn clone(&self) -> Self {
        match self {
            Self::ChosenVersion { source } => Self::ChosenVersion {
                // Invariant: an existing incomplete read has completed < expected.
                source: IncompleteError::new(source.expected(), source.completed()).unwrap(),
            },
            Self::UnalignedLength { length } => Self::UnalignedLength { length: *length },
            Self::InvalidVersion { source } => Self::InvalidVersion { source: *source },
        }
    }
}

impl PartialEq for ReadVersionInformationError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::ChosenVersion { source: a }, Self::ChosenVersion { source: b }) => {
                a.expected() == b.expected() && a.completed() == b.completed()
            }
            (Self::UnalignedLength { length: a }, Self::UnalignedLength { length: b }) => a == b,
            (Self::InvalidVersion { source: a }, Self::InvalidVersion { source: b }) => a == b,
            _ => false,
        }
    }
}

impl Eq for ReadVersionInformationError {}

#[cfg(test)]
mod tests {
    use super::{
        ClientChosenVersionMissingError, Part, ReadVersionInformationError,
        VERSION_NEGOTIATION_ERROR, VersionInformation, VersionInformationError,
    };
    use core::marker::PhantomData;
    use sakuya_var_int::VarInt;
    use sakuya_wire::parts::List;
    use sakuya_wire::version::Version;
    use sakuya_wire_v1 as v1;
    use sakuya_wire_v1::assert_parameters_distinct;
    use sakuya_wire_v1::parameters::{
        KeyedParameter, ReadValueError, UnknownParameter, codec::ReadParametersError,
    };
    use sakuya_wire_v1::role::Role;
    use sakuya_wire_v1::transport_parameters::{
        RememberedForZeroRtt, SentBy, TransportParameterList, TransportParameterSpace,
        TransportParameters,
        codec::{
            ReadTransportParametersError, read_transport_parameters, write_transport_parameters,
        },
    };

    type V1AndVn = List![v1::Part, Part];
    type VnAndV1 = List![Part, v1::Part];

    assert_parameters_distinct!(TransportParameterSpace, TransportParameterList<V1AndVn>);
    assert_parameters_distinct!(TransportParameterSpace, TransportParameterList<VnAndV1>);

    fn read_params(
        mut input: &[u8],
        sender: Role,
    ) -> Result<TransportParameters<&[u8], V1AndVn>, ReadTransportParametersError<V1AndVn>> {
        read_transport_parameters(&mut input, sender, PhantomData::<V1AndVn>)
    }

    #[test]
    fn constants_and_attributes() {
        assert_eq!(VERSION_NEGOTIATION_ERROR.get(), VarInt::from(0x11u8));
        assert_eq!(VersionInformation::ID, VarInt::from(0x11u8));
        assert_eq!(VersionInformation::ATTRIBUTES.sent_by, SentBy::Either);
        assert_eq!(
            VersionInformation::ATTRIBUTES.remembered_for_zero_rtt,
            RememberedForZeroRtt::Prohibited
        );
    }

    #[test]
    fn round_trip_including_empty_available_and_grease() {
        let v1 = Version::new(1);
        let v2 = Version::new(0x6b33_43cf);
        let grease = Version::new(0x1a2a_3a4a);

        // Client-style: chosen in available, includes reserved version.
        let client_info = VersionInformation::new(v1, vec![v2, v1, grease]).unwrap();
        assert_eq!(client_info.chosen_version(), v1);
        assert_eq!(client_info.available_versions(), &[v2, v1, grease]);
        assert!(client_info.contains_chosen());
        assert_eq!(client_info.validate_for_sender(Role::Client), Ok(()));

        let mut params = TransportParameters::<&[u8], V1AndVn>::new();
        params.set(client_info.clone());
        let mut encoded = Vec::new();
        write_transport_parameters(&mut encoded, params, Role::Client).unwrap();
        assert_eq!(encoded[0..2], [0x11, 16]);

        let decoded = read_params(&encoded, Role::Client).unwrap();
        assert_eq!(decoded.get::<VersionInformation, _>(), Some(&client_info));
        assert!(decoded.unknown.is_empty());

        // Server-style: empty available_versions or chosen omitted.
        for server_info in [
            VersionInformation::new(v2, Vec::new()).unwrap(),
            VersionInformation::new(v1, vec![v2]).unwrap(),
        ] {
            assert!(!server_info.contains_chosen());
            assert_eq!(server_info.validate_for_sender(Role::Server), Ok(()));
            assert_eq!(
                server_info.validate_for_sender(Role::Client),
                Err(ClientChosenVersionMissingError {
                    chosen_version: server_info.chosen_version(),
                })
            );
            assert_eq!(
                server_info
                    .validate_for_sender(Role::Client)
                    .unwrap_err()
                    .chosen_version(),
                server_info.chosen_version()
            );

            let mut params = TransportParameters::<&[u8], VnAndV1>::new();
            params.set(server_info.clone());
            let mut encoded = Vec::new();
            write_transport_parameters(&mut encoded, params, Role::Server).unwrap();
            let decoded = read_params(&encoded, Role::Server).unwrap();
            assert_eq!(decoded.get::<VersionInformation, _>(), Some(&server_info));
        }
    }

    #[test]
    fn rejects_invalid_lengths_zero_versions_and_duplicates() {
        assert_eq!(
            VersionInformation::new(Version::NEGOTIATION, vec![Version::new(1)]),
            Err(VersionInformationError::ChosenVersionZero)
        );
        assert_eq!(
            VersionInformation::new(Version::new(1), vec![Version::new(2), Version::NEGOTIATION],),
            Err(VersionInformationError::AvailableVersionZero { index: 1 })
        );

        // Length 0 (< 4)
        let err = read_params(&[0x11, 0x00], Role::Server).unwrap_err();
        assert!(matches!(
            err.value_error::<VersionInformation>(),
            Some(ReadValueError::Content {
                source: ReadVersionInformationError::ChosenVersion { .. }
            })
        ));

        // Length 2 (< 4)
        let err = read_params(&[0x11, 0x02, 0x00, 0x01], Role::Server).unwrap_err();
        assert!(matches!(
            err.value_error::<VersionInformation>(),
            Some(ReadValueError::Content {
                source: ReadVersionInformationError::ChosenVersion { .. }
            })
        ));

        // Length 5 (not divisible by 4)
        let err = read_params(&[0x11, 0x05, 0, 0, 0, 1, 0xaa], Role::Server).unwrap_err();
        assert!(matches!(
            err.value_error::<VersionInformation>(),
            Some(ReadValueError::Content {
                source: ReadVersionInformationError::UnalignedLength { length: 5 }
            })
        ));

        // Chosen version == 0
        let err = read_params(&[0x11, 0x04, 0, 0, 0, 0], Role::Server).unwrap_err();
        assert!(matches!(
            err.value_error::<VersionInformation>(),
            Some(ReadValueError::Content {
                source: ReadVersionInformationError::InvalidVersion {
                    source: VersionInformationError::ChosenVersionZero
                }
            })
        ));

        // Available version == 0 at index 1
        let err = read_params(
            &[0x11, 0x0c, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0],
            Role::Client,
        )
        .unwrap_err();
        assert!(matches!(
            err.value_error::<VersionInformation>(),
            Some(ReadValueError::Content {
                source: ReadVersionInformationError::InvalidVersion {
                    source: VersionInformationError::AvailableVersionZero { index: 1 }
                }
            })
        ));

        // Duplicate parameter
        let err = read_params(
            &[0x11, 0x04, 0, 0, 0, 1, 0x11, 0x04, 0, 0, 0, 1],
            Role::Server,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ReadParametersError::Duplicate { source } if source.id() == VersionInformation::ID
        ));
    }

    #[test]
    fn without_part_parameter_stays_unknown() {
        let mut input = &[0x11, 0x04, 0, 0, 0, 1][..];
        let params =
            read_transport_parameters(&mut input, Role::Server, PhantomData::<List![v1::Part]>)
                .unwrap();
        assert_eq!(
            params.unknown,
            [UnknownParameter::new(
                VersionInformation::ID,
                &[0, 0, 0, 1][..]
            )]
        );
    }
}
