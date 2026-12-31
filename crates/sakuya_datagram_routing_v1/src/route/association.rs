//! Match associations and the conditions of a route entry

use std::fmt;
use std::ops::BitOr;

use sakuya_wire::version::Version;
use sakuya_wire_v1::connection_id::NonEmptyCid;
use sakuya_wire_v1::header::LongPacketType;
use smallvec::{SmallVec, smallvec};

use super::interpretation::FirstPacketInterpretation;

/// The key under which a route entry is found.
///
/// All three kinds hold any number of entries: several connections may use
/// the same non-empty connection ID, and one local end of a link may carry several
/// zero-length connection ID receivers. A collision is a case for connection
/// ID generation to avoid, never a reason to refuse a registration.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum MatchAssociation<Local> {
    /// A non-empty connection ID this side issued for receiving.
    LocalCid(NonEmptyCid),
    /// A non-empty destination connection ID under which this side receives
    /// Initial packets, and the 0-RTT packets that use the same value. After a
    /// Retry it differs from the client's original destination connection ID.
    InitialDcid(NonEmptyCid),
    /// Receiving with the zero-length connection ID on this side's end of the
    /// arrival link ([`sakuya_link::Link::Local`]). The peer's end does not
    /// take part, so a peer that changed address still finds it. Only an
    /// explicit zero-length interpretation looks it up; it is never a fallback
    /// for a failed lookup.
    ZeroCid(Local),
}

/// A set of packet forms a route entry applies to.
///
/// Routing offers a datagram to an entry only when the entry's forms contain
/// the form of the candidate's first-packet interpretation.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PacketForms(u8);

impl PacketForms {
    /// No form.
    pub const NONE: Self = Self(0);
    /// Initial packets of a supported version.
    pub const INITIAL: Self = Self(1);
    /// 0-RTT packets of a supported version.
    pub const ZERO_RTT: Self = Self(1 << 1);
    /// Handshake packets of a supported version.
    pub const HANDSHAKE: Self = Self(1 << 2);
    /// Retry packets of a supported version.
    pub const RETRY: Self = Self(1 << 3);
    /// Version Negotiation packets.
    pub const VERSION_NEGOTIATION: Self = Self(1 << 4);
    /// Short header packets.
    pub const SHORT: Self = Self(1 << 5);
    /// Every form.
    pub const ALL: Self = Self((1 << 6) - 1);

    /// The form of a long header packet of a supported version.
    pub const fn long(packet_type: LongPacketType) -> Self {
        match packet_type {
            LongPacketType::Initial => Self::INITIAL,
            LongPacketType::ZeroRtt => Self::ZERO_RTT,
            LongPacketType::Handshake => Self::HANDSHAKE,
            LongPacketType::Retry => Self::RETRY,
        }
    }

    /// The forms in either set.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether every form of `other` is in this set.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl BitOr for PacketForms {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        self.union(other)
    }
}

impl fmt::Debug for PacketForms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const NAMES: [(PacketForms, &str); 6] = [
            (PacketForms::INITIAL, "INITIAL"),
            (PacketForms::ZERO_RTT, "ZERO_RTT"),
            (PacketForms::HANDSHAKE, "HANDSHAKE"),
            (PacketForms::RETRY, "RETRY"),
            (PacketForms::VERSION_NEGOTIATION, "VERSION_NEGOTIATION"),
            (PacketForms::SHORT, "SHORT"),
        ];
        let mut set = f.debug_set();
        for (form, name) in NAMES {
            if self.contains(form) {
                set.entry(&format_args!("{name}"));
            }
        }
        set.finish()
    }
}

/// What one route entry matches: its association and the packets it applies
/// to.
///
/// An entry applies to a candidate interpretation when the interpretation's
/// form is in [`forms`](Self::forms) and, for a long header of a supported
/// version, the version is in [`versions`](Self::versions). Version
/// Negotiation and short headers carry no version to compare.
#[derive(Clone, Debug)]
pub struct RouteMatcher<Local> {
    pub(super) accepts_clear_quic_bit: bool,
    revoked: Option<alloc::sync::Arc<core::sync::atomic::AtomicBool>>,
    association: MatchAssociation<Local>,
    forms: PacketForms,
    versions: SmallVec<[Version; 2]>,
}

impl<Local> RouteMatcher<Local> {
    /// Matches `association` for the packets in `forms` of `version`.
    pub fn new(association: MatchAssociation<Local>, forms: PacketForms, version: Version) -> Self {
        Self {
            accepts_clear_quic_bit: false,
            revoked: None,
            association,
            forms,
            versions: smallvec![version],
        }
    }

    /// Matches `association` for the packets in `forms` of any version in
    /// `versions`.
    ///
    /// Duplicate versions are ignored while preserving order. An empty
    /// iterator matches no long header version.
    pub fn for_versions(
        association: MatchAssociation<Local>,
        forms: PacketForms,
        versions: impl IntoIterator<Item = Version>,
    ) -> Self {
        let mut deduped = SmallVec::<[Version; 2]>::new();
        for version in versions {
            if !deduped.contains(&version) {
                deduped.push(version);
            }
        }
        Self {
            accepts_clear_quic_bit: false,
            revoked: None,
            association,
            forms,
            versions: deduped,
        }
    }

    /// Allow clear packets on this entry, independently of other entries.
    #[must_use = "use the returned value to apply the configuration"]
    pub fn with_clear_quic_bit(mut self, accept: bool) -> Self {
        self.accepts_clear_quic_bit = accept;
        self
    }
    /// Whether the entry currently accepts both values.
    pub fn accepts_clear_quic_bit(&self) -> bool {
        self.accepts_clear_quic_bit
            && !self
                .revoked
                .as_ref()
                .is_some_and(|r| r.load(core::sync::atomic::Ordering::Acquire))
    }
    pub(super) fn until_revoked(
        mut self,
        flag: Option<alloc::sync::Arc<core::sync::atomic::AtomicBool>>,
    ) -> Self {
        self.revoked = flag;
        self
    }

    /// The association the entry is registered under.
    pub fn association(&self) -> &MatchAssociation<Local> {
        &self.association
    }

    /// The packet forms the entry applies to.
    pub fn forms(&self) -> PacketForms {
        self.forms
    }

    /// The first version the entry applies to for long headers, or
    /// [`Version::NEGOTIATION`] when [`versions`](Self::versions) is empty.
    pub fn version(&self) -> Version {
        self.versions
            .first()
            .copied()
            .unwrap_or(Version::NEGOTIATION)
    }

    /// The versions the entry applies to for long headers.
    pub fn versions(&self) -> &[Version] {
        &self.versions
    }

    /// Whether the entry applies to long headers of `version`.
    pub fn matches_version(&self, version: Version) -> bool {
        self.versions.contains(&version)
    }

    /// Whether the entry applies to a candidate with this interpretation.
    pub fn applies(&self, interpretation: &FirstPacketInterpretation) -> bool {
        if !self.forms.contains(interpretation.form()) {
            return false;
        }
        if matches!(
            interpretation,
            FirstPacketInterpretation::Long {
                fixed_bit: false,
                ..
            } | FirstPacketInterpretation::Short {
                fixed_bit: false,
                ..
            }
        ) && !self.accepts_clear_quic_bit()
        {
            return false;
        }
        match interpretation {
            FirstPacketInterpretation::Long { version, .. } => self.matches_version(*version),
            FirstPacketInterpretation::VersionNegotiation
            | FirstPacketInterpretation::Short { .. } => true,
        }
    }
}

impl<L: PartialEq> PartialEq for RouteMatcher<L> {
    fn eq(&self, o: &Self) -> bool {
        self.association == o.association
            && self.forms == o.forms
            && self.versions == o.versions
            && self.accepts_clear_quic_bit == o.accepts_clear_quic_bit
            && match (&self.revoked, &o.revoked) {
                (Some(a), Some(b)) => alloc::sync::Arc::ptr_eq(a, b),
                (None, None) => true,
                _ => false,
            }
    }
}
impl<L: Eq> Eq for RouteMatcher<L> {}
