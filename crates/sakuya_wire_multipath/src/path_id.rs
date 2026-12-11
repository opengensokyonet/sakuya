//! QUIC path identifiers ([RFC 10069 §2.1], [§2.4]).
//!
//! A [`PathId`] is a 32-bit unsigned integer (`0..=2^32 - 1`). Values above
//! `u32::MAX` are rejected when decoding `initial_max_path_id` or multipath
//! frame Path Identifier / Maximum Path Identifier fields.
//!
//! [RFC 10069 §2.1]: https://www.rfc-editor.org/rfc/rfc10069.html#section-2.1
//! [RFC 10069 §2.4]: https://www.rfc-editor.org/rfc/rfc10069.html#section-2.4

use core::fmt;
use sakuya_var_int::VarInt;
use snafu::Snafu;

/// A QUIC multipath path identifier: `0` to `2^32 - 1` ([RFC 10069 §2.1]).
///
/// Path `0` is the initial path established during the handshake.
///
/// [RFC 10069 §2.1]: https://www.rfc-editor.org/rfc/rfc10069.html#section-2.1
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PathId(u32);

impl PathId {
    /// Path identifier `0`, the initial path.
    pub const ZERO: Self = Self(0);

    /// The largest valid path identifier, `2^32 - 1`.
    pub const MAX: Self = Self(u32::MAX);

    /// Constructs a [`PathId`] from a 32-bit unsigned integer.
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// The 32-bit unsigned integer value.
    pub const fn get(self) -> u32 {
        self.0
    }

    /// Converts this path identifier to a variable-length integer.
    pub const fn to_var_int(self) -> VarInt {
        VarInt::from_u32(self.0)
    }

    /// Checks whether `value` fits in `0..=u32::MAX` and returns [`PathId`].
    ///
    /// # Errors
    ///
    /// [`PathIdError`] if `value` exceeds `2^32 - 1`.
    pub const fn from_var_int(value: VarInt) -> Result<Self, PathIdError> {
        let raw = value.get();
        if raw > u32::MAX as u64 {
            return Err(PathIdError { value });
        }
        Ok(Self(raw as u32))
    }
}

impl From<u32> for PathId {
    fn from(value: u32) -> Self {
        Self(value)
    }
}

impl From<PathId> for u32 {
    fn from(path_id: PathId) -> Self {
        path_id.0
    }
}

impl From<PathId> for VarInt {
    fn from(path_id: PathId) -> Self {
        path_id.to_var_int()
    }
}

impl TryFrom<VarInt> for PathId {
    type Error = PathIdError;

    fn try_from(value: VarInt) -> Result<Self, Self::Error> {
        Self::from_var_int(value)
    }
}

impl fmt::Display for PathId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A variable-length integer exceeds the maximum path identifier (`2^32 - 1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("path identifier {value} exceeds 2^32 - 1"))]
pub struct PathIdError {
    value: VarInt,
}

impl PathIdError {
    /// The variable-length integer that exceeded `2^32 - 1`.
    pub const fn value(self) -> VarInt {
        self.value
    }
}

#[cfg(test)]
mod tests {
    use super::{PathId, PathIdError};
    use sakuya_var_int::VarInt;

    #[test]
    fn path_id_range_and_conversions() {
        assert_eq!(PathId::ZERO.get(), 0);
        assert_eq!(PathId::MAX.get(), u32::MAX);
        assert_eq!(PathId::from(7u32), PathId::new(7));
        assert_eq!(u32::from(PathId::new(42)), 42);
        assert_eq!(VarInt::from(PathId::MAX), VarInt::from(u32::MAX));
        assert_eq!(PathId::try_from(VarInt::ZERO), Ok(PathId::ZERO));
        assert_eq!(PathId::try_from(VarInt::from(u32::MAX)), Ok(PathId::MAX));
        let too_large = VarInt::new(u64::from(u32::MAX) + 1).unwrap();
        let err: PathIdError = PathId::try_from(too_large).unwrap_err();
        assert_eq!(err.value(), too_large);
        assert_eq!(PathId::new(12).to_string(), "12");
    }
}
