//! Variable-length integers as TLV type and length fields.
use super::{VarInt, VarIntField};
use nitori_tlv::{PayloadLen, TypeField};
use snafu::{ResultExt, Snafu};

/// Why a TLV type field could not be interpreted without changing its value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
pub enum TypeFieldError<E> {
    /// The target type rejected the original value.
    #[snafu(display("unrecognized type value {value}"))]
    Unrecognized {
        /// The original type value.
        value: VarInt,
        /// The target type's conversion error.
        source: E,
    },
    /// Converting the interpreted type back produced a different value.
    #[snafu(display("type value {value} changed to {converted} on conversion"))]
    Changed {
        /// The original type value.
        value: VarInt,
        /// The value the interpreted type would write.
        converted: VarInt,
    },
}

impl<T: Copy + Into<VarInt> + TryFrom<VarInt>> TypeField for VarIntField<T> {
    type Raw = VarIntField<VarInt>;
    type Error = TypeFieldError<T::Error>;

    fn to_raw(&self) -> Self::Raw {
        VarIntField::new(self.to_var_int(), self.width)
            .expect("the field's integer must still fit its original width")
    }

    fn try_from_raw(raw: Self::Raw) -> Result<Self, Self::Error> {
        let value = T::try_from(raw.value).context(UnrecognizedSnafu { value: raw.value })?;
        let converted = value.into();
        if converted != raw.value {
            return Err(TypeFieldError::Changed {
                value: raw.value,
                converted,
            });
        }
        // The unchanged value fits the original width.
        Ok(Self {
            value,
            width: raw.width,
        })
    }
}

impl PayloadLen for VarIntField<VarInt> {
    type Length = VarInt;

    fn payload_len(&self) -> VarInt {
        self.value
    }
}

// These inputs always fit. From also supplies TryFrom for Tlv::new.
macro_rules! small_length_fields {
    ($($integer:ty),+) => {$(
        impl From<$integer> for VarIntField<VarInt> {
            fn from(value: $integer) -> Self {
                Self::shortest(value.into())
            }
        }
    )+};
}
small_length_fields!(u8, u16, u32);

macro_rules! length_fields {
    ($($integer:ty),+) => {$(
        impl TryFrom<$integer> for VarIntField<VarInt> {
            type Error = <VarInt as TryFrom<$integer>>::Error;
            fn try_from(value: $integer) -> Result<Self, Self::Error> {
                VarInt::try_from(value).map(Self::shortest)
            }
        }
    )+};
}
length_fields!(u64, u128, usize);
