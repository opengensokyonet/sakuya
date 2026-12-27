//! Logical byte counts for bounded IO, independent of encoding width.
use super::VarInt;
use nitori_codec::Widen;
use nitori_io::{ByteLength, Infinite, Min};

impl ByteLength for VarInt {
    fn limit(&self, maximum: usize) -> usize {
        self.0.limit(maximum)
    }

    fn deduct(&mut self, count: usize) {
        self.0.deduct(count);
    }
}

impl Widen<u64> for VarInt {
    fn widen(self) -> u64 {
        self.0
    }
}

impl Widen<u128> for VarInt {
    fn widen(self) -> u128 {
        self.0.into()
    }
}

impl Min for VarInt {
    type Output = Self;
    fn min(self, rhs: Self) -> Self {
        core::cmp::min(self, rhs)
    }
}

// Skip deducts the bounded count in the budget's own representation.
impl core::ops::SubAssign for VarInt {
    fn sub_assign(&mut self, rhs: Self) {
        *self = self.saturating_sub(rhs);
    }
}

// As with the built-in lengths, a finite right operand determines the
// result type. A minimum bounded by a VarInt always fits back into one.
macro_rules! min_with {
    ($($integer:ty),+) => {$(
        impl Min<$integer> for VarInt {
            type Output = $integer;
            fn min(self, rhs: $integer) -> $integer {
                Min::min(self.0, rhs)
            }
        }

        impl Min<VarInt> for $integer {
            type Output = VarInt;
            fn min(self, rhs: VarInt) -> VarInt {
                VarInt(Min::min(self, rhs.0))
            }
        }
    )+};
}
min_with!(u8, u16, u32, u64, u128, usize);

impl Min<Infinite> for VarInt {
    type Output = Self;
    fn min(self, _: Infinite) -> Self {
        self
    }
}

impl Min<VarInt> for Infinite {
    type Output = VarInt;
    fn min(self, rhs: VarInt) -> VarInt {
        rhs
    }
}

impl core::ops::SubAssign<VarInt> for Infinite {
    fn sub_assign(&mut self, _: VarInt) {}
}
