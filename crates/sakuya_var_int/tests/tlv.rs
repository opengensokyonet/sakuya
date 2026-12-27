//! Downstream TLV use, including const claims without feature gates.
use core::{
    error::Error,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};
use nitori_call::DirectAccess;
use nitori_codec::{
    BoundedPayload, PayloadError,
    payload::{DecodeToEndError, EncodePayloadError},
    prelude::*,
    staged::MapIo,
};
use nitori_hetero::List;
use nitori_io::{
    ByteLength, ExactLenExt, Infinite, KnownLen, Min, PollReadExt as _, Read, ReadSegment, Skip,
    SkipHostExt as _, Value, adapters::ReadLimit,
};
use nitori_tlv::{
    ClaimedValues, DecodeTlvError, EncodeTlvError, PayloadLen, ReadHeaderError, Tlv, TlvHeader,
    TypeField, TypePart, TypeSet, UnclaimedTypeError,
};
use sakuya_var_int::{
    OutOfRangeError, TypeFieldError, VarInt, VarIntField, VarIntWidth, codec::read_var_int_field,
};

type Raw = VarIntField<VarInt>;
type Typed = VarIntField<Tag<1>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Tag<const N: u32>;

impl<const N: u32> From<Tag<N>> for VarInt {
    fn from(_: Tag<N>) -> Self {
        Self::from_u32(N)
    }
}

impl<const N: u32> TryFrom<VarInt> for Tag<N> {
    type Error = UnclaimedTypeError<VarInt>;
    fn try_from(raw: VarInt) -> Result<Self, Self::Error> {
        if raw == VarInt::from_u32(N) {
            Ok(Self)
        } else {
            Err(UnclaimedTypeError { raw })
        }
    }
}

// The registry claims numbers. The wire field also carries its width.
impl<const N: u32> TypeField for Tag<N> {
    type Raw = VarInt;
    type Error = UnclaimedTypeError<VarInt>;
    fn to_raw(&self) -> VarInt {
        (*self).into()
    }
    fn try_from_raw(raw: VarInt) -> Result<Self, Self::Error> {
        Self::try_from(raw)
    }
}

impl<const N: u32> TypePart<VarInt> for Tag<N> {
    type Type = Self;
    const CLAIMED: ClaimedValues<VarInt> =
        ClaimedValues::new(&[VarInt::from_u32(N)..=VarInt::from_u32(N)]);
}

type Tags = List![
    Tag<1>,
    Tag<2>,
    Tag<3>,
    Tag<4>,
    Tag<5>,
    Tag<6>,
    Tag<7>,
    Tag<8>
];
const _: () = {
    assert!(<Tags as TypeSet<VarInt>>::CLAIMS_VALID);
    assert!(Tags::CLAIMED.contains(VarInt::from_u32(8)));
    assert!(Tags::CLAIMED.excludes(&(VarInt::from_u32(9)..=VarInt::MAX)));
    assert!(!Tags::CLAIMED.is_disjoint(&Tag::<1>::CLAIMED));
    assert!(!<List![Tag<2>, Tag<1>, Tag<2>] as TypeSet<VarInt>>::CLAIMS_VALID);
};

fn run_ready<T>(future: impl Future<Output = T>) -> T {
    let Poll::Ready(value) = pin!(future).poll(&mut Context::from_waker(Waker::noop())) else {
        panic!("memory IO waited")
    };
    value
}

#[test]
fn raw_and_typed_fields_keep_every_width() {
    let one = VarInt::from(1u8);
    assert_eq!(Typed::from(Tag), Typed::shortest(Tag));
    for width in VarIntWidth::ALL {
        let raw = Raw::new(one, width).unwrap();
        assert_eq!(Raw::try_from_raw(raw).unwrap(), raw);
        let typed = Typed::try_from_raw(raw).unwrap();
        assert_eq!(typed.width(), width);
        assert_eq!(typed.to_raw(), raw);
    }
}

#[test]
fn rejection_keeps_the_complete_raw_header_and_source() {
    let mut input = &b"\x40\x02\x40\x03abc"[..];
    let error = input
        .sync_decode_unpin::<TlvHeader<Typed, Raw>>()
        .unwrap_err();
    let ReadHeaderError::InvalidType { source, header } = error else {
        panic!("expected a rejected type")
    };
    assert_eq!(input, b"abc");
    let two = VarInt::from(2u8);
    assert_eq!(
        header.r#type.value,
        Raw::new(two, VarIntWidth::Two).unwrap()
    );
    assert_eq!(
        header.length.value,
        Raw::new(3u8.into(), VarIntWidth::Two).unwrap()
    );
    assert_eq!(
        source,
        TypeFieldError::Unrecognized {
            value: two,
            source: UnclaimedTypeError { raw: two }
        }
    );
    assert_eq!(source.to_string(), "unrecognized type value 2");
    assert_eq!(
        source
            .source()
            .unwrap()
            .downcast_ref::<UnclaimedTypeError<VarInt>>(),
        Some(&UnclaimedTypeError { raw: two })
    );
    assert_eq!(
        header.try_into_type::<Typed>().unwrap_err().original,
        header
    );
}

#[test]
fn unrecognized_keeps_the_nested_conversion_error() {
    use snafu::ResultExt as _;

    #[derive(Debug, snafu::Snafu)]
    #[snafu(display("reserved type"))]
    struct ReservedError {
        source: UnclaimedTypeError<VarInt>,
    }

    #[derive(Clone, Copy, Debug)]
    struct Kind;
    impl TryFrom<VarInt> for Kind {
        type Error = ReservedError;
        fn try_from(raw: VarInt) -> Result<Self, Self::Error> {
            Tag::<1>::try_from(raw).context(ReservedSnafu)?;
            Ok(Kind)
        }
    }
    impl From<Kind> for VarInt {
        fn from(_: Kind) -> Self {
            Self::from_u32(1)
        }
    }

    let raw = VarInt::from_u32(42);
    let error = VarIntField::<Kind>::try_from_raw(Raw::from(raw)).unwrap_err();
    assert_eq!(error.to_string(), "unrecognized type value 42");
    let TypeFieldError::Unrecognized { value, source } = &error else {
        panic!("expected a rejected type")
    };
    assert_eq!(*value, raw);
    assert_eq!(source.source.raw, raw);
    let nested = error
        .source()
        .unwrap()
        .downcast_ref::<ReservedError>()
        .unwrap();
    assert_eq!(nested.to_string(), "reserved type");
    let leaf = nested
        .source()
        .unwrap()
        .downcast_ref::<UnclaimedTypeError<VarInt>>()
        .unwrap();
    assert_eq!(leaf.raw, raw);
    assert_eq!(leaf.to_string(), "unclaimed type field");
    assert!(leaf.source().is_none());
}

#[test]
fn unrecognized_supports_a_non_debug_non_copy_source() {
    struct Opaque(String);
    #[derive(Clone, Copy, Debug)]
    struct Kind;
    impl TryFrom<VarInt> for Kind {
        type Error = Opaque;
        fn try_from(raw: VarInt) -> Result<Self, Opaque> {
            if raw.is_zero() {
                Ok(Kind)
            } else {
                Err(Opaque(raw.to_string()))
            }
        }
    }
    impl From<Kind> for VarInt {
        fn from(_: Kind) -> Self {
            Self::ZERO
        }
    }

    let error = VarIntField::<Kind>::try_from_raw(Raw::from(7u8)).unwrap_err();
    assert_eq!(error.to_string(), "unrecognized type value 7");
    let TypeFieldError::Unrecognized {
        value,
        source: Opaque(rejected),
    } = error
    else {
        panic!("expected a rejected type")
    };
    assert_eq!(value, VarInt::from_u32(7));
    assert_eq!(rejected, "7");
}

#[derive(Debug, Clone, Copy)]
struct Lossy;
impl From<VarInt> for Lossy {
    fn from(_: VarInt) -> Self {
        Self
    }
}
impl From<Lossy> for VarInt {
    fn from(_: Lossy) -> Self {
        VarInt::MAX
    }
}

#[test]
#[should_panic(expected = "field conversion changed the decoded integer")]
fn memory_reader_rejects_a_value_that_no_longer_fits() {
    let _ = read_var_int_field::<Lossy>(&mut &[0u8][..]);
}

#[test]
#[should_panic(expected = "field conversion changed the decoded integer")]
fn stream_reader_rejects_a_changed_value_even_if_it_fits() {
    let _ = (&b"\xc0\0\0\0\0\0\0\0"[..]).sync_decode_unpin::<VarIntField<Lossy>>();
}

#[test]
fn changing_conversion_cannot_export_or_encode_an_invalid_width() {
    use core::sync::atomic::{AtomicBool, Ordering};
    use std::panic::catch_unwind;

    // Deliberately violate the stability contract after construction.
    static CHANGED: AtomicBool = AtomicBool::new(false);
    #[derive(Clone, Copy)]
    struct Unstable;
    impl From<VarInt> for Unstable {
        fn from(_: VarInt) -> Self {
            Self
        }
    }
    impl From<Unstable> for VarInt {
        fn from(_: Unstable) -> Self {
            if CHANGED.load(Ordering::Relaxed) {
                Self::MAX
            } else {
                Self::ZERO
            }
        }
    }

    let field = VarIntField::shortest(Unstable);
    assert_eq!(field.to_raw(), Raw::from(VarInt::ZERO));
    CHANGED.store(true, Ordering::Relaxed);
    assert!(catch_unwind(|| field.to_raw()).is_err());
    assert!(catch_unwind(|| field.to_encoding()).is_err());
}

#[test]
fn changed_value_is_rejected_before_reusing_the_width() {
    // Even a replacement that fits the original width must be rejected.
    for width in [VarIntWidth::One, VarIntWidth::Eight] {
        let raw = Raw::new(VarInt::ZERO, width).unwrap();
        let value = Tlv::<_, Raw, _>::new(raw, *b"abc").unwrap();
        let error = value.try_into_type::<VarIntField<Lossy>>().unwrap_err();
        assert_eq!(error.original, value);
        assert_eq!(
            error.source,
            TypeFieldError::Changed {
                value: VarInt::ZERO,
                converted: VarInt::MAX
            }
        );
        assert_eq!(
            error.source.to_string(),
            format!("type value 0 changed to {} on conversion", VarInt::MAX)
        );
        assert!(error.source.source().is_none());
        assert_eq!(
            VarIntField::<Lossy>::try_from_raw(raw).unwrap_err(),
            error.source
        );
    }
    let mut input = &b"\0\x03abc"[..];
    let error = input
        .sync_decode_unpin::<TlvHeader<VarIntField<Lossy>, Raw>>()
        .unwrap_err();
    let ReadHeaderError::InvalidType { header, source } = error else {
        panic!("expected a changed type")
    };
    assert_eq!(input, b"abc");
    assert_eq!(header.r#type.value, Raw::from(0u8));
    assert_eq!(header.length.value, Raw::from(3u8));
    assert_eq!(
        source,
        TypeFieldError::Changed {
            value: VarInt::ZERO,
            converted: VarInt::MAX
        }
    );
}

#[test]
fn unsigned_lengths_use_the_shortest_width_and_retain_rejected_values() {
    let max = VarInt::MAX.get();
    for n in [0, 63, 64, 16383, 16384, 1 << 30, max] {
        let expected = Raw::shortest(VarInt::new(n).unwrap());
        assert_eq!(Raw::try_from(n).unwrap(), expected);
        assert_eq!(Raw::try_from(u128::from(n)).unwrap(), expected);
        if let Ok(size) = usize::try_from(n) {
            assert_eq!(Raw::try_from(size).unwrap(), expected);
        }
    }
    for n in [max + 1, u64::MAX] {
        let error: OutOfRangeError = Raw::try_from(n).unwrap_err();
        assert_eq!(error.value(), n);
        assert_eq!(
            Raw::try_from(u128::from(n)).unwrap_err().value(),
            u128::from(n)
        );
        #[cfg(target_pointer_width = "64")]
        assert_eq!(Raw::try_from(n as usize).unwrap_err(), error);
    }
    assert_eq!(Raw::try_from(u128::MAX).unwrap_err().value(), u128::MAX);
    assert_eq!(Raw::from(u8::MAX).width(), VarIntWidth::Two);
    assert_eq!(Raw::from(u16::MAX).width(), VarIntWidth::Four);
    assert_eq!(Raw::from(u32::MAX).width(), VarIntWidth::Eight);
}

#[test]
fn byte_budget_bounds_memory_operations_and_preserves_wide_counts() {
    let mut budget = VarInt::MAX;
    let wide: u64 = budget.widen();
    assert_eq!(wide, VarInt::MAX.get());
    assert_eq!(budget.limit(2), 2);
    budget.deduct(1);
    assert_eq!(budget.get(), wide - 1);
    let mut small = VarInt::from(3u8);
    assert_eq!(small.limit(usize::MAX), 3);
    small.deduct(usize::MAX);
    assert!(small.is_zero());
    assert!(matches!(small, VarInt::ZERO));
    assert_eq!(nitori_io::Min::min(u128::MAX, budget), budget);
    assert_eq!(nitori_io::Min::min(budget, 7u64), 7);
    let mut limited = ReadLimit::new(DirectAccess(&b"abc"[..]), budget);
    assert_eq!(
        run_ready(limited.remaining_len()).unwrap(),
        VarInt::from(3u8)
    );
}

struct VarIntSource(&'static [u8]);
nitori_call::family_receiver!(impl [] for VarIntSource);

impl Read for VarIntSource {
    type Error = !;
    type Metadata = ();
    fn poll_read<'v, O: bytes::BufMut + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        out: &mut O,
    ) -> Poll<Result<Option<ReadSegment<()>>, !>>
    where
        Self: 'v,
    {
        Pin::new(&mut host.get_pin_mut().get_mut().0).poll_read(cx, out)
    }
}

impl Skip for VarIntSource {
    type Count = VarInt;
    fn poll_skip<'v, M: Min<VarInt, Output = VarInt> + Clone>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
        maximum: M,
    ) -> Poll<Result<Option<VarInt>, !>>
    where
        Self: 'v,
    {
        let bytes = &mut host.get_pin_mut().get_mut().0;
        if bytes.is_empty() {
            return Poll::Ready(Ok(None));
        }
        let count = maximum.min(VarInt::try_from(bytes.len()).unwrap());
        *bytes = &bytes[count.get() as usize..];
        Poll::Ready(Ok(Some(count)))
    }
}

#[test]
fn infinite_budgets_accept_var_int_skips() {
    fn assert_count<S: nitori_call::Receiver<Family: Skip<Count = VarInt>>>() {}
    assert_count::<ReadLimit<VarIntSource, Infinite>>();
    assert_count::<BoundedPayload<VarIntSource, Infinite>>();

    let mut limited = ReadLimit::new(VarIntSource(b"abcde"), Infinite);
    assert_eq!(limited.sync_skip_unpin(2usize), Ok(Some(VarInt::from(2u8))));
    assert_eq!(limited.quota(), &Infinite);
    assert_eq!(limited.get_ref().0, b"cde");

    let mut payload = BoundedPayload::new(limited, Infinite);
    assert_eq!(payload.sync_skip_unpin(1u8), Ok(Some(VarInt::from(1u8))));
    assert_eq!(payload.remaining(), Infinite);
    assert_eq!(
        payload.sync_skip_unpin(Infinite),
        Ok(Some(VarInt::from(2u8)))
    );
    // A finite source ends before an infinite declared payload can end.
    assert!(
        matches!(payload.sync_skip_unpin(Infinite), Err(PayloadError::Truncated { missing }) if missing.get() == Infinite)
    );
    assert!(payload.truncated());
}

#[test]
fn staged_and_whole_reads_stop_at_the_same_boundary_and_reencode_verbatim() {
    let bytes = &b"\x80\0\0\x01\x40\x03abc!"[..];
    let mut input = bytes;
    let raw = input.sync_decode_unpin::<TlvHeader<Raw, Raw>>().unwrap();
    let header = raw.try_into_type::<Typed>().unwrap();
    assert_eq!(input, b"abc!");
    assert_eq!(header.known_len(), 6);
    assert_eq!(header.try_into_type::<Raw>().unwrap(), raw);

    let mut input = bytes;
    let whole = input
        .sync_decode_unpin::<Tlv<Typed, Raw, [u8; 3]>>()
        .unwrap();
    assert_eq!(whole.header, header);
    assert_eq!(whole.payload, *b"abc");
    assert_eq!(whole.known_len(), 9);
    assert_eq!(input, b"!");
    let staged = run_ready(Tlv::<Raw, Raw, BoundedPayload<_, VarInt>>::decode_from(
        DirectAccess(bytes),
    ))
    .unwrap();
    let staged = staged.try_into_type::<Typed>().unwrap();
    assert_eq!(staged.header, header);
    let mut body = staged.map_io(|io| io.0).payload;
    assert_eq!(body.remaining(), VarInt::from(3u8));
    assert_eq!(run_ready(body.decode::<[u8; 1], _>()).unwrap(), [b'a']);
    assert_eq!(body.remaining(), VarInt::from(2u8));
    assert_eq!(run_ready(body.finish()).unwrap(), input);

    let mut output = Vec::new();
    output.sync_encode_unpin(whole).unwrap();
    assert_eq!(output, bytes[..9]);
}

#[test]
fn skipping_a_truncated_maximum_payload_reports_the_exact_shortfall() {
    let bytes = &b"\x01\xff\xff\xff\xff\xff\xff\xff\xffab"[..];
    let staged = run_ready(Tlv::<Typed, Raw, BoundedPayload<_, VarInt>>::decode_from(
        DirectAccess(bytes),
    ))
    .unwrap();
    let body = staged.map_io(|io| io.0).payload;
    assert_eq!(body.remaining(), VarInt::MAX);
    let error = run_ready(body.finish()).unwrap_err();
    assert!(
        matches!(error, PayloadError::Truncated { missing } if missing.get() == VarInt::MAX.saturating_sub(2u8.into()))
    );
}

#[test]
fn unread_and_short_counts_use_var_int() {
    let mut input = &b"\x01\x03abc!"[..];
    let error = input
        .sync_decode_unpin::<Tlv<Typed, Raw, [u8; 2]>>()
        .unwrap_err();
    assert!(
        matches!(error, DecodeTlvError::Payload { source: DecodeToEndError::Unread { left } } if left.get() == VarInt::from(1u8))
    );
    assert_eq!(input, b"c!");

    let value = Tlv::<_, Raw, _>::new(Typed::from(Tag), *b"abc").unwrap();
    let measured = run_ready(Tlv::<_, Raw, _>::new_async(
        Typed::from(Tag),
        DirectAccess(&b"abc"[..]),
    ))
    .unwrap();
    assert_eq!(measured.header, value.header);
    let mut output = Vec::new();
    let error = output
        .sync_encode_unpin(value.map_payload(|_| *b"ab"))
        .unwrap_err();
    assert!(
        matches!(error, EncodeTlvError::Payload { source: EncodePayloadError::ShortPayload { source } } if source.missing().get() == VarInt::from(1u8))
    );
    assert_eq!(output, b"\x01\x03ab");

    output.clear();
    let error = output
        .sync_encode_unpin(value.map_payload(|_| *b"abcd"))
        .unwrap_err();
    assert!(
        matches!(error, EncodeTlvError::Payload { source: EncodePayloadError::Value { source } } if source.completed() == 3)
    );
    assert_eq!(output, b"\x01\x03abc");
}

#[test]
fn total_length_widens_before_adding_and_saturates_only_at_u128_max() {
    let mut tlv = Tlv::<_, Raw, _>::new(Typed::from(Tag), *b"").unwrap();
    tlv.header.length.value = Raw::from(VarInt::MAX);
    assert_eq!(tlv.header.length.value.payload_len(), VarInt::MAX);
    assert_eq!(tlv.known_len(), u128::from(VarInt::MAX.get()) + 9);

    // A real VarInt header cannot overflow u128. Exercise saturation with
    // a synthetic type field and the same VarInt length field.
    struct Wide;
    impl KnownLen for Wide {
        type Length = u128;
        fn known_len(&self) -> u128 {
            u128::MAX - 8
        }
    }
    let wide = Tlv {
        header: TlvHeader {
            r#type: Value {
                value: Wide,
                metadata: (),
            },
            length: tlv.header.length,
        },
        payload: (),
    };
    assert_eq!(wide.header.known_len(), u128::MAX);
    assert_eq!(wide.known_len(), u128::MAX);
}
