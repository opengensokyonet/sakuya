//! RFC 9287 QUIC Bit greasing for v1 and v2.
//!
//! Add `Part<MyChoices>` to the connection and wrap it in the endpoint's
//! `PassThroughPart`. The default omits `grease_quic_bit`. To advertise it,
//! enable clear reception on the binding and use [`GreaseQuicBitConnectionArgs::enabled`].
//! The backend supplied in the connection state must implement [Random].
//! A client always waits for this handshake's validated parameters.
#![feature(associated_type_defaults)]
#![warn(missing_docs)]
extern crate self as sakuya_connection_grease_quic_bit;
mod driver_part;
#[cfg(feature = "qlog")]
pub mod qlog;
/// Declarations for the connection composition.
#[doc(hidden)]
pub mod driver_declarations {
    #[nitori_driver::reexport_declarations(part)]
    pub use super::driver_part::GreaseQuicBitDriverPart;
    #[nitori_driver::reexport_declarations(Contribute)]
    pub use super::driver_part::NoFrames;
    pub use sakuya_connection::v1::parameters::UseConfiguredParameters;
}
use bytes::{Buf, Bytes};
use core::{
    marker::PhantomData,
    sync::atomic::{AtomicUsize, Ordering},
};
use nitori_bytes::SplitTo;
use nitori_crypto::{Random, RandomError};
pub use sakuya_connection::protocol::QuicBitContext;
use sakuya_connection::{
    dispatch::FrameFieldsErrorPart,
    error::{ConnectionErrorPart, TransportParameterValueErrorPart},
    frame_source::{FrameSourcePart, PacketKind},
    layer::LogicalPathKey,
    part::{FirstParameterPosition, PartPosition},
    protocol::{PeerQuicBit, Protocol, ProtocolStep, QuicBitSpec, QuicBitStart},
    send_strategy::SendIntentPart,
    start::{ConnectionStartOf, IntoDriverInputs, PartStart, PartStarts},
    v1::{
        Choices, HostOf,
        close::TransportClose,
        parameters::{
            AcceptedZeroRttParametersPart, LocalTransportParametersArgs, PartSlots,
            RememberedParameterLimits, UseConfiguredParameters,
        },
    },
};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{List0, Lookup, PartsError, Sum, Sum0, list};
use sakuya_wire_grease_quic_bit::{GreaseQuicBit, Part as WirePart};
use sakuya_wire_v1::{
    frame::set::{FrameSetPart, FrameTypeValues},
    header::QuicBitReception,
    parameters::{
        ParameterLocalIndexOf, ParameterOffset, ParameterOffsetOf, ParametersPart,
        TrailingBytesError,
    },
    transport_error::TransportErrorCode,
    transport_parameters::TransportParameterSpace,
};
use std::sync::Arc;

/// Static choice made by the connection host.
pub trait GreaseQuicBitChoices: 'static {
    /// Policy created afresh on every connection.
    type QuicBitPolicy: QuicBitPolicy = RandomQuicBitPolicy;
}
/// A synchronous policy called once per permitted packet at header creation.
/// Runs under a connection borrow and must not reenter the connection.
pub trait QuicBitPolicy: Default + 'static {
    /// Return true to set the bit. The source is the configured random backend.
    /// # Errors
    /// On failure the packet uses one and the next packet retries.
    fn select_quic_bit<K: LogicalPathKey>(
        &mut self,
        context: &QuicBitContext<'_, K>,
        random: &impl Random,
    ) -> Result<bool, RandomError>;
}
/// Equal probability, using one independent random bit per new packet.
#[derive(Default)]
pub struct RandomQuicBitPolicy {
    bits: u64,
    remaining: u8,
}
impl QuicBitPolicy for RandomQuicBitPolicy {
    fn select_quic_bit<K: LogicalPathKey>(
        &mut self,
        _: &QuicBitContext<'_, K>,
        random: &impl Random,
    ) -> Result<bool, RandomError> {
        if self.remaining == 0 {
            self.bits = u64::from_le_bytes(random.random()?);
            self.remaining = 64;
        }
        let bit = self.bits & 1 != 0;
        self.bits >>= 1;
        self.remaining -= 1;
        Ok(bit)
    }
}
/// Local receive commitment. Clones share the count of random failures.
#[derive(Clone, Debug, Default)]
pub struct GreaseQuicBitConnectionArgs {
    /// Advertise reception of either value. Disable on multiplexed bindings.
    pub advertise: bool,
    failures: Arc<AtomicUsize>,
}
impl GreaseQuicBitConnectionArgs {
    /// Advertise that this endpoint accepts either value of the QUIC Bit.
    pub fn enabled() -> Self {
        Self {
            advertise: true,
            ..Self::default()
        }
    }

    /// Number of packets falling back to one, saturating at usize::MAX.
    pub fn random_failures(&self) -> usize {
        self.failures.load(Ordering::Relaxed)
    }
    fn select<K: LogicalPathKey>(
        &self,
        allowed: bool,
        policy: &mut impl QuicBitPolicy,
        context: QuicBitContext<'_, K>,
        random: &impl Random,
    ) -> bool {
        if !allowed {
            return true;
        }
        policy
            .select_quic_bit(&context, random)
            .unwrap_or_else(|_| {
                let _ = self
                    .failures
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1));
                true
            })
    }
}
/// Extension part parameterized by the composition's choices.
pub struct Part<T>(PhantomData<fn() -> T>);
#[doc(hidden)]
pub use crate::__grease_quic_bit_entry as Part;
/// The accumulated protocol with independent send permission and local commitment.
pub struct WithGreaseQuicBit<Prev, T: Choices<Host: GreaseQuicBitChoices>> {
    previous: PhantomData<fn() -> Prev>,
    args: GreaseQuicBitConnectionArgs,
    allowed: bool,
    policy: <HostOf<T> as GreaseQuicBitChoices>::QuicBitPolicy,
    random: T::Crypto,
}
impl<Prev: Protocol, T: Choices<Host: GreaseQuicBitChoices, Crypto: Random>> ProtocolStep<Prev>
    for Part<T>
{
    type Output = WithGreaseQuicBit<Prev, T>;
}
impl<Prev: Protocol, T: Choices<Host: GreaseQuicBitChoices, Crypto: Random>> Protocol
    for WithGreaseQuicBit<Prev, T>
{
    type QuicBit = Self;
    type Version = Prev::Version;
    type StreamResets = Prev::StreamResets;
    type LogicalPath = Prev::LogicalPath;
    type OneRttProtection = Prev::OneRttProtection;
    type ApplicationAck = Prev::ApplicationAck;
    type ConnectionIdFrames = Prev::ConnectionIdFrames;
}
impl<Prev: Protocol, T: Choices<Host: GreaseQuicBitChoices, Crypto: Random>> QuicBitSpec
    for WithGreaseQuicBit<Prev, T>
{
    fn reception(&self) -> QuicBitReception {
        self.args.advertise.into()
    }
    fn fixed_bit<K: LogicalPathKey>(&mut self, context: QuicBitContext<'_, K>) -> bool {
        self.args
            .select(self.allowed, &mut self.policy, context, &self.random)
    }
}
impl<
    Prev: Protocol,
    T: Choices<Host: GreaseQuicBitChoices, Crypto: Random>,
    P: PartStarts<T, P> + PartPosition<Part<T>>,
> QuicBitStart<T, P> for WithGreaseQuicBit<Prev, T>
where
    ConnectionStartOf<T, P>: Lookup<GreaseQuicBitConnectionArgs, P::Index>,
{
    fn start(input: &mut ConnectionStartOf<T, P>, crypto: &T::Crypto) -> Self {
        Self {
            previous: PhantomData,
            args: input.get().clone(),
            allowed: false,
            policy: Default::default(),
            random: crypto.clone(),
        }
    }
}
impl<
    Prev: Protocol,
    T: Choices<Host: GreaseQuicBitChoices, Crypto: Random>,
    P: FirstParameterPosition<Part<T>>,
    S: Lookup<Option<GreaseQuicBit>, P::Index>,
> PeerQuicBit<P, S> for WithGreaseQuicBit<Prev, T>
{
    fn received(&mut self, slots: &S) {
        self.allowed = slots.get().is_some();
    }
}
impl<T, P> PartStart<T, P> for Part<T> {
    type Input = GreaseQuicBitConnectionArgs;
    type Start = GreaseQuicBitConnectionArgs;
    type DriverArgs = ();
    fn accepts_clear_quic_bit(start: &Self::RootStart) -> bool {
        start.advertise
    }
    fn requires_clear_quic_bit_reception(config: &Self::Input) -> bool {
        config.advertise
    }
}
impl IntoDriverInputs<Self, ()> for GreaseQuicBitConnectionArgs {
    fn into_driver_inputs(self) -> (Self, ()) {
        (self, ())
    }
}
impl<T> ParametersPart<TransportParameterSpace> for Part<T> {
    type Parameters = <WirePart as ParametersPart<TransportParameterSpace>>::Parameters;
}
impl<T> ParameterOffset<TransportParameterSpace, GreaseQuicBit> for Part<T> {
    type Offset = ParameterOffsetOf<WirePart, TransportParameterSpace, GreaseQuicBit>;
    type LocalIndex = ParameterLocalIndexOf<WirePart, TransportParameterSpace, GreaseQuicBit>;
}
impl<T> LocalTransportParametersArgs<Part<T>> for () {
    type ResumedParametersPolicy = UseConfiguredParameters;
    fn configured(&self) -> PartSlots<Part<T>> {
        list![None]
    }
    fn configured_for(&self, reception: QuicBitReception) -> PartSlots<Part<T>> {
        list![reception.accepts(false).then_some(GreaseQuicBit)]
    }
    fn resumed_parameters_policy(&self) -> UseConfiguredParameters {
        UseConfiguredParameters
    }
}
// The parameter constrains no early data limits. Remembering it does not
// require a new binding to advertise it, or grant early send permission.
impl<T> RememberedParameterLimits for Part<T> {
    fn limits_kept(_: &PartSlots<Self>, _: &PartSlots<Self>) -> bool {
        true
    }
}
impl<T, L, S, J> AcceptedZeroRttParametersPart<L, S, (J,)> for Part<T> {
    fn check_accepted(_: &S, _: &S) -> Result<(), ConnectionError> {
        Ok(())
    }
}
/// An invalid grease_quic_bit value (RFC 9287 §3).
#[derive(Debug, snafu::Snafu)]
#[snafu(display("non-empty grease_quic_bit transport parameter"))]
pub struct ConnectionError {
    /// The exact length and unread byte count.
    pub source: TrailingBytesError,
}
impl TransportClose for ConnectionError {
    fn code(&self) -> TransportErrorCode {
        TransportErrorCode::TRANSPORT_PARAMETER_ERROR
    }
    fn frame_type(&self) -> Option<VarInt> {
        None
    }
    fn reason_phrase(&self) -> Bytes {
        Bytes::from(self.to_string())
    }
}
impl<T, L> ConnectionErrorPart<L> for Part<T> {
    type ConnectionError = ConnectionError;
}
impl<T, L> TransportParameterValueErrorPart<Sum![TrailingBytesError], L> for Part<T> {
    fn value_error(_: VarInt, source: PartsError<Sum![TrailingBytesError]>) -> ConnectionError {
        ConnectionError {
            source: source.0.extract(),
        }
    }
}
impl<T> sakuya_connection::v1::events::SharedEventsPart for Part<T> {
    type SharedEvent = !;
}
impl<T> SendIntentPart for Part<T> {
    type SendIntents = Sum0;
    type FrameSources = List0;
}
impl<T, K: PacketKind> FrameSourcePart<K> for Part<T> {
    fn item(intent: &Sum0) -> Option<Sum0> {
        match *intent {}
    }
}
impl<T, L> FrameFieldsErrorPart<L> for Part<T> {
    fn fields_error(error: Sum0) -> ConnectionError {
        match error {}
    }
}
impl<T> FrameSetPart for Part<T> {
    type Run<D> = Sum0;
    type Kind = Sum0;
    type TypeValue = Sum0;
    type FieldsError = Sum0;

    const FRAME_TYPE_VALUES: &'static FrameTypeValues = &FrameTypeValues::new(&[]);

    fn type_value_of(_: VarInt) -> Option<Sum0> {
        None
    }

    fn kind_of(value: Sum0) -> Sum0 {
        match value {}
    }

    fn run_kind<D>(run: &Sum0) -> Sum0 {
        match *run {}
    }

    fn read_run<S: Buf + SplitTo>(_: &mut S, value: Sum0) -> Result<Sum0, Sum0> {
        match value {}
    }
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct Part;
}
impl<T> nitori_driver::id::Numbered for Part<T> {
    type Number = <number::Part as nitori_driver::id::Numbered>::Number;
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;
    use sakuya_connection::send_strategy::PlannedPacketKind;
    use sakuya_wire_v1::{header::VERSION, role::Role};
    struct Source(Cell<usize>);
    impl Random for Source {
        fn random<const N: usize>(&self) -> Result<[u8; N], RandomError> {
            let call = self.0.get();
            self.0.set(call + 1);
            if call == 0 {
                Err(RandomError)
            } else {
                Ok([0xaa; N])
            }
        }
    }
    #[test]
    fn permission_precedes_selection_and_failures_retry_at_the_next_packet() {
        let args = GreaseQuicBitConnectionArgs::enabled();
        let mut policy = RandomQuicBitPolicy::default();
        let source = Source(Cell::new(0));
        let context = QuicBitContext {
            kind: PlannedPacketKind::OneRtt,
            role: Role::Client,
            closing: true,
            version: VERSION,
            path: &9u32,
        };
        assert!(args.select(false, &mut policy, context, &source));
        assert_eq!(source.0.get(), 0);
        assert!(args.select(true, &mut policy, context, &source));
        assert_eq!(args.random_failures(), 1);
        for bit in 0..65 {
            assert_eq!(
                args.select(true, &mut policy, context, &source),
                bit % 2 == 1
            );
        }
        assert_eq!(source.0.get(), 3);
        assert_eq!(args.random_failures(), 1);
    }
    #[test]
    fn advertisement_requires_explicit_opt_in() {
        assert!(!GreaseQuicBitConnectionArgs::default().advertise);
        assert!(GreaseQuicBitConnectionArgs::enabled().advertise);
    }

    #[test]
    fn disabling_advertisement_changes_only_local_parameters() {
        let mut args = GreaseQuicBitConnectionArgs::enabled();
        let configured = |a: &GreaseQuicBitConnectionArgs| {
            <() as LocalTransportParametersArgs<Part<()>>>::configured_for(&(), a.advertise.into())
                .0
        };
        assert_eq!(configured(&GreaseQuicBitConnectionArgs::default()), None);
        assert_eq!(configured(&args), Some(GreaseQuicBit));
        args.advertise = false;
        assert_eq!(configured(&args), None);
        for size in [1, 2] {
            let data = [0x6a, 0xb2, size, 0, 0];
            let mut input = &data[..3 + usize::from(size)];
            let err = sakuya_wire_v1::transport_parameters::codec::read_transport_parameters(
                &mut input,
                Role::Server,
                PhantomData::<sakuya_wire::parts::List![Part<()>]>,
            )
            .unwrap_err();
            let source = *err.value_error::<GreaseQuicBit>().unwrap();
            let err = <Part<()> as TransportParameterValueErrorPart<_, ()>>::value_error(
                VarInt::from_u32(0x2ab2),
                PartsError(sakuya_wire::parts::Sum1::V0(source)),
            );
            assert_eq!(err.code(), TransportErrorCode::TRANSPORT_PARAMETER_ERROR);
            assert_eq!(err.frame_type(), None);
            assert_eq!(err.source.length(), usize::from(size));
        }
    }
}
