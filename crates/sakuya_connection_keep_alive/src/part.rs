//! The part of a connection: a proof, and nothing on the wire.

use bytes::Buf;
use nitori_bytes::SplitTo;
use nitori_driver::{
    call::Composition,
    driver::{Driver, ExternalAuthority},
    id::Numbered,
};
use sakuya_connection::{
    connection_driver::{PartKeeps, RetainPart, Retained},
    dispatch::FrameFieldsErrorPart,
    error::ConnectionErrorPart,
    frame_source::{FrameSourcePart, PacketKind},
    protocol::{Protocol, ProtocolStep},
    send_strategy::SendIntentPart,
    start::PartStart,
    v1::events::SharedEventsPart,
};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{In, List0, Sum0};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::set::{FrameKind, FrameSetPart, FrameTypeValues},
    parameters::{KeyedParameter, ParameterOffset, ParametersPart},
    role::Role,
    transport_parameters::TransportParameterSpace,
};

/// The proof that this package asks for a PING. No other package can make
/// one:
///
/// ```compile_fail,E0423
/// use sakuya_connection_keep_alive::KeepAliveAuth;
///
/// let _forged = KeepAliveAuth(());
/// ```
#[derive(Clone, Copy, Debug)]
pub struct KeepAliveAuth(());

pub(crate) const KEEP_ALIVE_AUTH: KeepAliveAuth = KeepAliveAuth(());

/// Keeping alive as a part of a connection, which takes nothing when the
/// connection is made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Numbered)]
pub struct Part;

impl ExternalAuthority for Part {
    type Authority = KeepAliveAuth;
}

impl<Prev: Protocol> ProtocolStep<Prev> for Part {
    type Output = Prev;
}

impl<T, P> PartStart<T, P> for Part {}

/// The part keeps nothing outside the connection's tree.
impl<T, P> PartKeeps<T, P> for Part {
    type Remains = ();
}

impl<T, P, Q: Composition> RetainPart<T, P, Q> for Part {
    fn retain(_: &mut Driver<Q>) -> Retained<()> {
        Retained::new()
    }
}

impl SharedEventsPart for Part {
    type SharedEvent = !;
}

/// The part closes no connection.
impl<L> ConnectionErrorPart<L> for Part {
    type ConnectionError = !;
}

// ---- no transport parameters ----

impl ParametersPart<TransportParameterSpace> for Part {
    type Parameters = List0;
}

impl<X: KeyedParameter<Space = TransportParameterSpace>> ParameterOffset<TransportParameterSpace, X>
    for Part
{
    type Offset = List0;
    type LocalIndex = In<0>;
}

// ---- no frames: the PING is version 1's ----

impl SendIntentPart for Part {
    type SendIntents = Sum0;
    type FrameSources = List0;
}

impl<K: PacketKind> FrameSourcePart<K> for Part {
    fn item(intent: &Sum0) -> Option<Sum0> {
        match *intent {}
    }
}

/// The kinds of the part's frames: there are none.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NoFrameKind {}

impl FrameKind for NoFrameKind {
    fn can_appear_in(self, _: EncryptionLevel) -> bool {
        match self {}
    }

    fn is_ack_eliciting(self) -> bool {
        match self {}
    }

    fn counts_in_flight(self) -> bool {
        match self {}
    }

    fn is_probing(self) -> bool {
        match self {}
    }

    fn receivable_by(self, _: Role) -> bool {
        match self {}
    }
}

impl FrameSetPart for Part {
    type Run<D> = Sum0;
    type Kind = NoFrameKind;
    type TypeValue = Sum0;
    type FieldsError = !;

    const FRAME_TYPE_VALUES: &'static FrameTypeValues = &FrameTypeValues::new(&[]);

    fn type_value_of(_: VarInt) -> Option<Sum0> {
        None
    }

    fn kind_of(type_value: Sum0) -> NoFrameKind {
        match type_value {}
    }

    fn run_kind<D>(run: &Sum0) -> NoFrameKind {
        match *run {}
    }

    fn read_run<S: Buf + SplitTo>(_: &mut S, type_value: Sum0) -> Result<Sum0, !> {
        match type_value {}
    }
}

impl<L> FrameFieldsErrorPart<L> for Part {
    fn fields_error(error: !) -> ! {
        error
    }
}
