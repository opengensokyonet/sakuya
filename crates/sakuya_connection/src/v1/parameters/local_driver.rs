//! Combine what every part sends in the connection's transport parameters.

use core::{marker::PhantomData, ops::Add};

use frunk_core::{
    HList,
    hlist::{HCons, HNil},
    hlist_pat,
};
use nitori_driver::{
    capability::Contribute,
    need::{Mut, Pos, View},
};
use sakuya_wire_v1::{
    parameters::{ParametersOf, ParametersPart},
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};

use crate::{component_event::Happened, v1::component_events::LocalTransportParametersSent};

use super::{LocalTransportParameters, PartSlots, send_configured_parameters};

/// The contributions that write the protocol parts' local parameters.
#[derive(nitori_driver::id::Numbered)]
pub struct LocalParameterWriters;

/// The contribution of a part that keeps [`LocalTransportParameters`].
pub struct WritePartParameters<O>(PhantomData<fn() -> O>);

/// The loan of one part's local parameters, to send them once.
pub struct PartParameterWriter<'t, O: ParametersPart<TransportParameterSpace>>(
    &'t mut LocalTransportParameters<O>,
);

impl<O> Contribute<LocalParameterWriters> for WritePartParameters<O>
where
    O: ParametersPart<TransportParameterSpace> + 'static,
    PartSlots<O>: 'static,
{
    type Needs = HList![Mut<LocalTransportParameters<O>>];
    type Piece<'t> = PartParameterWriter<'t, O>;

    fn assemble<'t, I: Pos>(hlist_pat![local]: View<'t, Self::Needs, I>) -> Self::Piece<'t> {
        PartParameterWriter(local)
    }
}

/// The local parameters sent by the protocol parts `P`, in protocol order.
///
/// A part prepares its own configured values first. Each contribution
/// sends those values on its first use and gives the same slots again on a
/// retry. A part without parameters has no contribution.
pub trait WriteLocalParameters<P: ParametersOf<TransportParameterSpace>> {
    /// Join the slots and report whether any part sent its values for the
    /// first time. The caller can then notify observers after ending the
    /// loan of the writers.
    fn write_parameters(
        self,
    ) -> (
        TransportParameterSlots<P>,
        Option<Happened<LocalTransportParametersSent>>,
    );
}

impl WriteLocalParameters<HNil> for HNil {
    fn write_parameters(self) -> (HNil, Option<Happened<LocalTransportParametersSent>>) {
        (HNil, None)
    }
}

impl<O, Ps, Tail> WriteLocalParameters<HCons<O, Ps>> for HCons<PartParameterWriter<'_, O>, Tail>
where
    O: ParametersPart<TransportParameterSpace>,
    Ps: ParametersOf<TransportParameterSpace>,
    HCons<O, Ps>: ParametersOf<TransportParameterSpace>,
    PartSlots<O>:
        Clone + Add<TransportParameterSlots<Ps>, Output = TransportParameterSlots<HCons<O, Ps>>>,
    Tail: WriteLocalParameters<Ps>,
{
    fn write_parameters(
        self,
    ) -> (
        TransportParameterSlots<HCons<O, Ps>>,
        Option<Happened<LocalTransportParametersSent>>,
    ) {
        let (own, own_sent) = send_configured_parameters(self.head.0);
        let (rest, rest_sent) = self.tail.write_parameters();
        (own + rest, own_sent.or(rest_sent))
    }
}

impl<O, Ps, Tail> WriteLocalParameters<HCons<O, Ps>> for HCons<(), Tail>
where
    O: ParametersPart<TransportParameterSpace, Parameters = HNil>,
    Ps: ParametersOf<TransportParameterSpace>,
    HCons<O, Ps>: ParametersOf<TransportParameterSpace>,
    HNil: Add<TransportParameterSlots<Ps>, Output = TransportParameterSlots<HCons<O, Ps>>>,
    Tail: WriteLocalParameters<Ps>,
{
    fn write_parameters(
        self,
    ) -> (
        TransportParameterSlots<HCons<O, Ps>>,
        Option<Happened<LocalTransportParametersSent>>,
    ) {
        let (rest, sent) = self.tail.write_parameters();
        (HNil + rest, sent)
    }
}
