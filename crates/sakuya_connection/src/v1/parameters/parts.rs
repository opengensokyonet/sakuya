//! Process the parts of a connection and the slots of its transport parameters.

use bytes::Bytes;
use kasen_handshake::extension::alpn::ProtocolName;
use nitori_hetero::list::{Concat, FullList};
use sakuya_wire::parts::{
    FullSum, List, List0, List1, List2, List3, List4, List5, List6, List7, Sum0, Sum1, Sum2, Sum3,
    Sum4, Sum5, Sum6, Sum7,
};
use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};

use crate::{error::ConnectionErrorsIn, take::Lineage};

use super::{
    AcceptedZeroRttParametersIn, AcceptedZeroRttParametersPart, OverlaySlots, PartSlots,
    ResumeLocalTransportParameters, ResumeLocalTransportParametersPart,
    SendLocalTransportParameters, SendLocalTransportParametersPart,
};

impl<V> SendLocalTransportParameters<V, List0> for List0 {
    fn send_local(_: &mut Lineage<'_, V>) -> List0 {
        List0
    }
}

impl<V> ResumeLocalTransportParameters<V, List0> for List0 {
    fn resume_local(_: &mut Lineage<'_, V>, _: &Bytes, _: Option<&ProtocolName<Bytes>>) -> bool {
        true
    }
}

impl<Full, S> AcceptedZeroRttParametersIn<Full, S, List0> for List0 {
    fn check_accepted(_: &S, _: &S) -> Result<(), Sum0> {
        Ok(())
    }
}

macro_rules! parameter_parts {
    ($list:ident, $sum:ident, $tail_slot:tt, $part_tail:ty, $witness_tail:ty; ($head:ident $index:ident $head_variant:ident) $(($part:ident $pos:ident $variant:ident $slot:tt))*) => {
        impl<V, $head, $index, $($part, $pos,)* R: FullList, W: FullList>
            SendLocalTransportParameters<V, $list<$index, $($pos,)* W>> for $list<$head, $($part,)* R>
        where
            Self: ParametersOf<TransportParameterSpace>,
            $head: SendLocalTransportParametersPart<V, $index>,
            $part_tail: SendLocalTransportParameters<V, $witness_tail>,
            TransportParameterSlots<$part_tail>: List,
            PartSlots<$head>: Concat<TransportParameterSlots<$part_tail>, Output = TransportParameterSlots<Self>>,
        {
            fn send_local(lineage: &mut Lineage<'_, V>) -> TransportParameterSlots<Self> {
                let own = $head::send_local(lineage);
                own.concat(<$part_tail>::send_local(lineage))
            }
        }

        impl<V, $head, $index, $($part, $pos,)* R: FullList, W: FullList>
            ResumeLocalTransportParameters<V, $list<$index, $($pos,)* W>> for $list<$head, $($part,)* R>
        where
            Self: ParametersOf<TransportParameterSpace>,
            $head: ResumeLocalTransportParametersPart<V, $index>,
            $part_tail: ResumeLocalTransportParameters<V, $witness_tail>,
        {
            fn resume_local(
                lineage: &mut Lineage<'_, V>,
                remembered: &Bytes,
                application_protocol: Option<&ProtocolName<Bytes>>,
            ) -> bool {
                let own = $head::resume_local(lineage, remembered, application_protocol);
                // Every part settles its parameters even when another part rejects 0-RTT.
                let rest = <$part_tail>::resume_local(lineage, remembered, application_protocol);
                own && rest
            }
        }

        impl<$head: Clone, $($part: Clone,)* R: FullList + OverlaySlots> OverlaySlots
            for $list<Option<$head>, $(Option<$part>,)* R>
        {
            fn overlay(&mut self, over: &Self) {
                overlay_slot(&mut self.0, &over.0);
                $(overlay_slot(&mut self.$slot, &over.$slot);)*
                self.$tail_slot.overlay(&over.$tail_slot);
            }
        }

        impl<Full, S, $head, $index, $($part, $pos,)* R: FullList, W: FullList>
            AcceptedZeroRttParametersIn<Full, S, $list<$index, $($pos,)* W>> for $list<$head, $($part,)* R>
        where
            $head: AcceptedZeroRttParametersPart<Full, S, $index>,
            $($part: AcceptedZeroRttParametersPart<Full, S, $pos>,)*
            R: AcceptedZeroRttParametersIn<Full, S, W> + ConnectionErrorsIn<Full, ConnectionErrors: FullSum>,
            Self: ConnectionErrorsIn<Full, ConnectionErrors = $sum<$head::ConnectionError, $($part::ConnectionError,)* R::ConnectionErrors>>,
        {
            fn check_accepted(remembered: &S, received: &S) -> Result<(), Self::ConnectionErrors> {
                $head::check_accepted(remembered, received).map_err($sum::$head_variant)?;
                $($part::check_accepted(remembered, received).map_err($sum::$variant)?;)*
                R::check_accepted(remembered, received).map_err($sum::Next)
            }
        }
    };
}

parameter_parts!(List1, Sum1, 1, R, W; (P0 I0 V0));
parameter_parts!(List2, Sum2, 2, List1<P1, R>, List1<I1, W>; (P0 I0 V0) (P1 I1 V1 1));
parameter_parts!(List3, Sum3, 3, List2<P1, P2, R>, List2<I1, I2, W>; (P0 I0 V0) (P1 I1 V1 1) (P2 I2 V2 2));
parameter_parts!(List4, Sum4, 4, List3<P1, P2, P3, R>, List3<I1, I2, I3, W>; (P0 I0 V0) (P1 I1 V1 1) (P2 I2 V2 2) (P3 I3 V3 3));
parameter_parts!(List5, Sum5, 5, List4<P1, P2, P3, P4, R>, List4<I1, I2, I3, I4, W>; (P0 I0 V0) (P1 I1 V1 1) (P2 I2 V2 2) (P3 I3 V3 3) (P4 I4 V4 4));
parameter_parts!(List6, Sum6, 6, List5<P1, P2, P3, P4, P5, R>, List5<I1, I2, I3, I4, I5, W>; (P0 I0 V0) (P1 I1 V1 1) (P2 I2 V2 2) (P3 I3 V3 3) (P4 I4 V4 4) (P5 I5 V5 5));
parameter_parts!(List7, Sum7, 7, List6<P1, P2, P3, P4, P5, P6, R>, List6<I1, I2, I3, I4, I5, I6, W>; (P0 I0 V0) (P1 I1 V1 1) (P2 I2 V2 2) (P3 I3 V3 3) (P4 I4 V4 4) (P5 I5 V5 5) (P6 I6 V6 6));

impl OverlaySlots for List0 {
    fn overlay(&mut self, _: &Self) {}
}

fn overlay_slot<T: Clone>(slot: &mut Option<T>, over: &Option<T>) {
    if let Some(parameter) = over {
        *slot = Some(parameter.clone());
    }
}
